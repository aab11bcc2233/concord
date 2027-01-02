//! Where an engine's rules live: in memory for as long as it runs or, where the host takes
//! memory back, only while its connections use them.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use concord_common::sync::lock;
use concord_config::mitm::{LineError, MitmDef};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::Rules;
use super::resource::AppliedFiles;
use crate::config::recompile_rules;
use crate::engine::Core;
use crate::regexes::Regexes;
use crate::script::{Script, Scripts};
use crate::session::{Activity, ActivityGuard, idle_watch};

/// How long after the last connection that used the rules ended they stay in memory.
const RULES_IDLE: Duration = Duration::from_secs(60);
/// The longest a request waits for the rules; it then goes on without them.
const RULES_WAIT: Duration = Duration::from_secs(10);
/// The longest a build waits for the highest memory pressure to ease.
const PRESSURE_WAIT: Duration = Duration::from_secs(3);

pub(crate) enum RuleStore {
    Resident(Arc<Rules>),
    OnDemand(Arc<Demand>),
}

impl RuleStore {
    pub(crate) fn on_demand(recipe: Recipe, acts: bool) -> RuleStore {
        let stage = if acts {
            Stage::Absent
        } else {
            Stage::Ready(Arc::default())
        };
        RuleStore::OnDemand(Arc::new(Demand {
            recipe: Arc::new(recipe),
            stage: Mutex::new(stage),
            in_use: Arc::default(),
        }))
    }

    pub(crate) fn access(&self) -> RuleAccess {
        match self {
            RuleStore::Resident(rules) => RuleAccess::Resident(rules.clone()),
            RuleStore::OnDemand(demand) => RuleAccess::OnDemand {
                demand: demand.clone(),
                registered: OnceLock::new(),
            },
        }
    }

    pub(crate) fn source_of(&self, script: &Script) -> Option<ScriptSource> {
        match self {
            RuleStore::Resident(_) => None,
            RuleStore::OnDemand(demand) => Some(ScriptSource {
                recipe: demand.recipe.clone(),
                path: script.path.clone(),
            }),
        }
    }
}

pub(crate) struct Replaced;

pub(crate) enum RuleAccess {
    Resident(Arc<Rules>),
    OnDemand {
        demand: Arc<Demand>,
        /// Keeps the rules in memory from the connection's first request to its end.
        registered: OnceLock<ActivityGuard>,
    },
}

impl RuleAccess {
    pub(crate) async fn borrow(&self, core: &Arc<Core>) -> Result<Arc<Rules>, Replaced> {
        let (demand, registered) = match self {
            RuleAccess::Resident(rules) => return Ok(rules.clone()),
            RuleAccess::OnDemand { demand, registered } => (demand, registered),
        };
        registered.get_or_init(|| demand.in_use.begin());
        if core.replaced.is_cancelled() {
            return Err(Replaced);
        }
        match demand.join(core) {
            Joined::Ready(rules) => Ok(rules),
            Joined::Building(round) => Box::pin(built(round, &core.replaced)).await,
        }
    }
}

/// One build: its rules once they are there, closed without them if it fails.
type Round = watch::Receiver<Option<Arc<Rules>>>;

enum Stage {
    Absent,
    Building(Round),
    Ready(Arc<Rules>),
}

enum Joined {
    Building(Round),
    Ready(Arc<Rules>),
}

pub(crate) struct Demand {
    recipe: Arc<Recipe>,
    stage: Mutex<Stage>,
    in_use: Arc<Activity>,
}

impl Demand {
    fn join(self: &Arc<Self>, core: &Arc<Core>) -> Joined {
        let (done, round) = {
            let mut stage = lock(&self.stage);
            match &*stage {
                Stage::Ready(rules) => return Joined::Ready(rules.clone()),
                Stage::Building(round) => return Joined::Building(round.clone()),
                Stage::Absent => {}
            }
            let (done, round) = watch::channel(None);
            *stage = Stage::Building(round.clone());
            (done, round)
        };
        let keeper = Keeper {
            core: core.clone(),
            demand: self.clone(),
            done: Some(done),
        };
        core.tasks.spawn(keeper.keep());
        Joined::Building(round)
    }
}

async fn built(mut round: Round, replaced: &CancellationToken) -> Result<Arc<Rules>, Replaced> {
    let ready = async {
        let rules = round.wait_for(Option::is_some).await.ok()?;
        rules.clone()
    };
    let rules = tokio::select! {
        biased;
        () = replaced.cancelled() => return Err(Replaced),
        rules = timeout(RULES_WAIT, ready) => rules.ok().flatten(),
    };
    Ok(rules.unwrap_or_else(|| {
        tracing::warn!("[MITM] the rules are not ready; a request goes on without them");
        Arc::default()
    }))
}

struct Keeper {
    core: Arc<Core>,
    demand: Arc<Demand>,
    /// Closed after `drop` has run, so that whoever it wakes finds the rules absent.
    done: Option<watch::Sender<Option<Arc<Rules>>>>,
}

impl Keeper {
    async fn keep(mut self) {
        let core = self.core.clone();
        let kept = async {
            let shared = &core.shared;
            shared.pressure.eased(PRESSURE_WAIT).await;
            let recipe = self.demand.recipe.clone();
            let regexes = shared.regexes.section(&shared.pressure);
            let build = move || Arc::new(recipe.build(&regexes));
            match core.tasks.spawn_blocking(build).await {
                Ok(rules) => self.publish(rules),
                Err(err) => return tracing::warn!("[MITM] the rules were not built: {err}"),
            }
            idle_watch(self.demand.in_use.clone(), RULES_IDLE).await;
        };
        core.replaced.run_until_cancelled(kept).await;
    }

    fn publish(&mut self, rules: Arc<Rules>) {
        *lock(&self.demand.stage) = Stage::Ready(rules.clone());
        if let Some(done) = self.done.take() {
            let _ = done.send(Some(rules));
        }
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        let held = std::mem::replace(&mut *lock(&self.demand.stage), Stage::Absent);
        drop(held);
    }
}

/// What an apply checked, from which its rules are built again.
pub(crate) struct Recipe {
    pub(crate) def: Arc<MitmDef>,
    pub(crate) files: AppliedFiles,
    pub(crate) scripts: Arc<Scripts>,
    /// For each of `scripts`, its line in `def`.
    pub(crate) script_lines: Vec<usize>,
}

impl Recipe {
    fn build(&self, regexes: &Arc<Regexes>) -> Rules {
        let files = self.files.of_rules();
        let rules = recompile_rules(
            &self.def,
            &files,
            regexes,
            &self.scripts,
            &self.script_lines,
        );
        rules.index();
        rules
    }
}

pub(crate) struct ScriptSource {
    recipe: Arc<Recipe>,
    path: String,
}

impl ScriptSource {
    #[cfg_attr(
        not(feature = "script"),
        allow(dead_code, reason = "only the interpreter compiles a script")
    )]
    pub(crate) fn read(&self) -> Result<Bytes, LineError> {
        self.recipe.files.script(&self.path)
    }
}

#[cfg(test)]
#[path = "demand_tests.rs"]
mod tests;
