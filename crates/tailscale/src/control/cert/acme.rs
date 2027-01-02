//! What goes to the certificate authority, and to the control server to prove the name to it.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::mesh::MeshHttpsFault;
use concord_common::sync::lock;
use http::header::{HOST, RETRY_AFTER};
use http::uri::{PathAndQuery, Scheme};
use http::{HeaderValue, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, CertificateIdentifier, ChallengeType,
    Error, HttpClient, Identifier, Key, LetsEncrypt, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use tokio::time::timeout;
use ts_keys::NodePublicKey;

use super::files::Ordered;
use super::{CertTask, Failure, Held, ISSUE_TIMEOUT};
use crate::control::REQUEST_TIMEOUT;
use crate::control::connect::{asked_wait, connect, refused_with, single_request};
use crate::control::register::MAX_ANSWER_BYTES;
use crate::dns::device_txt;
use crate::types::{CAPABILITY_VERSION, Env, NodeError};
use crate::wire::keys;

const HTTPS_PORT: u16 = 443;
const SET_DNS_PATH: &str = "/machine/set-dns";
const RATE_LIMITED: &str = "urn:ietf:params:acme:error:rateLimited";
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const RENEWAL_INFO_TIMEOUT: Duration = Duration::from_secs(5);
const TXT_TIMEOUT: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How the last request ended.
#[derive(Clone, Copy, Default)]
struct Answer {
    status: Option<StatusCode>,
    /// Of a refusal alone: an order still being worked on names a wait as well.
    wait: Option<Duration>,
}

/// One connection per request, dialled as those to the control server are.
#[derive(Clone)]
pub(super) struct Http {
    env: Arc<dyn Env>,
    tasks: Tasks,
    last: Arc<Mutex<Answer>>,
}

impl Http {
    pub(super) fn new(env: Arc<dyn Env>, tasks: Tasks) -> Self {
        Self {
            env,
            tasks,
            last: Arc::default(),
        }
    }

    async fn exchange(
        &self,
        mut request: Request<BodyWrapper<Bytes>>,
    ) -> io::Result<Response<Full<Bytes>>> {
        let to = std::mem::take(request.uri_mut());
        let authority = to
            .authority()
            .filter(|_| to.scheme() == Some(&Scheme::HTTPS));
        let authority = authority.ok_or(io::ErrorKind::InvalidInput)?;
        let port = authority.port_u16().unwrap_or(HTTPS_PORT);
        let host = HeaderValue::from_str(authority.as_str()).map_err(io::Error::other)?;
        request.headers_mut().insert(HOST, host);
        let path = to.path_and_query().cloned();
        *request.uri_mut() = Uri::from(path.unwrap_or(PathAndQuery::from_static("/")));
        let stream = connect(&*self.env, authority.host(), port, true).await?;
        let (mut sender, _driver) = single_request(stream, &self.tasks).await?;
        let response = sender.send_request(request).await;
        let (head, body) = response.map_err(io::Error::other)?.into_parts();
        let body = Limited::new(body, MAX_RESPONSE_BYTES).collect().await;
        let body = body.map_err(io::Error::other)?.to_bytes();
        Ok(Response::from_parts(head, Full::new(body)))
    }

    /// Whether the authority answered the last request, and not with its rate limit or a wait.
    fn turned_down(&self, err: &Error) -> bool {
        let Answer { status, wait } = *lock(&self.last);
        status.is_some() && wait.is_none() && !self.is_limited(err)
    }

    fn is_limited(&self, err: &Error) -> bool {
        let kind = match err {
            Error::Api(problem) => problem.r#type.as_deref(),
            _ => None,
        };
        kind == Some(RATE_LIMITED) || lock(&self.last).status == Some(StatusCode::TOO_MANY_REQUESTS)
    }

    /// Names the kind of a refusal and not its text, which may quote the record.
    fn failure(&self, err: &Error) -> Failure {
        let why = match err {
            Error::Api(problem) => {
                let kind = problem.r#type.as_deref().unwrap_or("no reason given");
                format!("the certificate authority refused: {kind}")
            }
            other => other.to_string(),
        };
        let fault = match self.is_limited(err) {
            true => MeshHttpsFault::RateLimited,
            false => MeshHttpsFault::Unreachable,
        };
        Failure {
            wait: lock(&self.last).wait.unwrap_or_default(),
            ..Failure::new(fault, why)
        }
    }
}

impl HttpClient for Http {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let http = self.clone();
        Box::pin(async move {
            *lock(&http.last) = Answer::default();
            let response = timeout(REQUEST_TIMEOUT, http.exchange(request)).await;
            let response = response.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            let response = response.map_err(|err| Error::Other(Box::new(err)))?;
            let status = response.status();
            let asked = response.headers().get(RETRY_AFTER);
            let asked = asked.filter(|_| status.is_client_error() || status.is_server_error());
            *lock(&http.last) = Answer {
                status: Some(status),
                wait: asked
                    .and_then(|value| asked_wait(value.to_str().ok()?, OffsetDateTime::now_utc())),
            };
            Ok(response.into())
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct SetDns<'a> {
    version: u16,
    #[serde(serialize_with = "keys::text")]
    node_key: NodePublicKey,
    name: &'a str,
    r#type: &'static str,
    value: &'a str,
}

impl CertTask {
    pub(super) async fn order(
        &self,
        name: &str,
        account: PrivatePkcs8KeyDer<'static>,
        previous: Option<&CertificateDer<'static>>,
    ) -> Result<Ordered, Failure> {
        let http = self.http();
        let failure = |err: Error| http.failure(&err);
        let signer = Key::from_pkcs8_der(account.clone_key()).map_err(Failure::storage)?;
        let account = Account::builder_with_http(Box::new(http.clone()))
            .create_from_key(
                (signer, PrivateKeyDer::Pkcs8(account)),
                LetsEncrypt::Production.url().to_owned(),
            )
            .await;
        let (account, _) = account.map_err(failure)?;
        let mut order = place(&account, &http, name, previous)
            .await
            .map_err(failure)?;
        let mut proofs = order.authorizations();
        while let Some(proof) = proofs.next().await {
            let mut proof = proof.map_err(failure)?;
            if proof.status == AuthorizationStatus::Valid {
                continue;
            }
            let challenge = proof.challenge(ChallengeType::Dns01);
            let mut challenge =
                challenge.ok_or_else(|| Failure::unreachable("no DNS challenge was offered"))?;
            let value = challenge.key_authorization().dns_value();
            self.publish_txt(name, &value).await?;
            challenge.set_ready().await.map_err(failure)?;
        }
        let polls = RetryPolicy::new()
            .initial_delay(POLL_INTERVAL)
            .backoff(1.0)
            .timeout(ISSUE_TIMEOUT);
        if order.poll_ready(&polls).await.map_err(failure)? != OrderStatus::Ready {
            return Err(Failure::unreachable("the name was not proven"));
        }
        let (key, request) = signing_request(name).map_err(Failure::unreachable)?;
        order.finalize_csr(&request).await.map_err(failure)?;
        let chain = order.poll_certificate(&polls).await.map_err(failure)?;
        Ok(Ordered { chain, key })
    }

    /// Has the control server answer the authority's question for `name` with `value`.
    async fn publish_txt(&self, name: &str, value: &str) -> Result<(), Failure> {
        let record = format!("_acme-challenge.{name}");
        let map = self.install.borrow().map.clone();
        let map = map.ok_or_else(|| Failure::unreachable("the node left its network"))?;
        let in_tailnet = |ip| map.reaches(ip);
        let looked_up = device_txt(&*self.reach.env, &in_tailnet, &record);
        if let Ok(Some(known)) = timeout(TXT_TIMEOUT, looked_up).await
            && known.iter().any(|known| known == value)
        {
            return Ok(());
        }
        let request = SetDns {
            version: CAPABILITY_VERSION,
            node_key: map.key.public,
            name: &record,
            r#type: "TXT",
            value,
        };
        let asked = async {
            let session = self.reach.open().await?;
            session.call(SET_DNS_PATH, &request, MAX_ANSWER_BYTES).await
        };
        let answer = asked.await.map_err(|err| set_dns_failure(&err))?;
        let read = serde_json::from_slice::<Map<String, Value>>(&answer);
        read.map_err(|_| Failure::unreachable("unreadable answer to set-dns"))?;
        Ok(())
    }

    /// A random moment of the window the authority suggests, else two thirds into the lifetime.
    pub(super) async fn renewal_time(&self, held: &Held) -> SystemTime {
        let window = async {
            let (_, der) = Key::generate_pkcs8()?;
            let account = Account::builder_with_http(Box::new(self.http()))
                .from_parts(String::new(), der, LetsEncrypt::Production.url().to_owned())
                .await?;
            let id = CertificateIdentifier::try_from(&held.leaf);
            let id = id.map_err(|_| Error::Str("certificate identifier"))?;
            let (info, _) = account.renewal_info(&id).await?;
            Ok::<_, Error>(info.suggested_window)
        };
        match timeout(RENEWAL_INFO_TIMEOUT, window).await {
            Ok(Ok(window)) if window.start < window.end => {
                let length = Duration::try_from(window.end - window.start).unwrap_or_default();
                return SystemTime::from(window.start)
                    + length.mul_f64(rand::random_range(0.0..1.0));
            }
            Ok(Ok(_)) => tracing::debug!("[Tailscale] the renewal window is empty"),
            Ok(Err(err)) => tracing::debug!("[Tailscale] no renewal window: {err}"),
            Err(_) => tracing::debug!("[Tailscale] no renewal window in time"),
        }
        let lifetime = held.until.duration_since(held.from).unwrap_or_default();
        held.from + lifetime * 2 / 3
    }
}

/// Names the certificate that is replaced, which rate limits favour, and orders without it once
/// more where the authority or its client will not have that.
async fn place(
    account: &Account,
    http: &Http,
    name: &str,
    previous: Option<&CertificateDer<'static>>,
) -> Result<Order, Error> {
    let names = [Identifier::Dns(name.to_owned())];
    if let Some(id) = previous.and_then(|leaf| CertificateIdentifier::try_from(leaf).ok()) {
        let renewal = NewOrder::new(&names).replaces(id);
        match account.new_order(&renewal).await {
            Err(err) if http.turned_down(&err) => {
                tracing::debug!("[Tailscale] ordering without naming the old certificate");
            }
            placed => return placed,
        }
    }
    account.new_order(&NewOrder::new(&names)).await
}

fn signing_request(name: &str) -> Result<(String, Vec<u8>), rcgen::Error> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new([name.to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    let request = params.serialize_request(&key)?;
    Ok((key.serialize_pem(), request.der().to_vec()))
}

fn set_dns_failure(err: &NodeError) -> Failure {
    let Some(status) = refused_with(err) else {
        return Failure::unreachable(err);
    };
    let fault = match status {
        StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED => MeshHttpsFault::Unsupported,
        StatusCode::TOO_MANY_REQUESTS => MeshHttpsFault::RateLimited,
        _ => MeshHttpsFault::Unreachable,
    };
    Failure::new(
        fault,
        format!("the control server answered set-dns with {status}"),
    )
}
