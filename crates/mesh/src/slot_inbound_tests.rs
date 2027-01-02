use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::super::tests::stub_tunnel;
use super::super::{
    Close, DirReceipts, ExitReason, GenerationEnv, SlotEvent, StartLease, StartRequest,
    TailnetSlot, TunnelUpdate,
};
use crate::launch::Attempt;
use crate::tailnet::Tailnet;
use crate::testing::{AdmissionProbe, Tracked, test_env};
use crate::tunnel::Tunnel;
use concord_common::mesh::{HttpsPermit, MeshLogin};
use concord_common::{
    Address, BoxStream, Dialed, FlowHandler, FlowMeta, InboundInfo, InboundKind, Network, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_tailscale::Certificate;
use concord_tailscale::testing::{Holding, served};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const NAME: &str = "alice.fake.test";
const HOUR: Duration = Duration::from_secs(3600);
const TO: u16 = 9191;

struct Rig {
    tracked: Tracked,
    slot: TailnetSlot,
    probe: Arc<AdmissionProbe>,
    tunnel: Arc<Tunnel>,
}

impl Rig {
    fn starting() -> Self {
        let tracked = Tracked::new();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::new(),
            DirReceipts::default(),
            tracked.tasks.clone(),
        );
        let (attempt, _tasks) = Attempt::new(&tracked.tasks);
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt,
            gen_env: GenerationEnv::new(test_env()),
            lease: StartLease::Current,
        }));
        let tunnel = stub_tunnel(&tracked.tasks, &tracked.tasks.child_token());
        Rig {
            tracked,
            slot,
            probe: Arc::default(),
            tunnel,
        }
    }

    fn ready_with(udp: &[u16]) -> Self {
        let rig = Self::starting();
        rig.commit(udp);
        rig.ready(0);
        assert_eq!(rig.probe.open(), udp.len());
        rig
    }

    fn commit(&self, udp: &[u16]) {
        self.slot.set_inbound(Some(self.probe.inbound(udp)));
    }

    fn tunnel_to(&self, target_ver: u64, update: TunnelUpdate) {
        let _ = self.slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver,
            update,
        });
    }

    fn ready(&self, target_ver: u64) {
        self.tunnel_to(target_ver, TunnelUpdate::Ready(self.tunnel.clone()));
    }

    fn commit_tcp(&self, tcp: &[u16]) {
        let mut inbound = self.probe.inbound(&[]);
        inbound.ports.tcp = tcp.iter().copied().collect();
        self.slot.set_inbound(Some(inbound));
    }

    fn permit(&self, name: &str) {
        let permit = HttpsPermit {
            name: name.into(),
            to: TO,
            protected: true,
        };
        self.slot.permit_https(Some(permit));
    }

    fn certify(&self, left: Duration) {
        let certificate = Certificate {
            served: Some(served(NAME, left)),
            ..Certificate::default()
        };
        self.slot.set_certificate(1, certificate);
    }

    fn has_https(&self) -> bool {
        self.slot.lock_state().inbound.https.open.is_some()
    }
}

#[tokio::test]
async fn a_table_waits_for_the_stack_to_be_ready() {
    let rig = Rig::starting();
    rig.commit(&[53]);
    assert_eq!(rig.probe.opened(), 0);
    rig.ready(0);
    assert_eq!(rig.probe.open(), 1);
}

#[tokio::test]
async fn a_slot_without_a_table_admits_nothing() {
    let rig = Rig::starting();
    rig.ready(0);
    assert_eq!(rig.probe.opened(), 0);
}

#[tokio::test]
async fn a_cleared_target_has_revoked_by_the_time_it_is_applied() {
    let rig = Rig::ready_with(&[53]);
    rig.tunnel_to(1, TunnelUpdate::Cleared);
    assert_eq!(rig.probe.open(), 0);
    rig.ready(1);
    assert_eq!(rig.probe.open(), 1);
}

#[tokio::test]
async fn a_login_target_has_revoked_by_the_time_it_is_applied() {
    let rig = Rig::ready_with(&[53]);
    rig.tunnel_to(
        1,
        TunnelUpdate::NeedsLogin(MeshLogin::Ready("https://login.example".into())),
    );
    assert_eq!(rig.probe.open(), 0);
}

#[tokio::test]
async fn a_rejected_target_revokes_nothing() {
    let rig = Rig::ready_with(&[53]);
    rig.tunnel_to(0, TunnelUpdate::Cleared);
    assert_eq!(rig.probe.open(), 1);
}

#[tokio::test]
async fn closing_a_slot_revokes_before_it_returns() {
    let rig = Rig::ready_with(&[53]);
    let closed = rig.slot.close(Close::Stopped);
    assert_eq!(rig.probe.open(), 0);
    closed.run();
}

#[tokio::test]
async fn a_failed_attempt_revokes_before_the_event_returns() {
    let rig = Rig::ready_with(&[53]);
    let _ = rig.slot.apply(SlotEvent::Fail {
        generation: 1,
        reason: ExitReason::NodeFailed("watch".into()),
    });
    assert_eq!(rig.probe.open(), 0);
}

#[tokio::test]
async fn a_ready_that_comes_after_the_close_admits_nothing() {
    let rig = Rig::starting();
    rig.commit(&[53]);
    rig.slot.close(Close::Stopped).run();
    rig.ready(0);
    assert_eq!(rig.probe.opened(), 0);
}

#[tokio::test]
async fn a_ready_for_an_older_target_admits_nothing() {
    let rig = Rig::starting();
    rig.commit(&[53]);
    rig.tunnel_to(2, TunnelUpdate::Cleared);
    rig.ready(1);
    assert_eq!(rig.probe.opened(), 0);
}

#[tokio::test]
async fn a_new_table_changes_only_the_ports_that_differ() {
    let rig = Rig::ready_with(&[53, 123]);
    rig.commit(&[53, 5353]);
    assert_eq!((rig.probe.opened(), rig.probe.open()), (3, 2));
    rig.commit(&[53, 5353]);
    assert_eq!(rig.probe.opened(), 3);
    rig.commit(&[]);
    assert_eq!(rig.probe.open(), 0);
}

#[tokio::test]
async fn withdrawing_the_table_revokes_and_a_later_ready_admits_nothing() {
    let rig = Rig::ready_with(&[53]);
    rig.slot.set_inbound(None);
    assert_eq!(rig.probe.open(), 0);
    rig.ready(0);
    assert_eq!(rig.probe.opened(), 1);
}

#[tokio::test]
async fn a_stack_that_replaces_the_ready_one_takes_its_entries() {
    let rig = Rig::ready_with(&[53]);
    let next = stub_tunnel(&rig.tracked.tasks, &rig.tracked.tasks.child_token());
    rig.tunnel_to(0, TunnelUpdate::Ready(next));
    assert_eq!((rig.probe.opened(), rig.probe.open()), (2, 1));
}

#[tokio::test]
async fn port_443_is_open_only_while_permit_certificate_and_table_all_allow_it() {
    let rig = Rig::starting();
    rig.commit_tcp(&[TO]);
    rig.ready(0);
    assert!(!rig.has_https());
    rig.permit(NAME);
    assert!(!rig.has_https());
    rig.certify(HOUR);
    assert!(rig.has_https());

    rig.slot.permit_https(None);
    assert!(!rig.has_https(), "a permit taken back");
    rig.permit("bob.fake.test");
    assert!(!rig.has_https(), "a permit for another name");
    rig.permit(NAME);
    assert!(rig.has_https());

    rig.commit_tcp(&[80]);
    assert!(!rig.has_https(), "a port that peers may not reach");
    rig.commit_tcp(&[TO, 443]);
    assert!(!rig.has_https(), "a port 443 of the user's own");
    rig.commit_tcp(&[TO]);
    assert!(rig.has_https());

    rig.certify(Duration::ZERO);
    assert!(!rig.has_https(), "a certificate that ended");
    rig.certify(HOUR);
    assert!(rig.has_https());
    rig.slot.set_certificate(1, Certificate::default());
    assert!(!rig.has_https(), "a certificate taken out of use");
}

struct Relayed {
    to: Address,
    stream: BoxStream,
    dialed: Option<Dialed>,
}

/// Tells of each stream it is to relay from a socket of the device's own.
struct Relay(mpsc::UnboundedSender<Relayed>);

impl FlowHandler for Relay {
    fn handle_tcp(&self, _: FlowMeta, _: BoxStream) {}

    fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}

    fn handle_tcp_fixed(
        &self,
        meta: FlowMeta,
        stream: BoxStream,
        _: CancellationToken,
        dialed: Option<Dialed>,
    ) {
        let _ = self.0.send(Relayed {
            to: meta.dst,
            stream,
            dialed,
        });
    }
}

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
const DEVICE: i64 = 2;

/// Port 443 of a slot, and what comes through it.
struct Visits {
    rig: Rig,
    front: Arc<dyn FlowHandler>,
    relayed: mpsc::UnboundedReceiver<Relayed>,
    holding: Holding,
    scope: CancellationToken,
}

impl Visits {
    fn open() -> Self {
        let rig = Rig::starting();
        rig.commit_tcp(&[TO]);
        rig.ready(0);
        rig.permit(NAME);
        rig.certify(HOUR);
        let (told, relayed) = mpsc::unbounded_channel();
        let relay: Arc<dyn FlowHandler> = Arc::new(Relay(told));
        let holding = Holding::default();
        holding.set(PEER, Some((DEVICE, 1)));
        let front = {
            let state = rig.slot.lock_state();
            let https = &state.inbound.https;
            let door = https.open.clone().unwrap();
            let holders = Some(holding.holders());
            door.front(&relay, &rig.tracked.tasks, holders, &https.visitors)
        };
        Self {
            rig,
            front: front.unwrap(),
            relayed,
            holding,
            scope: CancellationToken::new(),
        }
    }

    fn knock(&self, port: u16) -> DuplexStream {
        let (client, far) = duplex(1 << 16);
        let meta = FlowMeta {
            network: Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Tailscale),
            src: SocketAddr::new(PEER, 50000),
            dst: Address::Socket(SocketAddr::from(([100, 64, 0, 1], port))),
            dscp: 0,
        };
        let scope = self.scope.child_token();
        self.front
            .handle_tcp_fixed(meta, Box::new(far), scope, None);
        client
    }

    async fn relayed(&mut self) -> Relayed {
        let relayed = tokio::time::timeout(Duration::from_secs(10), self.relayed.recv());
        relayed.await.expect("a relayed stream").unwrap()
    }

    async fn shake(&mut self, client: DuplexStream) -> (BoxStream, Relayed) {
        let options = TlsOptions {
            skip_cert_verify: true,
            ..TlsOptions::default()
        };
        let connector = TlsConnector::new(options, TrustStore::new(&[], Vec::new())).unwrap();
        let client = connector.connect(Box::new(client), NAME).await.unwrap();
        (Box::new(client), self.relayed().await)
    }

    /// What the relay does for a visitor: dials the service, and hands over the connection.
    async fn visit(&mut self) -> Visit {
        let client = self.knock(443);
        let (_, relayed) = self.shake(client).await;
        let (socket, service) = dial().await;
        let ends = ends(&socket);
        let dialed = relayed.dialed.map(|dialed| dialed(Box::new(socket)));
        Visit {
            ends,
            stream: dialed.map(Option::unwrap),
            _service: service,
        }
    }

    fn is_same_user(&self, (source, target): Ends) -> bool {
        self.rig.slot.is_same_user(source, target)
    }
}

type Ends = (SocketAddr, SocketAddr);

struct Visit {
    ends: Ends,
    stream: Option<BoxStream>,
    _service: TcpStream,
}

/// A connection to a service on loopback, and the service's end of it.
#[allow(
    clippy::disallowed_methods,
    reason = "the service and its caller are on loopback"
)]
async fn dial() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (dialed, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (dialed.unwrap(), accepted.unwrap().0)
}

fn ends(socket: &TcpStream) -> Ends {
    (socket.local_addr().unwrap(), socket.peer_addr().unwrap())
}

#[tokio::test]
async fn port_443_leads_to_the_permitted_port_by_tls_alone() {
    let mut visits = Visits::open();
    let mut plain = visits.knock(443);
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut answer = Vec::new();
    // The end of the connection comes as an error or as nothing more to read.
    let _ = plain.read_to_end(&mut answer).await;
    assert!(!answer.starts_with(b"HTTP"));
    assert!(visits.relayed.try_recv().is_err());

    let client = visits.knock(443);
    let (mut client, mut relayed) = visits.shake(client).await;
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    assert_eq!(relayed.to.port(), TO);
    let mut got = [0; 4];
    relayed.stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
}

#[tokio::test]
async fn a_visitor_of_the_same_user_is_known_by_both_ends_while_connected() {
    let mut visits = Visits::open();
    let visit = visits.visit().await;
    let (source, target) = visit.ends;
    assert!(visits.is_same_user((source, target)));
    let mapped = |addr: SocketAddr| {
        let IpAddr::V4(ip) = addr.ip() else {
            panic!("not IPv4");
        };
        SocketAddr::new(ip.to_ipv6_mapped().into(), addr.port())
    };
    assert!(visits.is_same_user((mapped(source), mapped(target))));

    let (program, _service) = dial().await;
    assert!(
        !visits.is_same_user(ends(&program)),
        "a program of this device"
    );
    let elsewhere = SocketAddr::new(target.ip(), target.port() ^ 1);
    assert!(!visits.is_same_user((source, elsewhere)), "another service");

    drop(visit.stream);
    assert!(
        !visits.is_same_user((source, target)),
        "a closed connection"
    );
}

#[tokio::test]
async fn a_visitor_is_not_known_once_its_address_has_changed_hands() {
    let mut visits = Visits::open();
    let visit = visits.visit().await;
    for (held, why) in [
        (None, "left the tailnet or its user"),
        (Some((DEVICE + 1, 1)), "another device"),
        (Some((DEVICE, 2)), "away and back"),
    ] {
        visits.holding.set(PEER, held);
        assert!(!visits.is_same_user(visit.ends), "{why}");
        visits.holding.set(PEER, Some((DEVICE, 1)));
        assert!(visits.is_same_user(visit.ends));
    }
}

#[tokio::test]
async fn a_visitor_is_judged_by_who_held_its_address_before_the_handshake() {
    let mut visits = Visits::open();
    visits.holding.set(PEER, None);
    let client = visits.knock(443);
    visits.holding.set(PEER, Some((DEVICE, 2)));
    let (_, relayed) = visits.shake(client).await;
    assert!(relayed.dialed.is_none());
}

#[tokio::test]
async fn a_visitor_is_not_known_once_port_443_no_longer_admits_it() {
    let mut visits = Visits::open();
    let visit = visits.visit().await;
    assert!(visits.is_same_user(visit.ends));
    visits.scope.cancel();
    assert!(!visits.is_same_user(visit.ends));
}

#[tokio::test]
async fn a_visitor_at_the_ends_of_another_is_refused() {
    let mut visits = Visits::open();
    let (socket, _service) = dial().await;
    let socket = socket.into_std().unwrap();
    let twin = socket.try_clone().unwrap();
    let mut taken = Vec::new();
    for socket in [socket, twin] {
        let client = visits.knock(443);
        let (_, relayed) = visits.shake(client).await;
        let socket = TcpStream::from_std(socket).unwrap();
        taken.push(relayed.dialed.unwrap()(Box::new(socket)));
    }
    assert!(taken[0].is_some() && taken[1].is_none());
}

#[tokio::test]
async fn a_visitor_of_the_plain_port_is_never_listed() {
    let mut visits = Visits::open();
    let _client = visits.knock(TO);
    let relayed = visits.relayed().await;
    assert_eq!(relayed.to.port(), TO);
    assert!(relayed.dialed.is_none());
}
