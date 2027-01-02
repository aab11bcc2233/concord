//! What a client sends first, read before its connection is decrypted or left to the tunnel.

use std::time::Duration;

use concord_common::Undecrypted;
use concord_common::intercept::{InterceptFlow, ModuleName, SERVER_NAME_WAIT};
use tokio::time::{Instant, timeout, timeout_at};

use super::HEAD_WAIT;
use crate::clienthello::{
    ClientHello, HelloError, Peeker, RECORD_TYPE_HANDSHAKE, peek_client_hello,
};

const FIRST_BYTE_WAIT: Duration = Duration::from_secs(5);
const HTTP_METHODS: [&[u8]; 8] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
];

fn looks_like_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| data.starts_with(method))
}

fn may_become_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| method.starts_with(data))
}

pub(super) enum Sniffed {
    /// A TLS record, whose ClientHello is due by the deadline.
    Tls(Instant),
    Http,
    Other(Option<Undecrypted>),
}

/// False for a failed read, which is left to whoever reads next.
pub(super) async fn is_silent(peeker: &mut Peeker, listed: bool, flow: &InterceptFlow) -> bool {
    // A client that said nothing to the read for modules was waited for longer than this already.
    let wait = if flow.module_name == ModuleName::Missing {
        Duration::ZERO
    } else {
        SERVER_NAME_WAIT
    };
    let first = async {
        if listed {
            peeker.fill(1).await
        } else {
            peeker.read_ahead().await
        }
    };
    let read = timeout(wait, first).await;
    if peeker.buf.is_empty() {
        peeker.buf = Vec::new();
    }
    read.is_err()
}

/// What a connection's first bytes begin: a TLS record, an HTTP request, or neither.
pub(super) async fn sniff(peeker: &mut Peeker) -> Sniffed {
    match timeout(FIRST_BYTE_WAIT, peeker.fill(1)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Sniffed::Other(None),
        Err(_) => return Sniffed::Other(Some(Undecrypted::Silent)),
    }
    let deadline = Instant::now() + HEAD_WAIT;
    if peeker.buf.first() == Some(&RECORD_TYPE_HANDSHAKE) {
        return Sniffed::Tls(deadline);
    }
    let method = async {
        while !looks_like_http(&peeker.buf) {
            let more = peeker.buf.len() + 1;
            if !may_become_http(&peeker.buf) {
                return Sniffed::Other(Some(Undecrypted::Foreign));
            }
            if peeker.fill(more).await.is_err() {
                return Sniffed::Other(None);
            }
        }
        Sniffed::Http
    };
    timeout_at(deadline, method)
        .await
        .unwrap_or(Sniffed::Other(Some(Undecrypted::Silent)))
}

pub(super) async fn read_hello(
    peeker: &mut Peeker,
    served: &[&str],
    deadline: Instant,
) -> Result<ClientHello<'static>, Undecrypted> {
    match timeout_at(deadline, peek_client_hello(peeker, served)).await {
        Ok(Ok(hello)) => Ok(hello),
        Ok(Err(HelloError::NotClientHello | HelloError::Io(_))) => Err(Undecrypted::Malformed),
        Err(_) => Err(Undecrypted::Silent),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::engine::ALPN_HTTP1;

    #[test]
    fn http_methods_are_told_by_their_first_bytes() {
        assert!(looks_like_http(b"GET / HTTP/1.1"));
        assert!(looks_like_http(b"OPTIONS *"));
        assert!(!looks_like_http(b"SSH-2.0-OpenSSH_9.9\r\n"));
        assert!(!looks_like_http(b"GE"));
    }

    fn peeker() -> (tokio::io::DuplexStream, Peeker) {
        let (far, near) = tokio::io::duplex(1 << 16);
        (far, Peeker::new(Box::new(near), Vec::new()))
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_first_byte_and_a_slow_hello_are_still_read() {
        let wire = crate::engine_tests::hello("slow.example.test", &["http/1.1"]);
        let (mut far, mut peeker) = peeker();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(4900)).await;
            far.write_all(wire.get(..1).unwrap()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(9)).await;
            far.write_all(wire.get(1..).unwrap()).await.unwrap();
            far
        });
        let Sniffed::Tls(deadline) = sniff(&mut peeker).await else {
            panic!("the first byte was not read");
        };
        let hello = read_hello(&mut peeker, &[ALPN_HTTP1], deadline).await;
        assert_eq!(hello.unwrap().server_name, "slow.example.test");
        drop(writer.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_is_given_up_on_after_five_seconds() {
        let (_far, mut peeker) = peeker();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_no_request_starts_with_are_relayed_at_once() {
        for wire in [&b"\x00\x01"[..], b"GEX"] {
            let (mut far, mut peeker) = peeker();
            far.write_all(wire).await.unwrap();
            let started = Instant::now();
            assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
            assert_eq!(started.elapsed(), Duration::ZERO, "{wire:?}");
        }
        let (mut far, mut peeker) = peeker();
        far.write_all(b"GET").await.unwrap();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(10),
            "a method still arriving"
        );
    }
}
