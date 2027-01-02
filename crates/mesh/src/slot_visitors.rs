//! Which of this device's loopback connections carry a visitor of port 443.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use concord_common::addr::unmap_socket;
use concord_common::sync::lock;
use concord_common::{BoxStream, Dialed, IoSide, Stream};
use concord_tailscale::{Holder, Holders};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

type Ends = (SocketAddr, SocketAddr);

/// `holder` is read before the TLS handshake, which only the device it names can then finish.
#[derive(Clone)]
pub(super) struct Visitor {
    pub(super) addr: IpAddr,
    pub(super) holder: Holder,
    pub(super) holders: Holders,
    pub(super) scope: CancellationToken,
}

#[derive(Default)]
pub(super) struct Visitors(Mutex<HashMap<Ends, Visitor>>);

impl Visitors {
    /// The admission is read last: it ends before a call that takes the permit back returns.
    pub(super) fn is_same_user(&self, source: SocketAddr, target: SocketAddr) -> bool {
        let ends = (unmap_socket(source), unmap_socket(target));
        let visitor = lock(&self.0).get(&ends).cloned();
        visitor.is_some_and(|visitor| {
            visitor.holders.holder(visitor.addr) == Some(visitor.holder)
                && !visitor.scope.is_cancelled()
        })
    }

    /// Refuses a connection whose ends are listed: it would pass for the visitor they belong to.
    pub(super) fn list(self: &Arc<Self>, visitor: Visitor) -> Dialed {
        let visitors = self.clone();
        Box::new(move |inner| {
            let Some(ends) = ends(&inner) else {
                return Some(inner);
            };
            let listed = match lock(&visitors.0).entry(ends) {
                Entry::Occupied(_) => false,
                Entry::Vacant(free) => {
                    free.insert(visitor);
                    true
                }
            };
            listed.then(|| {
                let listing = Listing { visitors, ends };
                Box::new(Visited {
                    _listing: listing,
                    inner,
                }) as BoxStream
            })
        })
    }
}

fn ends(stream: &BoxStream) -> Option<Ends> {
    let socket = stream.tcp(IoSide::Read)?;
    let (source, target) = (socket.local_addr().ok()?, socket.peer_addr().ok()?);
    Some((unmap_socket(source), unmap_socket(target)))
}

struct Listing {
    visitors: Arc<Visitors>,
    ends: Ends,
}

impl Drop for Listing {
    fn drop(&mut self) {
        lock(&self.visitors.0).remove(&self.ends);
    }
}

/// Fields drop in order: a program that gets the port next must not find it listed.
struct Visited {
    _listing: Listing,
    inner: BoxStream,
}

impl AsyncRead for Visited {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Visited {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl Stream for Visited {
    concord_common::stream_policy!(inner;
        forward: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, write_closed, direct;
        default: into_tcp, into_split);
}
