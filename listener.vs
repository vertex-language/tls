// `Listener`: accepts TLS connections from any `net.Listener`.

package tls

import io from "io"
import net from "net"
import { AtomicUint64, Ordering } from "sync/atomic"

/// Wraps a `net.Listener` so `accept` returns TLS streams, and is itself a
/// `net.Listener`. A client whose handshake fails or times out is dropped
/// and counted; `accept` goes on to the next one.
///
/// Handshakes run one at a time, each bounded by the handshake timeout.
/// Servers that need many concurrent handshakes accept on the inner
/// listener and call `ServerConfig.accept` in a task per connection, as
/// `http.serveTls` does.
public struct Listener<L> {
    inner: L
    config: ServerConfig
    failed: AtomicUint64
}

implement<L: net.Listener> Listener<L> {
    /// TLS on top of `inner`.
    public func new(inner: L, config: ServerConfig) -> Listener<L> {
        Listener { inner, config, failed: AtomicUint64.new(0) }
    }

    /// How many handshakes have failed.
    public func failedHandshakes(&self) -> uint64 { self.failed.load(Ordering.Relaxed) }

    /// The inner listener.
    public func getRef(&self) -> &L { &self.inner }
}

implement<L: net.Listener> net.Listener for Listener<L> {
    type Stream = Stream<L.Stream>
    type Address = L.Address

    /// Waits for a client and runs its handshake.
    async func accept(&self) -> (Stream<L.Stream>, L.Address, error<io.Error>) {
        loop {
            let (stream, address) = self.inner.accept().await?
            match self.config.accept(stream).await {
                Ok(s) => return (s, address)
                Err(_) => {
                    let _ = self.failed.fetchAdd(1, Ordering.Relaxed)
                }
            }
        }
    }

    func localAddress(&self) -> (L.Address, error<io.Error>) { self.inner.localAddress()? }
}
