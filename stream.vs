// `Stream`: a TLS connection over any byte stream.

package tls

import { Debug, Formatter, Result as FmtResult } from "fmt"
import io from "io"
import { Reader, Writer, BlockingReader, BlockingWriter } from "io"
import task from "task"

const READ_CHUNK: uint = 18 * 1024

/// A TLS connection over `S`, after the handshake. Read and write it like
/// `S`; `close` sends `close_notify` before closing `S`.
///
/// Errors from reading and writing are `io.Error`s: `InvalidData` for TLS
/// problems (with the TLS error's message), `UnexpectedEof` when the peer
/// hung up without `close_notify`.
public struct Stream<S> {
    io: S
    conn: Connection
    buf: Vec<uint8>
}

implement<S> Stream<S> {
    /// What was agreed in the handshake.
    public func info(&self) -> &ConnectionInfo { self.conn.info().unwrap() }

    /// The underlying stream.
    public func getRef(&self) -> &S { &self.io }

    /// The underlying stream. Reading or writing it directly breaks the
    /// TLS connection.
    public func getMut(&mut self) -> &mut S { &mut self.io }

    /// The underlying stream, giving up TLS without `close_notify`.
    public func intoInner(self) -> S { self.io }

    /// The sans-I/O connection inside.
    public func connection(&self) -> &Connection { &self.conn }

    func new(inner: S, conn: Connection) -> Stream<S> {
        var buf: Vec<uint8> = Vec.new()
        buf.resize(READ_CHUNK, 0)
        Stream { io: inner, conn, buf }
    }
}

// ----------------------------------------------------------------------
// Async
// ----------------------------------------------------------------------

implement<S: Reader + Writer> Stream<S> {
    /// Runs the handshake for `conn` over `io`.
    internal async func handshake(inner: S, conn: Connection) -> Result<Stream<S>> {
        var s = Stream.new(inner, conn)
        loop {
            s.sendPending().await?
            if !s.conn.isHandshaking() {
                break
            }
            let n = match s.io.read(s.buf.asMutSlice()).await {
                Ok(n) => n
                Err(e) => return Err(Error.fromIo(e))
            }
            if n == 0 {
                return Err(Error.fromIo(io.Error.fromStatic(io.ErrorKind.UnexpectedEof, "connection closed during the TLS handshake")))
            }
            if let Err(e) = s.conn.receive(&s.buf[0..n]) {
                let _ = s.sendPending().await
                return Err(e)
            }
        }
        Ok(s)
    }

    async func sendPending(&mut self) -> Result<()> {
        if self.conn.hasOutput() {
            let out = self.conn.takeOutput()
            if let Err(e) = self.io.writeAll(out.asSlice()).await {
                return Err(Error.fromIo(e))
            }
            if let Err(e) = self.io.flush().await {
                return Err(Error.fromIo(e))
            }
        }
        Ok(())
    }
}

implement<S: Reader + Writer> Reader for Stream<S> {
    async func read(&mut self, buf: &mut [uint8]) -> io.Result<uint> {
        loop {
            if self.conn.hasPlaintext() {
                return Ok(self.conn.readPlaintext(buf))
            }
            if self.conn.isPeerClosed() || buf.len() == 0 {
                return Ok(0)
            }
            let n = self.io.read(self.buf.asMutSlice()).await?
            if n == 0 {
                return Err(Error.closedWithoutNotify().toIo())
            }
            let received = self.conn.receive(&self.buf[0..n])
            // Alerts and KeyUpdate replies go out either way.
            if let Err(e) = self.sendPending().await {
                return Err(e.toIo())
            }
            if let Err(e) = received {
                return Err(e.toIo())
            }
        }
    }
}

implement<S: Reader + Writer> Writer for Stream<S> {
    async func write(&mut self, buf: &[uint8]) -> io.Result<uint> {
        if buf.isEmpty() {
            return Ok(0)
        }
        if let Err(e) = self.conn.writePlaintext(buf) {
            return Err(e.toIo())
        }
        if let Err(e) = self.sendPending().await {
            return Err(e.toIo())
        }
        Ok(buf.len())
    }

    async func flush(&mut self) -> io.Result<()> {
        self.io.flush().await
    }

    async func close(&mut self) -> io.Result<()> {
        self.conn.close()
        if let Err(e) = self.sendPending().await {
            return Err(e.toIo())
        }
        self.io.close().await
    }
}

implement ClientConfig {
    /// Runs a client handshake with `serverName` over `io`.
    public async func connect<S: Reader + Writer>(&self, serverName: &string, io: S) -> Result<Stream<S>> {
        let conn = Connection.client(self, serverName)?
        Stream.handshake(io, conn).await
    }

    /// `connect` for blocking streams.
    public func connectBlocking<S: BlockingReader + BlockingWriter>(&self, serverName: &string, io: S) -> Result<Stream<S>> {
        let conn = Connection.client(self, serverName)?
        Stream.handshakeBlocking(io, conn)
    }
}

implement ServerConfig {
    /// Runs a server handshake over `io`, failing with `TimedOut` after
    /// the handshake timeout.
    public async func accept<S: Reader + Writer>(&self, io: S) -> Result<Stream<S>> {
        let conn = Connection.server(self)
        match task.timeout(self.inner.handshakeTimeout, Stream.handshake(io, conn)).await {
            Ok(r) => r
            Err(_) => Err(Error.timedOut())
        }
    }

    /// `accept` for blocking streams. The handshake timeout isn't applied:
    /// set a read timeout on the socket instead.
    public func acceptBlocking<S: BlockingReader + BlockingWriter>(&self, io: S) -> Result<Stream<S>> {
        Stream.handshakeBlocking(io, Connection.server(self))
    }
}

// ----------------------------------------------------------------------
// Blocking
// ----------------------------------------------------------------------

implement<S: BlockingReader + BlockingWriter> Stream<S> {
    internal func handshakeBlocking(inner: S, conn: Connection) -> Result<Stream<S>> {
        var s = Stream.new(inner, conn)
        loop {
            s.sendPendingBlocking()?
            if !s.conn.isHandshaking() {
                break
            }
            let n = match s.io.readBlocking(s.buf.asMutSlice()) {
                Ok(n) => n
                Err(e) => return Err(Error.fromIo(e))
            }
            if n == 0 {
                return Err(Error.fromIo(io.Error.fromStatic(io.ErrorKind.UnexpectedEof, "connection closed during the TLS handshake")))
            }
            if let Err(e) = s.conn.receive(&s.buf[0..n]) {
                let _ = s.sendPendingBlocking()
                return Err(e)
            }
        }
        Ok(s)
    }

    func sendPendingBlocking(&mut self) -> Result<()> {
        if self.conn.hasOutput() {
            let out = self.conn.takeOutput()
            if let Err(e) = self.io.writeAllBlocking(out.asSlice()) {
                return Err(Error.fromIo(e))
            }
            if let Err(e) = self.io.flushBlocking() {
                return Err(Error.fromIo(e))
            }
        }
        Ok(())
    }

    /// Sends `close_notify`. The underlying stream stays open.
    public func closeBlocking(&mut self) -> io.Result<()> {
        self.conn.close()
        match self.sendPendingBlocking() {
            Ok(()) => Ok(())
            Err(e) => Err(e.toIo())
        }
    }
}

implement<S: BlockingReader + BlockingWriter> BlockingReader for Stream<S> {
    func readBlocking(&mut self, buf: &mut [uint8]) -> io.Result<uint> {
        loop {
            if self.conn.hasPlaintext() {
                return Ok(self.conn.readPlaintext(buf))
            }
            if self.conn.isPeerClosed() || buf.len() == 0 {
                return Ok(0)
            }
            let n = self.io.readBlocking(self.buf.asMutSlice())?
            if n == 0 {
                return Err(Error.closedWithoutNotify().toIo())
            }
            let received = self.conn.receive(&self.buf[0..n])
            if let Err(e) = self.sendPendingBlocking() {
                return Err(e.toIo())
            }
            if let Err(e) = received {
                return Err(e.toIo())
            }
        }
    }
}

implement<S: BlockingReader + BlockingWriter> BlockingWriter for Stream<S> {
    func writeBlocking(&mut self, buf: &[uint8]) -> io.Result<uint> {
        if buf.isEmpty() {
            return Ok(0)
        }
        if let Err(e) = self.conn.writePlaintext(buf) {
            return Err(e.toIo())
        }
        if let Err(e) = self.sendPendingBlocking() {
            return Err(e.toIo())
        }
        Ok(buf.len())
    }

    func flushBlocking(&mut self) -> io.Result<()> {
        self.io.flushBlocking()
    }
}

implement<S> Debug for Stream<S> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        Debug.fmt(&self.conn, f)
    }
}
