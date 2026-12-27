// `Stream`: a TLS connection over any byte stream.

package tls

import { Debug, Formatter, Error as FmtError } from "fmt"
import io from "io"
import { Reader, Writer, BlockingReader, BlockingWriter } from "io"
import task from "task"

/// Bytes asked of the underlying stream per read: several records, so a
/// bulk download takes few system calls.
const READ_CHUNK: uint = 64 * 1024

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
    internal async func handshake(inner: S, conn: Connection) -> (Stream<S>, error<Error>) {
        var s = Stream.new(inner, conn)
        loop {
            s.sendPending().await?
            if !s.conn.isHandshaking() {
                break
            }
            let n = s.io.read(s.buf.asMutSlice()).await?
            if n == 0 {
                return (nil, io.Error.fromStatic(io.ErrorKind.UnexpectedEof, "connection closed during the TLS handshake"))
            }
            let err = s.conn.receive(&s.buf[0..n])
            if err != nil {
                let _ = s.sendPending().await
                return (nil, err)
            }
        }
        s
    }

    async func sendPending(&mut self) -> error<Error> {
        if self.conn.hasOutput() {
            self.io.writeAll(self.conn.pendingOutput()).await?
            self.conn.clearOutput()
            self.io.flush().await?
        }
    }
}

implement<S: Reader + Writer> Reader for Stream<S> {
    async func read(&mut self, buf: &mut [uint8]) -> (uint, error<io.Error>) {
        loop {
            if self.conn.hasPlaintext() {
                return self.conn.readPlaintext(buf)
            }
            if self.conn.isPeerClosed() || buf.len() == 0 {
                return 0
            }
            let n = self.io.read(self.buf.asMutSlice()).await?
            if n == 0 {
                return (nil, Error.closedWithoutNotify())
            }
            let received = self.conn.receive(&self.buf[0..n])
            // Alerts and KeyUpdate replies go out either way.
            self.sendPending().await?
            received?
        }
    }
}

implement<S: Reader + Writer> Writer for Stream<S> {
    async func write(&mut self, buf: &[uint8]) -> (uint, error<io.Error>) {
        if buf.isEmpty() {
            return 0
        }
        self.conn.writePlaintext(buf)?
        self.sendPending().await?
        buf.len()
    }

    async func flush(&mut self) -> error<io.Error> {
        self.io.flush().await?
    }

    async func close(&mut self) -> error<io.Error> {
        self.conn.close()
        self.sendPending().await?
        self.io.close().await?
    }
}

implement ClientConfig {
    /// Runs a client handshake with `serverName` over `io`.
    public async func connect<S: Reader + Writer>(&self, serverName: &string, io: S) -> (Stream<S>, error<Error>) {
        let conn = Connection.client(self, serverName)?
        Stream.handshake(io, conn).await?
    }

    /// `connect` for blocking streams.
    public func connectBlocking<S: BlockingReader + BlockingWriter>(&self, serverName: &string, io: S) -> (Stream<S>, error<Error>) {
        let conn = Connection.client(self, serverName)?
        Stream.handshakeBlocking(io, conn)?
    }
}

implement ServerConfig {
    /// Runs a server handshake over `io`, failing with `TimedOut` after
    /// the handshake timeout.
    public async func accept<S: Reader + Writer>(&self, io: S) -> (Stream<S>, error<Error>) {
        let conn = Connection.server(self)
        let (result, err) = task.timeout(self.inner.handshakeTimeout, Stream.handshake(io, conn)).await
        if err != nil { return (nil, Error.timedOut()) }
        result?
    }

    /// `accept` for blocking streams. The handshake timeout isn't applied:
    /// set a read timeout on the socket instead.
    public func acceptBlocking<S: BlockingReader + BlockingWriter>(&self, io: S) -> (Stream<S>, error<Error>) {
        Stream.handshakeBlocking(io, Connection.server(self))?
    }
}

// ----------------------------------------------------------------------
// Blocking
// ----------------------------------------------------------------------

implement<S: BlockingReader + BlockingWriter> Stream<S> {
    internal func handshakeBlocking(inner: S, conn: Connection) -> (Stream<S>, error<Error>) {
        var s = Stream.new(inner, conn)
        loop {
            s.sendPendingBlocking()?
            if !s.conn.isHandshaking() {
                break
            }
            let n = s.io.readBlocking(s.buf.asMutSlice())?
            if n == 0 {
                return (nil, io.Error.fromStatic(io.ErrorKind.UnexpectedEof, "connection closed during the TLS handshake"))
            }
            let err = s.conn.receive(&s.buf[0..n])
            if err != nil {
                let _ = s.sendPendingBlocking()
                return (nil, err)
            }
        }
        s
    }

    func sendPendingBlocking(&mut self) -> error<Error> {
        if self.conn.hasOutput() {
            self.io.writeAllBlocking(self.conn.pendingOutput())?
            self.conn.clearOutput()
            self.io.flushBlocking()?
        }
    }

    /// Sends `close_notify`. The underlying stream stays open.
    public func closeBlocking(&mut self) -> error<io.Error> {
        self.conn.close()
        self.sendPendingBlocking()?
    }
}

implement<S: BlockingReader + BlockingWriter> BlockingReader for Stream<S> {
    func readBlocking(&mut self, buf: &mut [uint8]) -> (uint, error<io.Error>) {
        loop {
            if self.conn.hasPlaintext() {
                return self.conn.readPlaintext(buf)
            }
            if self.conn.isPeerClosed() || buf.len() == 0 {
                return 0
            }
            let n = self.io.readBlocking(self.buf.asMutSlice())?
            if n == 0 {
                return (nil, Error.closedWithoutNotify())
            }
            let received = self.conn.receive(&self.buf[0..n])
            self.sendPendingBlocking()?
            received?
        }
    }
}

implement<S: BlockingReader + BlockingWriter> BlockingWriter for Stream<S> {
    func writeBlocking(&mut self, buf: &[uint8]) -> (uint, error<io.Error>) {
        if buf.isEmpty() {
            return 0
        }
        self.conn.writePlaintext(buf)?
        self.sendPendingBlocking()?
        buf.len()
    }

    func flushBlocking(&mut self) -> error<io.Error> {
        self.io.flushBlocking()?
    }
}

implement<S> Debug for Stream<S> {
    func fmt(&self, f: &mut Formatter) -> error<FmtError> {
        Debug.fmt(&self.conn, f)?
    }
}
