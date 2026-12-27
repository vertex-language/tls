/// TLS 1.3 for Vertex, in Vertex: clients, servers, and a sans-I/O core.
///
/// Most programs never import this: `http` speaks HTTPS by default, and
/// takes a `tls.ServerConfig` to serve it. Import `tls` to set roots, ALPN,
/// client certificates, or to secure a protocol other than HTTP.
///
/// ```vertex
/// import tls from "tls"
///
/// var stream = tls.connect("example.com:443").await?
/// stream.writeAll(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await?
/// let page = stream.readText().await?
/// ```
///
/// Defaults: TLS 1.3 only; X25519MLKEM768, X25519, P-256 and P-384, in
/// that order; AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; the OS's
/// trusted roots; names checked against subject alternative names only.
package tls

import io from "io"
import { HostPort, Host, TcpListener, TcpStream } from "net"

/// Connects to `addr` (`host:port`) with the default settings.
public async func connect(addr: &string) -> (Stream<TcpStream>, error<Error>) {
    connectWith(addr, ClientConfig.new()).await?
}

/// Connects to `addr` (`host:port`) with `config`. The host is the name
/// checked against the server's certificate and sent as SNI.
public async func connectWith(addr: &string, config: ClientConfig) -> (Stream<TcpStream>, error<Error>) {
    let hp = parseAddress(addr)?
    let tcp = TcpStream.connect(hp.clone()).await?
    let name = format("{}", hp.host())
    config.connect(name.asStr(), tcp).await?
}

/// `connect` for blocking code.
public func connectBlocking(addr: &string) -> (Stream<TcpStream>, error<Error>) {
    connectWithBlocking(addr, ClientConfig.new())?
}

/// `connectWith` for blocking code.
public func connectWithBlocking(addr: &string, config: ClientConfig) -> (Stream<TcpStream>, error<Error>) {
    let hp = parseAddress(addr)?
    let tcp = TcpStream.connectBlocking(hp.clone())?
    let name = format("{}", hp.host())
    config.connectBlocking(name.asStr(), tcp)?
}

/// Listens on `addr` and accepts TLS connections with `config`.
public async func listen(addr: &string, config: ServerConfig) -> (Listener<TcpListener>, error<Error>) {
    Listener.new(TcpListener.bind(addr).await?, config)
}

func parseAddress(addr: &string) -> (HostPort, error<Error>) {
    let (hostPort, err) = addr.parse<HostPort>()
    if err != nil {
        return (nil, Error.local("tls: address must be host:port"))
    }
    hostPort
}
