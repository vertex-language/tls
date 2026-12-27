package tls_tests

import io from "io"
import { Reader, Writer } from "io"
import task from "task"
import net from "net"
import { TcpStream } from "net"
import tls from "tls"
import { CipherSuite, ClientAuth, ClientConfig, Connection, ErrorKind, Group, ServerConfig } from "tls"
import testing from "tls/testing"
import x509 from "crypto/x509"

func text(bytes: &[uint8]) -> string {
    string.fromUtf8Lossy(bytes).intoOwned()
}

/// Moves bytes between two connections until neither has anything to say.
func pump(client: &mut Connection, server: &mut Connection) -> error<tls.Error> {
    var rounds = 0
    loop {
        rounds += 1
        assert(rounds < 20)
        let toServer = client.takeOutput()
        let toClient = server.takeOutput()
        if toServer.isEmpty() && toClient.isEmpty() {
            return
        }
        if !toServer.isEmpty() {
            server.receive(toServer.asSlice())?
        }
        if !toClient.isEmpty() {
            client.receive(toClient.asSlice())?
        }
    }
}

func roundTrip(client: &mut Connection, server: &mut Connection) {
    client.writePlaintext(b"ping").unwrap()
    pump(client, server).unwrap()
    var buf: [uint8; 64] = [0; 64]
    let n = server.readPlaintext(&mut buf)
    assertEq(text(&buf[0..n]), "ping")
    server.writePlaintext(b"pong").unwrap()
    pump(client, server).unwrap()
    let m = client.readPlaintext(&mut buf)
    assertEq(text(&buf[0..m]), "pong")
}

@test
func handshakeWithDefaults() {
    let ca = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"]))
    let client = ClientConfig.new().withRoots(ca.roots())
    var c = Connection.client(&client, "localhost").unwrap()
    var s = Connection.server(&server)
    pump(&mut c, &mut s).unwrap()
    assert(!c.isHandshaking())
    assert(!s.isHandshaking())
    let info = c.info().unwrap()
    assertEq(info.group(), Group.X25519MlKem768)
    assertEq(info.cipherSuite(), CipherSuite.Aes128GcmSha256)
    assertEq(info.peerCertificates().len(), 1)
    assertEq(s.info().unwrap().serverName(), Some("localhost"))
    roundTrip(&mut c, &mut s)

    // close_notify ends the stream cleanly.
    c.close()
    pump(&mut c, &mut s).unwrap()
    assert(s.isPeerClosed())
}

@test
func everySuiteAndGroup() {
    let ca = testing.Authority.new()
    let id = ca.issue(&["127.0.0.1"])
    for suite in [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384, CipherSuite.ChaCha20Poly1305Sha256].iter() {
        for group in [Group.X25519MlKem768, Group.X25519, Group.P256, Group.P384].iter() {
            let server = ServerConfig.new(id.clone()).withCipherSuites(&[*suite]).withGroups(&[*group])
            let client = ClientConfig.new().withRoots(ca.roots()).withCipherSuites(&[*suite]).withGroups(&[*group])
            var c = Connection.client(&client, "127.0.0.1").unwrap()
            var s = Connection.server(&server)
            pump(&mut c, &mut s).unwrap()
            assertEq(c.info().unwrap().cipherSuite(), *suite)
            assertEq(s.info().unwrap().group(), *group)
            roundTrip(&mut c, &mut s)
        }
    }
}

@test
func helloRetryRequest() {
    // The client's shares (hybrid, X25519) don't suit a P-384-only server.
    let ca = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"])).withGroups(&[Group.P384])
    let client = ClientConfig.new().withRoots(ca.roots())
    var c = Connection.client(&client, "localhost").unwrap()
    var s = Connection.server(&server)
    pump(&mut c, &mut s).unwrap()
    assertEq(c.info().unwrap().group(), Group.P384)
    roundTrip(&mut c, &mut s)
}

@test
func alpnAndSni() {
    let ca = testing.Authority.new()
    let set = tls.CertificateSet.new().with(ca.issue(&["a.test"])).with(ca.issue(&["b.test"]))
    let server = ServerConfig.new(set).withAlpn(&["h2", "http/1.1"])
    let client = ClientConfig.new().withRoots(ca.roots()).withAlpn(&["http/1.1"])
    var c = Connection.client(&client, "b.test").unwrap()
    var s = Connection.server(&server)
    pump(&mut c, &mut s).unwrap()
    assertEq(c.info().unwrap().alpn(), Some("http/1.1"))
    assertEq(c.info().unwrap().peerCertificates()[0].dnsNames()[0], "b.test")

    // No protocol in common: refused.
    let other = ClientConfig.new().withRoots(ca.roots()).withAlpn(&["spdy/3"])
    var c2 = Connection.client(&other, "a.test").unwrap()
    var s2 = Connection.server(&server)
    let err = pump(&mut c2, &mut s2).unwrapErr()
    assertEq(err.kind(), ErrorKind.HandshakeFailed)
}

@test
func untrustedAndWrongName() {
    let ca = testing.Authority.new()
    let otherCa = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"]))

    let wrongRoots = ClientConfig.new().withRoots(otherCa.roots())
    var c = Connection.client(&wrongRoots, "localhost").unwrap()
    var s = Connection.server(&server)
    let err = pump(&mut c, &mut s).unwrapErr()
    assertEq(err.kind(), ErrorKind.BadCertificate)
    assertEq(err.certificateError().unwrap().kind(), x509.ErrorKind.UnknownIssuer)
    // As an `io.Error` (what `Reader` returns) it keeps the TLS error.
    let asIo = err.toIo()
    assertEq(asIo.kind(), io.ErrorKind.InvalidData)
    let back = tls.Error.fromIo(asIo)
    assertEq(back.kind(), ErrorKind.BadCertificate)
    assertEq(back.certificateError().unwrap().kind(), x509.ErrorKind.UnknownIssuer)
    assertEq(tls.Error.fromIo(io.Error.other("reset")).kind(), ErrorKind.Io)
    // The server hears about it as an alert.
    let serverErr = s.receive(c.takeOutput().asSlice()).unwrapErr()
    assertEq(serverErr.kind(), ErrorKind.AlertReceived)
    assertEq(serverErr.alert(), Some("unknown_ca"))

    let client = ClientConfig.new().withRoots(ca.roots())
    var c2 = Connection.client(&client, "example.com").unwrap()
    var s2 = Connection.server(&server)
    let err2 = pump(&mut c2, &mut s2).unwrapErr()
    assertEq(err2.certificateError().unwrap().kind(), x509.ErrorKind.NameMismatch)
}

@test
func mutualTls() {
    let ca = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"])).withClientAuth(ClientAuth.Required(ca.roots()))

    let withCert = ClientConfig.new().withRoots(ca.roots()).withIdentity(ca.issueClient("alice"))
    var c = Connection.client(&withCert, "localhost").unwrap()
    var s = Connection.server(&server)
    pump(&mut c, &mut s).unwrap()
    assertEq(s.info().unwrap().peerCertificates()[0].commonName(), Some("alice".toString()))
    roundTrip(&mut c, &mut s)

    let without = ClientConfig.new().withRoots(ca.roots())
    var c2 = Connection.client(&without, "localhost").unwrap()
    var s2 = Connection.server(&server)
    let err = pump(&mut c2, &mut s2).unwrapErr()
    assertEq(err.kind(), ErrorKind.BadCertificate)

    // Optional: no certificate is fine.
    let optional = ServerConfig.new(ca.issue(&["localhost"])).withClientAuth(ClientAuth.Optional(ca.roots()))
    var c3 = Connection.client(&without, "localhost").unwrap()
    var s3 = Connection.server(&optional)
    pump(&mut c3, &mut s3).unwrap()
    assertEq(s3.info().unwrap().peerCertificates().len(), 0)
}

@test
func tamperedRecordIsRejected() {
    let ca = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"]))
    let client = ClientConfig.new().withRoots(ca.roots())
    var c = Connection.client(&client, "localhost").unwrap()
    var s = Connection.server(&server)
    pump(&mut c, &mut s).unwrap()
    c.writePlaintext(b"secret").unwrap()
    var record = c.takeOutput()
    let last = record.len() - 1
    record[last] ^= 1
    let err = s.receive(record.asSlice()).unwrapErr()
    assertEq(err.kind(), ErrorKind.Decode)
}

@test
func largeWritesSplitIntoRecords() {
    let ca = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"]))
    let client = ClientConfig.new().withRoots(ca.roots())
    var c = Connection.client(&client, "localhost").unwrap()
    var s = Connection.server(&server)
    pump(&mut c, &mut s).unwrap()
    var big: Vec<uint8> = Vec.new()
    big.resize(100000, 7)
    c.writePlaintext(big.asSlice()).unwrap()
    pump(&mut c, &mut s).unwrap()
    var got: Vec<uint8> = Vec.new()
    var buf: [uint8; 4096] = [0; 4096]
    loop {
        let n = s.readPlaintext(&mut buf)
        if n == 0 { break }
        got.extendFromSlice(&buf[0..n])
    }
    assertEq(got.len(), 100000)
}

@test
async func streamsOverDuplex() {
    let ca = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"]))
    let client = ClientConfig.new().withRoots(ca.roots())
    let (a, b) = io.duplex(64 * 1024)
    let srv = task.spawn(async {
        var stream = server.accept(b).await.unwrap()
        var buf: [uint8; 64] = [0; 64]
        let n = stream.read(&mut buf).await.unwrap()
        stream.writeAll(&buf[0..n]).await.unwrap()
        stream.close().await.unwrap()
    })
    var stream = client.connect("localhost", a).await.unwrap()
    stream.writeAll(b"echo me").await.unwrap()
    var reply: Vec<uint8> = Vec.new()
    stream.readToEnd(&mut reply).await.unwrap()
    assertEq(text(reply.asSlice()), "echo me")
    srv.await
}

@test
async func listenerIsANetListener() {
    let ca = testing.Authority.new()
    let config = ServerConfig.new(ca.issue(&["127.0.0.1"]))
    let listener = tls.listen("127.0.0.1:0", config).await.unwrap()
    let addr = format("{}", net.Listener.localAddress(&listener).unwrap())
    let client = ClientConfig.new().withRoots(ca.roots())
    let srv = task.spawn(async {
        // A client that never speaks TLS is dropped and counted.
        let (var s, _) = net.Listener.accept(&listener).await.unwrap()
        s.writeAll(b"hi").await.unwrap()
        s.close().await.unwrap()
        listener.failedHandshakes()
    })
    let bad = TcpStream.connect(addr.asStr()).await.unwrap()
    var badStream = bad
    badStream.writeAll(b"not tls at all\r\n").await.unwrap()
    let _ = badStream.close().await
    let tcp = TcpStream.connect(addr.asStr()).await.unwrap()
    var stream = client.connect("127.0.0.1", tcp).await.unwrap()
    var reply: Vec<uint8> = Vec.new()
    stream.readToEnd(&mut reply).await.unwrap()
    assertEq(text(reply.asSlice()), "hi")
    assertEq(srv.await, 1)
}

@test
func verifiedChainCacheIsPerNameAndRoots() {
    let ca = testing.Authority.new()
    let otherCa = testing.Authority.new()
    let server = ServerConfig.new(ca.issue(&["localhost"]))
    let client = ClientConfig.new().withRoots(ca.roots())
    // The second handshake reuses the first one's verified chain.
    var round: uint = 0
    while round < 2 {
        var c = Connection.client(&client, "localhost").unwrap()
        var s = Connection.server(&server)
        pump(&mut c, &mut s).unwrap()
        roundTrip(&mut c, &mut s)
        round += 1
    }
    // The same chain for another name is still refused.
    var c2 = Connection.client(&client, "example.com").unwrap()
    var s2 = Connection.server(&server)
    let err2 = pump(&mut c2, &mut s2).unwrapErr()
    assertEq(err2.certificateError().unwrap().kind(), x509.ErrorKind.NameMismatch)
    // A config with other roots, built from this one, doesn't trust it.
    let other = client.withRoots(otherCa.roots())
    var c3 = Connection.client(&other, "localhost").unwrap()
    var s3 = Connection.server(&server)
    let err3 = pump(&mut c3, &mut s3).unwrapErr()
    assertEq(err3.certificateError().unwrap().kind(), x509.ErrorKind.UnknownIssuer)
}
