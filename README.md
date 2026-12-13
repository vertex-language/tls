# tls

TLS 1.3 for [Vertex](https://github.com/vertex-language/vertex), written in Vertex on top of [`crypto`](https://github.com/vertex-language/crypto).

Most programs never import this package: [`http`](https://github.com/vertex-language/http) fetches `https://` URLs by default and serves HTTPS with `http.serveTls(addr, tls.ServerConfig, handler)`. Import `tls` to set roots, ALPN or client certificates, or to secure a protocol other than HTTP.

- **TLS 1.3 only**, client and server, including HelloRetryRequest, ALPN, SNI, mutual TLS, KeyUpdate and `close_notify`.
- **Post-quantum by default**: key exchange offers X25519MLKEM768 first, then X25519, P-256 and P-384.
- **AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.** Certificates may be Ed25519, ECDSA (P-256, P-384, P-521) or RSA (PSS in handshakes; PKCS #1 v1.5 accepted only in certificate signatures).
- **The OS's trusted roots**, with certificates checked by `crypto/x509`: chain building, validity, name constraints, key usage, and names matched against subject alternative names only, never the Common Name.
- **Configuration, not a transport**: immutable `ClientConfig` and `ServerConfig` values (cheap to clone) that other packages accept, as Go's `tls.Config` is passed to `net/http`.
- **A sans-I/O core**: `Connection` takes bytes in and gives bytes out, so `Stream` runs it over any `Reader + Writer`, and tests and QUIC can drive it directly.

---

## Installation

Install Vertex, if you haven't yet:

```bash
curl -fsSL https://vertex-language.github.io/install.sh | sh
```

On Windows, run it in [WSL](https://learn.microsoft.com/windows/wsl/install) for now: Vertex can't link programs on Windows yet.

Then add `tls` to your module:

```bash
vertex add tls --git https://github.com/vertex-language/tls
```

which writes this to your `vs.mod`:

```
require tls git https://github.com/vertex-language/tls
```

---

## Run the examples

```bash
vertex run ./examples/client -- www.google.com:443
vertex run ./examples/echo-server          # then, from another terminal:
openssl s_client -connect 127.0.0.1:8443 -CAfile ca.pem
curl --cacert ca.pem https://localhost:8443/
```

| Example | Shows |
| --- | --- |
| `client` | `tls.connect`, what the handshake agreed, and a hand-written HTTP/1.1 request |
| `echo-server` | `ServerConfig.accept` in a task per connection, with a `tls/testing` certificate it writes to `ca.pem` |

---

## Usage

### Client

```vertex
import tls from "tls"
import { Reader, Writer } from "io"

var stream = tls.connect("example.com:443").await?
println("{} with {}", stream.info().cipherSuite(), stream.info().group())
stream.writeAll(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await?
```

With settings, over a connection you already have:

```vertex
let config = tls.ClientConfig.new()
    .withRoots(tls.RootStore.fromPemFile("internal-ca.pem")?)
    .withAlpn(&["h2", "http/1.1"])
    .withIdentity(tls.Identity.fromPemFiles("client.pem", "client-key.pem")?)
let tcp = TcpStream.connect("10.0.0.5:8443").await?
var stream = config.connect("api.internal", tcp).await?
```

### Server

```vertex
let config = tls.ServerConfig.new(tls.Identity.fromPemFiles("fullchain.pem", "privkey.pem")?)
    .withAlpn(&["myproto/1"])
let listener = TcpListener.bind("0.0.0.0:7000").await?
loop {
    let (tcp, _) = listener.accept().await?
    let config = config.clone()
    task.spawn(async {
        if let Ok(stream) = config.accept(tcp).await {
            // read and write `stream`
        }
    })
}
```

`ServerConfig.new` takes an `Identity`, a `CertificateSet` (one identity per name, chosen by SNI), or your own `CertificateResolver`. `tls.listen(addr, config)` returns a `Listener`, which is itself a `net.Listener`. It runs one handshake at a time, so busy servers spawn a task per connection as above.

Mutual TLS:

```vertex
let config = tls.ServerConfig.new(identity).withClientAuth(tls.ClientAuth.Required(clientRoots))
// later: stream.info().peerCertificates()[0].subject()
```

### Tests

`tls/testing` makes a throwaway CA, so tests run real TLS without files:

```vertex
import testing from "tls/testing"

let ca = testing.Authority.new()
let server = tls.ServerConfig.new(ca.issue(&["localhost"]))
let client = tls.ClientConfig.new().withRoots(ca.roots())
```

### Sans-I/O

```vertex
var conn = tls.Connection.client(&config, "example.com")?
loop {
    socket.writeAll(conn.takeOutput().asSlice()).await?
    if !conn.isHandshaking() { break }
    let n = socket.read(&mut buf).await?
    conn.receive(&buf[..n])?
}
conn.writePlaintext(b"hello")?
```

---

## Errors

Handshakes return `tls.Error`. Its `kind()` is one of `Io`, `TimedOut`, `BadCertificate` (with `certificateError()`, an `x509.Error` saying why), `HandshakeFailed`, `AlertReceived` (with `alert()`, such as `"unknown_ca"`), `Decode`, `Unsupported` or `ClosedWithoutNotify`.

Reading and writing a `Stream` go through `io.Reader` and `io.Writer`, so their errors are `io.Error`s: `InvalidData` for TLS problems, and `UnexpectedEof` when the peer hangs up without `close_notify`. Each carries the TLS error inside it, and `tls.Error.fromIo(e)` gets it back, with its kind, alert and certificate error.

---

## Trusted roots

- **macOS:** `/etc/ssl/cert.pem`, which macOS keeps in step with its system roots. Roots added to a keychain by hand aren't included yet; that needs Security.framework's `SecTrust`.
- **Linux and BSD:** `SSL_CERT_FILE` and `SSL_CERT_DIR` when set, then the first distribution bundle found (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, and others).

`SSL_CERT_FILE` works on macOS too. Session secrets are written for Wireshark only when asked, with `withKeyLog(tls.KeyLog.fromEnv())` (`SSLKEYLOGFILE`).

---

## Status

Done:
- the TLS 1.3 client and server
- `crypto/x509`
- the HTTPS integration in `http`
- tests against OpenSSL 4.1 (`s_server` and `s_client`, every group and suite) and curl
- real sites: Google and Cloudflare negotiate X25519MLKEM768

Not yet:
- **TLS 1.2.** `withMinVersion(Version.Tls12)` is accepted but still means 1.3.
- **Session resumption and 0-RTT.** Tickets are read and dropped, and every connection does a full handshake.
- **`Stream.split`.**
- **macOS keychain roots through `SecTrust`.**
- **QUIC (`tls/quic`).**
- **Concurrent handshakes inside `Listener`.**
- **The rest of the testing plan:** RFC 8448 vectors, BoGo, and fuzzing.

---

## Testing

```bash
vertex test
```
