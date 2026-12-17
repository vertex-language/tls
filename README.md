# tls

Pure-[Vertex](https://github.com/vertex-language/vertex) TLS 1.3 client, server, and sans-I/O protocol engine built on [`crypto`](https://github.com/vertex-language/crypto), with post-quantum `X25519MLKEM768` key exchange enabled by default.

## Installation

Install [Vertex](https://github.com/vertex-language/vertex) if you haven't yet:

```bash
# Linux and macOS
curl -fsSL https://vertex-language.github.io/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://vertex-language.github.io/install.ps1 | iex
```

Then add `tls` to your module:

```bash
vertex add tls
```

## Usage

```vertex
import tls from "tls"
import { Reader, Writer } from "io"

async func main() -> Result<(), tls.Error> {
    var stream = tls.connect("example.com:443").await?
    println("{} with {}", stream.info().cipherSuite(), stream.info().group())
    stream.writeAll(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await?
    Ok(())
}
```

Or add `tls` manually in `vs.mod`:

```pkl
deps {
    tls = "*"
}
```

### Custom Client and Server Configuration

Configure custom trusted roots, ALPN protocols, client identities, or mutual TLS with `ClientConfig` and `ServerConfig`:

```vertex
import tls from "tls"
import { TcpListener } from "net"
import task from "task"

async func runServer() -> Result<(), tls.Error> {
    let identity = tls.Identity.fromPemFiles("fullchain.pem", "privkey.pem")?
    let config = tls.ServerConfig.new(identity)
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
}
```

### Throwaway Certificates for Tests

Use `tls/testing` to generate an in-memory CA and leaf certificates without touching disk:

```vertex
import tls from "tls"
import testing from "tls/testing"

func testConfigs() -> (tls.ServerConfig, tls.ClientConfig) {
    let ca = testing.Authority.new()
    let server = tls.ServerConfig.new(ca.issue(&["localhost"]))
    let client = tls.ClientConfig.new().withRoots(ca.roots())
    (server, client)
}
```

## Packages

- `tls` — `connect`, `listen`, `ClientConfig`, `ServerConfig`, `Identity`, `RootStore`, `Stream`, and sans-I/O `Connection`.
- `tls/testing` — in-memory test `Authority` for generating self-signed root CAs and leaf certificates.

## Examples

```bash
vertex run ./examples/client -- www.google.com:443
vertex run ./examples/echo-server
```

## Testing

```bash
vertex test
```
