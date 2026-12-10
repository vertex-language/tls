// A TLS echo server with a throwaway certificate for localhost. Its CA
// certificate is written to ca.pem so other tools can trust it:
//
//     vertex run ./examples/echo-server
//     openssl s_client -connect 127.0.0.1:8443 -CAfile ca.pem
//     curl --cacert ca.pem https://localhost:8443/
package main

import "fs"
import "env"
import "tls"
import { Reader, Writer } from "io"
import { TcpListener } from "net"
import testing from "tls/testing"
import "task"

async func main() -> Result<(), tls.Error> {
    let args = env.args()
    let addr = if args.len() > 1 { args[1].clone() } else { "127.0.0.1:8443".toString() }
    let ca = testing.Authority.new()
    let _ = fs.writeText("ca.pem", &ca.certificate().toPem()).await
    let config = tls.ServerConfig.new(ca.issue(&["localhost", "127.0.0.1"])).withAlpn(&["http/1.1"])

    let listener = TcpListener.bind(addr.asStr()).await.unwrap()
    println("listening on {addr} (CA in ca.pem)")
    loop {
        let (tcp, peer) = listener.accept().await.unwrap()
        let config = config.clone()
        task.spawn(async {
            var stream = match config.accept(tcp).await {
                Ok(s) => s
                Err(e) => {
                    println("{peer}: handshake failed: {e}")
                    return
                }
            }
            println("{peer}: {} {} alpn={:?}", stream.info().cipherSuite(), stream.info().group(), stream.info().alpn())
            var buf: [uint8; 4096] = [0; 4096]
            loop {
                let n = match stream.read(&mut buf).await {
                    Ok(0) => break
                    Ok(n) => n
                    Err(e) => {
                        println("{peer}: {e}")
                        break
                    }
                }
                // Answer HTTP requests so curl gets a response.
                if string.fromUtf8Lossy(&buf[0..n]).startsWith("GET ") {
                    let _ = stream.writeAll(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nhello, tls!\r\n").await
                    break
                }
                if stream.writeAll(&buf[0..n]).await.isErr() {
                    break
                }
            }
            let _ = stream.close().await
        })
    }
}
