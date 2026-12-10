/// Certificates for tests: a throwaway CA that issues certificates for any
/// name, so tests run real TLS without files or the OS's roots.
///
/// ```vertex
/// import testing from "tls/testing"
///
/// let ca = testing.Authority.new()
/// let server = tls.ServerConfig.new(ca.issue(&["localhost"]))
/// let client = tls.ClientConfig.new().withRoots(ca.roots())
/// ```
package testing

import { P256, Signer } from "crypto"
import ecdsa from "crypto/ecdsa"
import { IpAddress } from "net"
import x509 from "crypto/x509"
import { Identity, RootStore } from "tls"

/// A CA with a fresh P-256 key, living as long as the value does.
public struct Authority {
    key: ecdsa.PrivateKey<P256>
    certificate: x509.Certificate
}

implement Authority {
    /// A new CA named `Vertex Test CA`.
    public func new() -> Authority {
        let key = ecdsa.PrivateKey<P256>.generate()
        let certificate = x509.CertificateBuilder.new("Vertex Test CA").asCa(None).selfSigned(&key).unwrap()
        Authority { key, certificate }
    }

    /// The CA certificate.
    public func certificate(&self) -> &x509.Certificate { &self.certificate }

    /// A root store trusting only this CA.
    public func roots(&self) -> RootStore { RootStore.empty().with(self.certificate.clone()) }

    /// A server identity for `names` (DNS names or IP literals), with a
    /// fresh P-256 key.
    public func issue(&self, names: &[&string]) -> Identity {
        self.issueFor(names, x509.Purpose.ServerAuth)
    }

    /// A client identity for mutual TLS, named `commonName`.
    public func issueClient(&self, commonName: &string) -> Identity {
        let key = ecdsa.PrivateKey<P256>.generate()
        let cert = x509.CertificateBuilder.new(commonName)
            .withPurpose(x509.Purpose.ClientAuth)
            .signedBy(key.publicKeyDer().asSlice(), &self.certificate, &self.key)
            .unwrap()
        var chain: Vec<x509.Certificate> = Vec.new()
        chain.push(cert)
        let boxed: Box<dyn Signer> = Box.new(key)
        Identity.new(chain, boxed).unwrap()
    }

    func issueFor(&self, names: &[&string], purpose: x509.Purpose) -> Identity {
        let key = ecdsa.PrivateKey<P256>.generate()
        var builder = x509.CertificateBuilder.new(if names.isEmpty() { "localhost" } else { names[0] }).withPurpose(purpose)
        for n in names.iter() {
            match n.parse<IpAddress>() {
                Ok(ip) => builder = builder.addIpAddress(ip)
                Err(_) => builder = builder.addDnsName(*n)
            }
        }
        let cert = builder.signedBy(key.publicKeyDer().asSlice(), &self.certificate, &self.key).unwrap()
        var chain: Vec<x509.Certificate> = Vec.new()
        chain.push(cert)
        let boxed: Box<dyn Signer> = Box.new(key)
        Identity.new(chain, boxed).unwrap()
    }
}
