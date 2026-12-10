// Settings: `ClientConfig`, `ServerConfig`, and what they hold.

package tls

import { Debug, Formatter, Result as FmtResult } from "fmt"
import { Arc } from "sync"
import { Duration, Timestamp } from "time"
import fs from "fs"
import env from "env"
import { BlockingWriter } from "io"
import { AnyPrivateKey, Signer } from "crypto"
import x509 from "crypto/x509"

/// A TLS protocol version.
@derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)
public enum Version {
    /// TLS 1.2. Not spoken yet: asking for it as a minimum still means 1.3.
    Tls12
    /// TLS 1.3.
    Tls13
}

/// A set of trusted root certificates.
@derive(Clone)
public struct RootStore {
    certs: Arc<Vec<x509.Certificate>>
}

implement RootStore {
    /// The operating system's trusted roots. See `trust.vs` for where they
    /// come from on each OS. Loaded once per process.
    public func system() -> RootStore { systemRoots() }

    /// No roots: add your own with `with` or `fromPem`.
    public func empty() -> RootStore { RootStore { certs: Arc.new(Vec.new()) } }

    /// Every certificate in a PEM text.
    public func fromPem(pem: &string) -> Result<RootStore> {
        match x509.Certificate.parsePem(pem) {
            Ok(certs) => Ok(RootStore { certs: Arc.new(certs) })
            Err(e) => Err(Error.badCertificate(e))
        }
    }

    /// Every certificate in a PEM file.
    public func fromPemFile(path: &string) -> Result<RootStore> {
        match fs.readTextBlocking(path) {
            Ok(text) => RootStore.fromPem(&text)
            Err(e) => Err(Error.fromIo(e))
        }
    }

    /// This store plus `cert`.
    public func with(&self, cert: x509.Certificate) -> RootStore {
        var certs = (*self.certs).clone()
        certs.push(cert)
        RootStore { certs: Arc.new(certs) }
    }

    /// How many roots the store holds.
    public func len(&self) -> uint { self.certs.len() }

    internal func certificates(&self) -> &[x509.Certificate] { self.certs.asSlice() }
}

implement Debug for RootStore {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("RootStore({} roots)", self.certs.len()).asStr())
    }
}

/// A certificate chain and the private key for its leaf.
@derive(Clone)
public struct Identity {
    inner: Arc<IdentityInner>
}

struct IdentityInner {
    chain: Vec<x509.Certificate>
    key: Box<dyn Signer>
}

implement Identity {
    /// An identity from a chain (leaf first) and the leaf's key. Fails if
    /// the chain is empty or the key isn't the leaf's.
    public func new(chain: Vec<x509.Certificate>, key: Box<dyn Signer>) -> Result<Identity> {
        if chain.isEmpty() {
            return Err(Error.local("tls: identity has no certificates"))
        }
        if !bytesEqual(key.publicKeyDer().asSlice(), chain[0].publicKeyDer()) {
            return Err(Error.local("tls: private key doesn't match the certificate"))
        }
        Ok(Identity { inner: Arc.new(IdentityInner { chain, key }) })
    }

    /// An identity from PEM text: a certificate chain (leaf first) and a
    /// private key (`PRIVATE KEY`, `EC PRIVATE KEY` or `RSA PRIVATE KEY`).
    /// RSA keys sign with RSA-PSS.
    public func fromPem(certificates: &string, key: &string) -> Result<Identity> {
        let chain = match x509.Certificate.parsePem(certificates) {
            Ok(c) => c
            Err(e) => return Err(Error.badCertificate(e))
        }
        let k = match AnyPrivateKey.fromPem(key) {
            Ok(k) => k
            Err(_) => return Err(Error.local("tls: can't read the private key"))
        }
        let boxed: Box<dyn Signer> = Box.new(k)
        Identity.new(chain, boxed)
    }

    /// `fromPem` with the contents of two files, as certbot and most CAs
    /// write them (`fullchain.pem`, `privkey.pem`).
    public func fromPemFiles(certificatesPath: &string, keyPath: &string) -> Result<Identity> {
        let certs = match fs.readTextBlocking(certificatesPath) {
            Ok(t) => t
            Err(e) => return Err(Error.fromIo(e))
        }
        let key = match fs.readTextBlocking(keyPath) {
            Ok(t) => t
            Err(e) => return Err(Error.fromIo(e))
        }
        Identity.fromPem(&certs, &key)
    }

    /// The chain, leaf first.
    public func chain(&self) -> &[x509.Certificate] { self.inner.chain.asSlice() }

    internal func signer(&self) -> &dyn Signer { &*self.inner.key }
}

implement Debug for Identity {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("Identity({})", self.inner.chain[0].subject()).asStr())
    }
}

/// Picks the server's certificate for each handshake.
public trait CertificateResolver: Send + Sync {
    /// The identity to use for `hello`, or `None` to fail the handshake.
    func resolve(&self, hello: &ClientHello) -> Option<Identity>
}

implement CertificateResolver for Identity {
    func resolve(&self, _hello: &ClientHello) -> Option<Identity> { Some(self.clone()) }
}

/// Several identities, picked by the name the client asks for (SNI). A
/// client that sends no name, or one no certificate covers, gets the first.
@derive(Clone)
public struct CertificateSet {
    identities: Vec<Identity>
}

implement CertificateSet {
    public func new() -> CertificateSet { CertificateSet { identities: Vec.new() } }

    /// This set plus `identity`.
    public func with(self, identity: Identity) -> CertificateSet {
        var s = self
        s.identities.push(identity)
        s
    }
}

implement CertificateResolver for CertificateSet {
    func resolve(&self, hello: &ClientHello) -> Option<Identity> {
        if let Some(name) = hello.serverName() {
            for id in self.identities.iter() {
                if id.chain()[0].matchesName(name) {
                    return Some(id.clone())
                }
            }
        }
        match self.identities.first() {
            Some(id) => Some(id.clone())
            None => None
        }
    }
}

/// Decides whether to trust a server's certificate chain.
public trait ServerVerifier: Send + Sync {
    /// Checks `chain` (leaf first, as the server sent it) for `serverName`
    /// at `now` (seconds since the Unix epoch).
    func verify(&self, chain: &[x509.Certificate], serverName: &string, now: int64) -> x509.Result<()>
}

/// The default verifier: a chain to one of `roots`, valid now, for the
/// name, for server use.
internal struct RootVerifier {
    roots: RootStore
}

implement ServerVerifier for RootVerifier {
    func verify(&self, chain: &[x509.Certificate], serverName: &string, now: int64) -> x509.Result<()> {
        let options = x509.VerifyOptions.new(now).withName(serverName).withPurpose(x509.Purpose.ServerAuth)
        match x509.verifyChain(&chain[0], &chain[1..], self.roots.certificates(), &options) {
            Ok(_) => Ok(())
            Err(e) => Err(e)
        }
    }
}

/// Whether a server asks clients for certificates (mutual TLS).
@derive(Clone)
public enum ClientAuth {
    /// Don't ask (the default).
    None
    /// Ask, and check any certificate sent against the roots, but let
    /// clients without one in.
    Optional(RootStore)
    /// Ask, and refuse clients without a certificate the roots trust.
    Required(RootStore)
}

/// Where to write session secrets in the NSS key log format, for
/// Wireshark. Only ever on when asked for.
@derive(Clone)
public struct KeyLog {
    path: Option<string>
}

implement KeyLog {
    /// The file named by `SSLKEYLOGFILE`, or off when it isn't set.
    public func fromEnv() -> KeyLog {
        KeyLog { path: env.get("SSLKEYLOGFILE") }
    }

    /// Appends to `path`.
    public func file(path: &string) -> KeyLog { KeyLog { path: Some(string.from(path)) } }

    internal func write(&self, label: &string, clientRandom: &[uint8], secret: &[uint8]) {
        if let Some(path) = &self.path {
            let line = format("{label} {} {}\n", hexString(clientRandom), hexString(secret))
            if let Ok(var f) = fs.OpenOptions.new().append(true).create(true).openBlocking(path.asStr()) {
                let _ = f.writeAllBlocking(line.asBytes())
            }
        }
    }
}

/// Settings for the client side. Immutable and cheap to clone; the `with…`
/// methods return a changed copy.
///
/// ```vertex
/// let config = tls.ClientConfig.new().withAlpn(&["h2", "http/1.1"])
/// let stream = config.connect("example.com", tcp).await?
/// ```
@derive(Clone)
public struct ClientConfig {
    inner: Arc<ClientInner>
}

@derive(Clone)
internal struct ClientInner {
    roots: Option<RootStore>
    verifier: Option<Arc<Box<dyn ServerVerifier>>>
    alpn: Vec<Vec<uint8>>
    identity: Option<Identity>
    groups: Vec<Group>
    suites: Vec<CipherSuite>
    keyLog: Option<KeyLog>
}

implement ClientConfig {
    /// Trusts the OS's roots, speaks TLS 1.3, and offers X25519MLKEM768
    /// first.
    public func new() -> ClientConfig {
        ClientConfig {
            inner: Arc.new(ClientInner {
                roots: None,
                verifier: None,
                alpn: Vec.new(),
                identity: None,
                groups: defaultGroups(),
                suites: defaultSuites(),
                keyLog: None,
            }),
        }
    }

    func change(&self) -> ClientInner { (*self.inner).clone() }

    /// Trusts `roots` instead of the OS's.
    public func withRoots(&self, roots: RootStore) -> ClientConfig {
        var i = self.change()
        i.roots = Some(roots)
        ClientConfig { inner: Arc.new(i) }
    }

    /// Offers these application protocols (ALPN), most preferred first.
    public func withAlpn(&self, protocols: &[&string]) -> ClientConfig {
        var i = self.change()
        i.alpn = Vec.new()
        for p in protocols.iter() {
            i.alpn.push(toVec(p.asBytes()))
        }
        ClientConfig { inner: Arc.new(i) }
    }

    /// The lowest version to accept. Only TLS 1.3 is spoken today.
    public func withMinVersion(&self, _version: Version) -> ClientConfig { self.clone() }

    /// Presents `identity` when a server asks for a client certificate.
    public func withIdentity(&self, identity: Identity) -> ClientConfig {
        var i = self.change()
        i.identity = Some(identity)
        ClientConfig { inner: Arc.new(i) }
    }

    /// Decides trust with `verifier` instead of the roots.
    public func withVerifier<V: ServerVerifier + static>(&self, verifier: V) -> ClientConfig {
        var i = self.change()
        let boxed: Box<dyn ServerVerifier> = Box.new(verifier)
        let v = Arc.new(boxed)
        i.verifier = Some(v)
        ClientConfig { inner: Arc.new(i) }
    }

    /// Offers these key exchange groups, most preferred first.
    public func withGroups(&self, groups: &[Group]) -> ClientConfig {
        var i = self.change()
        i.groups = Vec.new()
        i.groups.extendFromSlice(groups)
        ClientConfig { inner: Arc.new(i) }
    }

    /// Offers these cipher suites, most preferred first.
    public func withCipherSuites(&self, suites: &[CipherSuite]) -> ClientConfig {
        var i = self.change()
        i.suites = Vec.new()
        i.suites.extendFromSlice(suites)
        ClientConfig { inner: Arc.new(i) }
    }

    /// Writes session secrets to `keyLog`.
    public func withKeyLog(&self, keyLog: KeyLog) -> ClientConfig {
        var i = self.change()
        i.keyLog = Some(keyLog)
        ClientConfig { inner: Arc.new(i) }
    }

    internal func verify(&self, chain: &[x509.Certificate], serverName: &string) -> x509.Result<()> {
        let now = Timestamp.now().asSecs()
        match &self.inner.verifier {
            Some(v) => v.verify(chain, serverName, now)
            None => {
                let roots = match &self.inner.roots {
                    Some(r) => r.clone()
                    None => RootStore.system()
                }
                RootVerifier { roots }.verify(chain, serverName, now)
            }
        }
    }
}

/// Settings for the server side. Immutable and cheap to clone; the
/// `with…` methods return a changed copy.
///
/// ```vertex
/// let config = tls.ServerConfig.new(tls.Identity.fromPemFiles("fullchain.pem", "privkey.pem")?)
/// http.serveTls("0.0.0.0:443", config, handler).await?
/// ```
@derive(Clone)
public struct ServerConfig {
    inner: Arc<ServerInner>
}

@derive(Clone)
internal struct ServerInner {
    resolver: Arc<Box<dyn CertificateResolver>>
    alpn: Vec<Vec<uint8>>
    clientAuth: ClientAuth
    handshakeTimeout: Duration
    groups: Vec<Group>
    suites: Vec<CipherSuite>
    keyLog: Option<KeyLog>
}

implement ServerConfig {
    /// A server presenting the certificates `certs` picks: an `Identity`,
    /// a `CertificateSet`, or your own `CertificateResolver`.
    public func new<R: CertificateResolver + static>(certs: R) -> ServerConfig {
        let boxed: Box<dyn CertificateResolver> = Box.new(certs)
        let resolver = Arc.new(boxed)
        ServerConfig {
            inner: Arc.new(ServerInner {
                resolver,
                alpn: Vec.new(),
                clientAuth: ClientAuth.None,
                handshakeTimeout: Duration.fromSecs(10),
                groups: defaultGroups(),
                suites: defaultSuites(),
                keyLog: None,
            }),
        }
    }

    func change(&self) -> ServerInner { (*self.inner).clone() }

    /// Accepts these application protocols (ALPN), most preferred first.
    /// A client offering protocols but none of these is refused.
    public func withAlpn(&self, protocols: &[&string]) -> ServerConfig {
        var i = self.change()
        i.alpn = Vec.new()
        for p in protocols.iter() {
            i.alpn.push(toVec(p.asBytes()))
        }
        ServerConfig { inner: Arc.new(i) }
    }

    /// The lowest version to accept. Only TLS 1.3 is spoken today.
    public func withMinVersion(&self, _version: Version) -> ServerConfig { self.clone() }

    /// Asks clients for certificates.
    public func withClientAuth(&self, auth: ClientAuth) -> ServerConfig {
        var i = self.change()
        i.clientAuth = auth
        ServerConfig { inner: Arc.new(i) }
    }

    /// How long a client gets to finish the handshake (10 seconds by
    /// default).
    public func withHandshakeTimeout(&self, timeout: Duration) -> ServerConfig {
        var i = self.change()
        i.handshakeTimeout = timeout
        ServerConfig { inner: Arc.new(i) }
    }

    /// Accepts these key exchange groups, most preferred first.
    public func withGroups(&self, groups: &[Group]) -> ServerConfig {
        var i = self.change()
        i.groups = Vec.new()
        i.groups.extendFromSlice(groups)
        ServerConfig { inner: Arc.new(i) }
    }

    /// Accepts these cipher suites, most preferred first.
    public func withCipherSuites(&self, suites: &[CipherSuite]) -> ServerConfig {
        var i = self.change()
        i.suites = Vec.new()
        i.suites.extendFromSlice(suites)
        ServerConfig { inner: Arc.new(i) }
    }

    /// Writes session secrets to `keyLog`.
    public func withKeyLog(&self, keyLog: KeyLog) -> ServerConfig {
        var i = self.change()
        i.keyLog = Some(keyLog)
        ServerConfig { inner: Arc.new(i) }
    }

    /// The handshake timeout.
    public func handshakeTimeout(&self) -> Duration { self.inner.handshakeTimeout }
}

/// What was agreed in a handshake.
@derive(Clone)
public struct ConnectionInfo {
    version: Version
    suite: CipherSuite
    group: Group
    alpn: Option<string>
    serverName: Option<string>
    peerCertificates: Vec<x509.Certificate>
    resumed: bool
}

implement ConnectionInfo {
    /// The protocol version.
    public func version(&self) -> Version { self.version }
    /// The cipher suite.
    public func cipherSuite(&self) -> CipherSuite { self.suite }
    /// The key exchange group.
    public func group(&self) -> Group { self.group }
    /// The application protocol agreed with ALPN, if any.
    public func alpn(&self) -> Option<&string> {
        match &self.alpn {
            Some(p) => Some(p.asStr())
            None => None
        }
    }
    /// The name the client asked for (SNI): on a client, the name it
    /// connected to.
    public func serverName(&self) -> Option<&string> {
        match &self.serverName {
            Some(n) => Some(n.asStr())
            None => None
        }
    }
    /// The peer's certificate chain, leaf first: the server's on a client,
    /// and the client's (if it sent one) on a server.
    public func peerCertificates(&self) -> &[x509.Certificate] { self.peerCertificates.asSlice() }
    /// Whether the session was resumed. Always `false` for now.
    public func wasResumed(&self) -> bool { self.resumed }
}

implement Debug for ConnectionInfo {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.debugStruct("ConnectionInfo")
            .field("version", &self.version)
            .field("suite", &self.suite)
            .field("group", &self.group)
            .field("alpn", &self.alpn)
            .field("serverName", &self.serverName)
            .finish()
    }
}
