// The sans-I/O connection: bytes in, bytes out, no sockets. `Stream`
// drives it over any `Reader + Writer`; QUIC and tests drive it directly.

package tls

import { Debug, Formatter, Result as FmtResult } from "fmt"
import { ByteBuffer } from "bytes"
import { IpAddress } from "net"
import random from "random"
import { Timestamp } from "time"
import { SignatureAlgorithm, constantTimeEquals } from "crypto"
import x509 from "crypto/x509"

@derive(Clone, Copy, PartialEq, Eq, Debug)
enum State {
    ClientWaitServerHello
    ClientWaitEncryptedExtensions
    ClientWaitCertificateOrRequest
    ClientWaitCertificate
    ClientWaitCertificateVerify
    ClientWaitFinished
    ServerWaitClientHello
    ServerWaitCertificate
    ServerWaitCertificateVerify
    ServerWaitFinished
    Connected
    Failed
}

enum Role {
    Client(ClientConfig)
    Server(ServerConfig)
}

/// The largest handshake message accepted (certificate chains included).
const MAX_HANDSHAKE_MESSAGE: uint = 256 * 1024

/// A TLS 1.3 connection without I/O.
///
/// Feed it what arrives with `receive`, send what `takeOutput` gives, and
/// move application data with `writePlaintext` and `readPlaintext`.
///
/// ```vertex
/// var conn = tls.Connection.client(&config, "example.com")?
/// loop {
///     socket.writeAll(conn.takeOutput().asSlice()).await?
///     if !conn.isHandshaking() { break }
///     let n = socket.read(&mut buf).await?
///     conn.receive(&buf[..n])?
/// }
/// ```
public struct Connection {
    role: Role
    state: State
    serverName: Option<string>
    readCipher: Option<RecordCipher>
    writeCipher: Option<RecordCipher>
    incoming: Vec<uint8>
    outgoing: Vec<uint8>
    plaintext: Vec<uint8>
    plainPos: uint
    hsBuf: Vec<uint8>
    keyChanged: bool
    transcript: Vec<uint8>
    suite: Option<CipherSuite>
    group: Option<Group>
    schedule: Option<KeySchedule>
    clientRandom: [uint8; 32]
    sessionId: Vec<uint8>
    shares: Vec<(Group, KeySharePrivate)>
    seenRetry: bool
    retryGroup: Option<Group>
    ccsSent: bool
    certRequest: Option<(Vec<uint8>, Vec<uint16>)>
    peerChain: Vec<x509.Certificate>
    clientHs: Vec<uint8>
    serverHs: Vec<uint8>
    clientAp: Vec<uint8>
    alpn: Option<Vec<uint8>>
    identity: Option<Identity>
    peerClosed: bool
    closeSent: bool
    error: Option<Error>
    info: Option<ConnectionInfo>
}

implement Connection {
    /// A client connection to `serverName`, a DNS name (sent as SNI and
    /// checked against the certificate) or an IP address literal. The
    /// ClientHello is ready in `takeOutput` straight away.
    public func client(config: &ClientConfig, serverName: &string) -> Result<Connection> {
        var c = Connection.blank(Role.Client(config.clone()), State.ClientWaitServerHello)
        let name = if serverName.endsWith(".") { string.from(&serverName[0..serverName.len() - 1]) } else { string.from(serverName) }
        if name.isEmpty() {
            return Err(Error.local("tls: empty server name"))
        }
        c.serverName = Some(name.toAsciiLowercase())
        random.fill(&mut c.clientRandom)
        var sid: [uint8; 32] = [0; 32]
        random.fill(&mut sid)
        c.sessionId = toVec(&sid)
        let groups = config.inner.groups.clone()
        if groups.isEmpty() || config.inner.suites.isEmpty() {
            return Err(Error.local("tls: no groups or cipher suites configured"))
        }
        let (k, _) = KeySharePrivate.generate(groups[0])
        c.shares.push((groups[0], k))
        // With the hybrid first, also send X25519 so servers without
        // ML-KEM needn't ask again.
        if groups[0] == Group.X25519MlKem768 {
            for g in groups.iter() {
                if *g == Group.X25519 {
                    let (k2, _) = KeySharePrivate.generate(Group.X25519)
                    c.shares.push((Group.X25519, k2))
                }
            }
        }
        let hello = c.buildClientHello(None)
        c.transcript.extendFromSlice(hello.asSlice())
        c.writeHandshake(hello.asSlice())
        Ok(c)
    }

    /// A server connection, waiting for a ClientHello.
    public func server(config: &ServerConfig) -> Connection {
        Connection.blank(Role.Server(config.clone()), State.ServerWaitClientHello)
    }

    func blank(role: Role, state: State) -> Connection {
        Connection {
            role,
            state,
            serverName: None,
            readCipher: None,
            writeCipher: None,
            incoming: Vec.new(),
            outgoing: Vec.new(),
            plaintext: Vec.new(),
            plainPos: 0,
            hsBuf: Vec.new(),
            keyChanged: false,
            transcript: Vec.new(),
            suite: None,
            group: None,
            schedule: None,
            clientRandom: [0; 32],
            sessionId: Vec.new(),
            shares: Vec.new(),
            seenRetry: false,
            retryGroup: None,
            ccsSent: false,
            certRequest: None,
            peerChain: Vec.new(),
            clientHs: Vec.new(),
            serverHs: Vec.new(),
            clientAp: Vec.new(),
            alpn: None,
            identity: None,
            peerClosed: false,
            closeSent: false,
            error: None,
            info: None,
        }
    }

    /// Whether the handshake is still running.
    public func isHandshaking(&self) -> bool {
        self.state != State.Connected && self.state != State.Failed
    }

    /// Whether this is the client side.
    public func isClient(&self) -> bool {
        match &self.role {
            Role.Client(_) => true
            Role.Server(_) => false
        }
    }

    /// What was agreed, once the handshake is done.
    public func info(&self) -> Option<&ConnectionInfo> {
        match &self.info {
            Some(i) => Some(i)
            None => None
        }
    }

    /// Whether there are bytes to send.
    public func hasOutput(&self) -> bool { !self.outgoing.isEmpty() }

    /// Takes the bytes waiting to be sent.
    public func takeOutput(&mut self) -> Vec<uint8> {
        let out = self.outgoing.clone()
        self.outgoing.clear()
        out
    }

    /// Appends the bytes waiting to be sent to `out`.
    public func transmit(&mut self, out: &mut ByteBuffer) {
        out.extendFromSlice(self.outgoing.asSlice())
        self.outgoing.clear()
    }

    /// Whether the peer sent `close_notify`.
    public func isPeerClosed(&self) -> bool { self.peerClosed }

    /// Whether application data is waiting in `readPlaintext`.
    public func hasPlaintext(&self) -> bool { self.plainPos < self.plaintext.len() }

    /// Copies received application data into `buf`, returning how many
    /// bytes (0 when none is waiting).
    public func readPlaintext(&mut self, buf: &mut [uint8]) -> uint {
        let available = self.plaintext.len() - self.plainPos
        let n = if buf.len() < available { buf.len() } else { available }
        var i: uint = 0
        while i < n {
            buf[i] = self.plaintext[self.plainPos + i]
            i += 1
        }
        self.plainPos += n
        if self.plainPos == self.plaintext.len() {
            self.plaintext.clear()
            self.plainPos = 0
        }
        n
    }

    /// Encrypts `data` as application data for `takeOutput`.
    public func writePlaintext(&mut self, data: &[uint8]) -> Result<()> {
        if let Some(e) = &self.error {
            return Err(e.clone())
        }
        if self.state != State.Connected {
            return Err(Error.local("tls: handshake not finished"))
        }
        if self.closeSent {
            return Err(Error.local("tls: connection already closed"))
        }
        self.writeEncrypted(CONTENT_APPLICATION_DATA, data)
        Ok(())
    }

    /// Queues `close_notify`: the clean end of this side's data.
    public func close(&mut self) {
        if !self.closeSent && self.state != State.Failed {
            self.sendAlert(ALERT_CLOSE_NOTIFY)
            self.closeSent = true
        }
    }

    /// Takes bytes from the peer and processes every complete record.
    public func receive(&mut self, data: &[uint8]) -> Result<()> {
        if let Some(e) = &self.error {
            return Err(e.clone())
        }
        self.incoming.extendFromSlice(data)
        match self.processRecords() {
            Ok(()) => Ok(())
            Err(e) => {
                self.fail(e.clone())
                Err(e)
            }
        }
    }

    internal func fail(&mut self, e: Error) {
        if let Some(alert) = e.sendAlert {
            if !self.closeSent {
                self.sendAlert(alert)
                self.closeSent = true
            }
        }
        self.state = State.Failed
        self.error = Some(e)
    }

    // ------------------------------------------------------------------
    // Records
    // ------------------------------------------------------------------

    func processRecords(&mut self) -> Result<()> {
        var pos: uint = 0
        loop {
            if self.incoming.len() - pos < 5 {
                break
            }
            let contentType = self.incoming[pos]
            let length = ((self.incoming[pos + 3] as uint) << 8) | (self.incoming[pos + 4] as uint)
            if self.incoming[pos + 1] != 0x03 {
                return Err(Error.decode("tls: not a TLS record"))
            }
            if length > MAX_PLAINTEXT + 256 {
                return Err(Error.new(ErrorKind.Decode, ALERT_RECORD_OVERFLOW, "tls: record too large"))
            }
            if self.incoming.len() - pos < 5 + length {
                break
            }
            let header = toVec(&self.incoming[pos..pos + 5])
            let body = toVec(&self.incoming[pos + 5..pos + 5 + length])
            pos += 5 + length
            self.processRecord(contentType, header.asSlice(), body.asSlice())?
            if self.peerClosed {
                break
            }
        }
        // Drop what was consumed.
        let rest = toVec(&self.incoming[pos..self.incoming.len()])
        self.incoming = rest
        Ok(())
    }

    func processRecord(&mut self, contentType: uint8, header: &[uint8], body: &[uint8]) -> Result<()> {
        if contentType == CONTENT_CHANGE_CIPHER_SPEC {
            // Middlebox compatibility: a lone 0x01 during the handshake.
            if self.isHandshaking() && body.len() == 1 && body[0] == 1 {
                return Ok(())
            }
            return Err(Error.unexpected("tls: unexpected change_cipher_spec"))
        }
        let (realType, payload) = match &mut self.readCipher {
            Some(cipher) => {
                if contentType != CONTENT_APPLICATION_DATA {
                    return Err(Error.unexpected("tls: unencrypted record after keys changed"))
                }
                cipher.decrypt(header, body)?
            }
            None => {
                if contentType == CONTENT_APPLICATION_DATA {
                    return Err(Error.unexpected("tls: application data before the handshake"))
                }
                if body.len() > MAX_PLAINTEXT {
                    return Err(Error.new(ErrorKind.Decode, ALERT_RECORD_OVERFLOW, "tls: record too large"))
                }
                (contentType, toVec(body))
            }
        }
        if realType == CONTENT_ALERT {
            if payload.len() != 2 {
                return Err(Error.decode("tls: malformed alert"))
            }
            let desc = payload[1]
            if desc == ALERT_CLOSE_NOTIFY {
                self.peerClosed = true
                return Ok(())
            }
            if desc == ALERT_USER_CANCELED {
                return Ok(())
            }
            let e = Error.received(desc)
            self.state = State.Failed
            self.error = Some(e.clone())
            self.closeSent = true
            return Err(e)
        }
        if realType == CONTENT_HANDSHAKE {
            if payload.isEmpty() {
                return Err(Error.unexpected("tls: empty handshake record"))
            }
            self.hsBuf.extendFromSlice(payload.asSlice())
            return self.processHandshake()
        }
        if realType == CONTENT_APPLICATION_DATA {
            if self.state != State.Connected {
                return Err(Error.unexpected("tls: application data before the handshake finished"))
            }
            if !self.hsBuf.isEmpty() {
                return Err(Error.unexpected("tls: application data inside a handshake message"))
            }
            self.plaintext.extendFromSlice(payload.asSlice())
            return Ok(())
        }
        Err(Error.unexpected("tls: unknown record type"))
    }

    func processHandshake(&mut self) -> Result<()> {
        loop {
            if self.hsBuf.len() < 4 {
                return Ok(())
            }
            let length = ((self.hsBuf[1] as uint) << 16) | ((self.hsBuf[2] as uint) << 8) | (self.hsBuf[3] as uint)
            if length > MAX_HANDSHAKE_MESSAGE {
                return Err(Error.decode("tls: handshake message too large"))
            }
            if self.hsBuf.len() < 4 + length {
                return Ok(())
            }
            let raw = toVec(&self.hsBuf[0..4 + length])
            let rest = toVec(&self.hsBuf[4 + length..self.hsBuf.len()])
            self.hsBuf = rest
            self.keyChanged = false
            self.handleMessage(raw.asSlice())?
            if self.keyChanged && !self.hsBuf.isEmpty() {
                return Err(Error.unexpected("tls: handshake message spans a key change"))
            }
            if self.state == State.Failed {
                return Ok(())
            }
        }
    }

    func handleMessage(&mut self, raw: &[uint8]) -> Result<()> {
        let kind = raw[0]
        let body = &raw[4..raw.len()]
        match self.state {
            State.ClientWaitServerHello => {
                self.expect(kind, HS_SERVER_HELLO)?
                self.clientServerHello(raw, body)
            }
            State.ClientWaitEncryptedExtensions => {
                self.expect(kind, HS_ENCRYPTED_EXTENSIONS)?
                self.clientEncryptedExtensions(raw, body)
            }
            State.ClientWaitCertificateOrRequest => {
                if kind == HS_CERTIFICATE_REQUEST {
                    self.clientCertificateRequest(raw, body)
                } else {
                    self.expect(kind, HS_CERTIFICATE)?
                    self.clientCertificate(raw, body)
                }
            }
            State.ClientWaitCertificate => {
                self.expect(kind, HS_CERTIFICATE)?
                self.clientCertificate(raw, body)
            }
            State.ClientWaitCertificateVerify => {
                self.expect(kind, HS_CERTIFICATE_VERIFY)?
                self.checkCertificateVerify(raw, body, true)?
                self.state = State.ClientWaitFinished
                Ok(())
            }
            State.ClientWaitFinished => {
                self.expect(kind, HS_FINISHED)?
                self.clientFinished(raw, body)
            }
            State.ServerWaitClientHello => {
                self.expect(kind, HS_CLIENT_HELLO)?
                self.serverClientHello(raw, body)
            }
            State.ServerWaitCertificate => {
                self.expect(kind, HS_CERTIFICATE)?
                self.serverClientCertificate(raw, body)
            }
            State.ServerWaitCertificateVerify => {
                self.expect(kind, HS_CERTIFICATE_VERIFY)?
                self.checkCertificateVerify(raw, body, false)?
                self.state = State.ServerWaitFinished
                Ok(())
            }
            State.ServerWaitFinished => {
                self.expect(kind, HS_FINISHED)?
                self.serverFinished(raw, body)
            }
            State.Connected => self.postHandshake(kind, body)
            State.Failed => Ok(())
        }
    }

    func expect(&self, kind: uint8, want: uint8) -> Result<()> {
        if kind != want {
            return Err(Error.unexpected("tls: unexpected handshake message"))
        }
        Ok(())
    }

    func postHandshake(&mut self, kind: uint8, body: &[uint8]) -> Result<()> {
        if kind == HS_NEW_SESSION_TICKET && self.isClient() {
            // Resumption isn't offered yet: tickets are read and dropped.
            return Ok(())
        }
        if kind == HS_KEY_UPDATE {
            if body.len() != 1 || body[0] > 1 {
                return Err(Error.decode("tls: malformed KeyUpdate"))
            }
            let next = match &self.readCipher {
                Some(c) => c.next()
                None => return Err(Error.local("tls: no read keys"))
            }
            self.readCipher = Some(next)
            self.keyChanged = true
            if body[0] == 1 && !self.closeSent {
                let msg = handshakeMessage(HS_KEY_UPDATE, &[0])
                self.writeHandshake(msg.asSlice())
                let nextWrite = match &self.writeCipher {
                    Some(c) => c.next()
                    None => return Err(Error.local("tls: no write keys"))
                }
                self.writeCipher = Some(nextWrite)
            }
            return Ok(())
        }
        Err(Error.unexpected("tls: unexpected post-handshake message"))
    }

    // ------------------------------------------------------------------
    // Writing
    // ------------------------------------------------------------------

    func writePlainRecord(&mut self, contentType: uint8, data: &[uint8]) {
        var pos: uint = 0
        loop {
            let n = if data.len() - pos < MAX_PLAINTEXT { data.len() - pos } else { MAX_PLAINTEXT }
            self.outgoing.push(contentType)
            self.outgoing.push(0x03)
            // The first ClientHello says TLS 1.0 for old middleboxes.
            self.outgoing.push(if contentType == CONTENT_HANDSHAKE && data[0] == HS_CLIENT_HELLO && !self.seenRetry { 0x01 } else { 0x03 })
            self.outgoing.push((n >> 8) as uint8)
            self.outgoing.push(n as uint8)
            self.outgoing.extendFromSlice(&data[pos..pos + n])
            pos += n
            if pos >= data.len() {
                break
            }
        }
    }

    func writeEncrypted(&mut self, contentType: uint8, data: &[uint8]) {
        var pos: uint = 0
        loop {
            let n = if data.len() - pos < MAX_PLAINTEXT { data.len() - pos } else { MAX_PLAINTEXT }
            let record = match &mut self.writeCipher {
                Some(c) => c.encrypt(contentType, &data[pos..pos + n])
                None => return
            }
            self.outgoing.extendFromSlice(record.asSlice())
            pos += n
            if pos >= data.len() {
                break
            }
        }
    }

    func writeHandshake(&mut self, msg: &[uint8]) {
        if self.writeCipher.isSome() {
            self.writeEncrypted(CONTENT_HANDSHAKE, msg)
        } else {
            self.writePlainRecord(CONTENT_HANDSHAKE, msg)
        }
    }

    func writeChangeCipherSpec(&mut self) {
        if !self.ccsSent {
            self.outgoing.extendFromSlice(&[CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
            self.ccsSent = true
        }
    }

    func sendAlert(&mut self, code: uint8) {
        let level: uint8 = if code == ALERT_CLOSE_NOTIFY || code == ALERT_USER_CANCELED { 1 } else { 2 }
        let payload: [uint8; 2] = [level, code]
        if self.writeCipher.isSome() {
            self.writeEncrypted(CONTENT_ALERT, &payload)
        } else {
            self.writePlainRecord(CONTENT_ALERT, &payload)
        }
    }

    // ------------------------------------------------------------------
    // Shared handshake pieces
    // ------------------------------------------------------------------

    func hash(&self) -> HashAlg {
        match self.suite {
            Some(s) => s.hash()
            None => HashAlg.Sha256
        }
    }

    func transcriptHash(&self) -> Vec<uint8> {
        self.hash().hash(self.transcript.asSlice())
    }

    /// Replaces the first ClientHello with its message_hash, as after a
    /// HelloRetryRequest.
    func hashFirstClientHello(&mut self, firstHello: &[uint8]) {
        let h = self.hash()
        let digest = h.hash(firstHello)
        var t: Vec<uint8> = Vec.new()
        t.push(HS_MESSAGE_HASH)
        putU24(&mut t, digest.len())
        t.extendFromSlice(digest.asSlice())
        self.transcript = t
    }

    func keyLog(&self) -> Option<KeyLog> {
        match &self.role {
            Role.Client(c) => c.inner.keyLog.clone()
            Role.Server(s) => s.inner.keyLog.clone()
        }
    }

    func logSecret(&self, label: &string, secret: &[uint8]) {
        if let Some(log) = self.keyLog() {
            log.write(label, &self.clientRandom, secret)
        }
    }

    func checkCertificateVerify(&mut self, raw: &[uint8], body: &[uint8], fromServer: bool) -> Result<()> {
        var d = Dec.new(body)
        let scheme = d.u16()?
        let signature = d.vec16()?
        d.expectEnd()?
        var offered = false
        for s in supportedSchemes().iter() {
            if *s == scheme {
                offered = true
            }
        }
        if !offered || !schemeAllowedInHandshake(scheme) {
            return Err(Error.illegal("tls: peer signed with a scheme that wasn't offered"))
        }
        let alg = SignatureAlgorithm.fromTlsCode(scheme).unwrap()
        let content = certificateVerifyContent(fromServer, self.transcriptHash().asSlice())
        let key = match self.peerChain[0].publicKey() {
            Ok(k) => k.clone()
            Err(e) => return Err(Error.badCertificate(e))
        }
        if key.verify(alg, content.asSlice(), signature).isErr() {
            return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_DECRYPT_ERROR, "tls: CertificateVerify signature doesn't verify"))
        }
        self.transcript.extendFromSlice(raw)
        Ok(())
    }

    /// Signs a CertificateVerify over the transcript so far.
    func certificateVerifyMessage(&self, identity: &Identity, fromServer: bool) -> Result<Vec<uint8>> {
        let signer = identity.signer()
        let content = certificateVerifyContent(fromServer, self.transcriptHash().asSlice())
        let signature = match signer.sign(content.asSlice()) {
            Ok(s) => s
            Err(_) => return Err(Error.local("tls: signing CertificateVerify failed"))
        }
        var body: Vec<uint8> = Vec.new()
        putU16(&mut body, signer.algorithm().tlsCode())
        putVec16(&mut body, signature.asSlice())
        Ok(handshakeMessage(HS_CERTIFICATE_VERIFY, body.asSlice()))
    }

    func finish(&mut self) {
        self.state = State.Connected
        self.info = Some(ConnectionInfo {
            version: Version.Tls13,
            suite: self.suite.unwrap(),
            group: self.group.unwrap(),
            alpn: match &self.alpn {
                Some(p) => Some(string.fromUtf8Lossy(p.asSlice()).intoOwned())
                None => None
            },
            serverName: self.serverName.clone(),
            peerCertificates: self.peerChain.clone(),
            resumed: false,
        })
    }
}

implement Debug for Connection {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.debugStruct("Connection")
            .field("client", &self.isClient())
            .field("state", &self.state)
            .finish()
    }
}

internal func isIpLiteral(name: &string) -> bool {
    name.parse<IpAddress>().isOk()
}

internal func nowSecs() -> int64 { Timestamp.now().asSecs() }
