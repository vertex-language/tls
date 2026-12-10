// The server's half of the TLS 1.3 handshake.

package tls

import random from "random"
import { constantTimeEquals } from "crypto"
import x509 from "crypto/x509"

implement Connection {
    func serverConfig(&self) -> ServerConfig {
        match &self.role {
            Role.Server(s) => s.clone()
            Role.Client(_) => panic("tls: not a server")
        }
    }

    func serverClientHello(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        let config = self.serverConfig()
        let hello = ClientHello.parse(body)?
        var speaks13 = false
        for v in hello.versions.iter() {
            if *v == VERSION_TLS13 {
                speaks13 = true
            }
        }
        if !speaks13 {
            return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_PROTOCOL_VERSION, "tls: client doesn't speak TLS 1.3"))
        }

        var group: Option<Group> = None
        var clientShare: Vec<uint8> = Vec.new()
        if self.seenRetry {
            // The second ClientHello must answer the HelloRetryRequest.
            let want = self.retryGroup.unwrap()
            for (code, share) in hello.keyShares.iter() {
                if *code == want.code() {
                    group = Some(want)
                    clientShare = share.clone()
                }
            }
            if group.isNone() || hello.keyShares.len() != 1 {
                return Err(Error.illegal("tls: second ClientHello doesn't answer the HelloRetryRequest"))
            }
            var stillOffered = false
            let chosen = self.suite.unwrap().code()
            for s in hello.suites.iter() {
                if *s == chosen {
                    stillOffered = true
                }
            }
            if !stillOffered {
                return Err(Error.illegal("tls: second ClientHello dropped the cipher suite"))
            }
        } else {
            self.sessionId = hello.sessionId.clone()
            self.clientRandom = hello.random
            self.serverName = hello.serverName.clone()

            var suite: Option<CipherSuite> = None
            for s in config.inner.suites.iter() {
                for c in hello.suites.iter() {
                    if *c == s.code() && suite.isNone() {
                        suite = Some(*s)
                    }
                }
            }
            match suite {
                Some(s) => self.suite = Some(s)
                None => return Err(Error.handshake("tls: no cipher suite in common"))
            }

            // A group the client sent a share for, else one it supports.
            for g in config.inner.groups.iter() {
                if group.isNone() {
                    for (code, share) in hello.keyShares.iter() {
                        if *code == g.code() && group.isNone() {
                            group = Some(*g)
                            clientShare = share.clone()
                        }
                    }
                }
            }
            var retryWith: Option<Group> = None
            if group.isNone() {
                for g in config.inner.groups.iter() {
                    for code in hello.groups.iter() {
                        if *code == g.code() && retryWith.isNone() {
                            retryWith = Some(*g)
                        }
                    }
                }
                if retryWith.isNone() {
                    return Err(Error.handshake("tls: no key exchange group in common"))
                }
            }

            let identity = match config.inner.resolver.resolve(&hello) {
                Some(id) => id
                None => return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_UNRECOGNIZED_NAME, "tls: no certificate for the requested name"))
            }
            let code = identity.signer().algorithm().tlsCode()
            var accepted = false
            for s in hello.schemes.iter() {
                if *s == code {
                    accepted = true
                }
            }
            if !accepted || !schemeAllowedInHandshake(code) {
                return Err(Error.handshake("tls: client doesn't accept the certificate's signature scheme"))
            }
            self.identity = Some(identity)

            if !config.inner.alpn.isEmpty() && !hello.alpn.isEmpty() {
                for p in config.inner.alpn.iter() {
                    if self.alpn.isNone() {
                        for c in hello.alpn.iter() {
                            if bytesEqual(p.asSlice(), c.asSlice()) {
                                self.alpn = Some(p.clone())
                            }
                        }
                    }
                }
                if self.alpn.isNone() {
                    return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_NO_APPLICATION_PROTOCOL, "tls: no application protocol in common"))
                }
            }

            if let Some(g) = retryWith {
                self.seenRetry = true
                self.retryGroup = Some(g)
                self.hashFirstClientHello(raw)
                var ks: Vec<uint8> = Vec.new()
                putU16(&mut ks, g.code())
                let hrr = encodeServerHello(&HRR_RANDOM, self.sessionId.asSlice(), self.suite.unwrap().code(), ks.asSlice(), None)
                self.transcript.extendFromSlice(hrr.asSlice())
                self.writeHandshake(hrr.asSlice())
                self.writeChangeCipherSpec()
                return Ok(())
            }
        }

        let suite = self.suite.unwrap()
        let g = group.unwrap()
        let (serverShare, shared) = serverKeyExchange(g, clientShare.asSlice())?
        self.group = Some(g)
        self.transcript.extendFromSlice(raw)

        var serverRandom: [uint8; 32] = [0; 32]
        random.fill(&mut serverRandom)
        var ks: Vec<uint8> = Vec.new()
        putU16(&mut ks, g.code())
        putVec16(&mut ks, serverShare.asSlice())
        let sh = encodeServerHello(&serverRandom, self.sessionId.asSlice(), suite.code(), ks.asSlice(), None)
        self.transcript.extendFromSlice(sh.asSlice())
        self.writeHandshake(sh.asSlice())
        self.writeChangeCipherSpec()

        let h = suite.hash()
        var schedule = KeySchedule.new(h)
        schedule.toHandshake(shared.asSlice())
        let th = self.transcriptHash()
        self.clientHs = schedule.derive("c hs traffic", th.asSlice())
        self.serverHs = schedule.derive("s hs traffic", th.asSlice())
        self.logSecret("CLIENT_HANDSHAKE_TRAFFIC_SECRET", self.clientHs.asSlice())
        self.logSecret("SERVER_HANDSHAKE_TRAFFIC_SECRET", self.serverHs.asSlice())
        self.writeCipher = Some(RecordCipher.new(suite, self.serverHs.asSlice()))
        self.readCipher = Some(RecordCipher.new(suite, self.clientHs.asSlice()))
        self.keyChanged = true

        // EncryptedExtensions
        var ext: Vec<uint8> = Vec.new()
        if let Some(p) = &self.alpn {
            var one: Vec<Vec<uint8>> = Vec.new()
            one.push(p.clone())
            putExtension(&mut ext, EXT_ALPN, encodeAlpn(one.asSlice()).asSlice())
        }
        var eeBody: Vec<uint8> = Vec.new()
        putVec16(&mut eeBody, ext.asSlice())
        let ee = handshakeMessage(HS_ENCRYPTED_EXTENSIONS, eeBody.asSlice())
        self.transcript.extendFromSlice(ee.asSlice())
        var flight: Vec<uint8> = ee

        // CertificateRequest
        let askClient = match &config.inner.clientAuth {
            ClientAuth.None => false
            _ => true
        }
        if askClient {
            var crExt: Vec<uint8> = Vec.new()
            putExtension(&mut crExt, EXT_SIGNATURE_ALGORITHMS, encodeSchemes(supportedSchemes().asSlice()).asSlice())
            var crBody: Vec<uint8> = Vec.new()
            putVec8(&mut crBody, &[])
            putVec16(&mut crBody, crExt.asSlice())
            let cr = handshakeMessage(HS_CERTIFICATE_REQUEST, crBody.asSlice())
            self.transcript.extendFromSlice(cr.asSlice())
            flight.extendFromSlice(cr.asSlice())
        }

        // Certificate, CertificateVerify
        let identity = self.identity.clone().unwrap()
        let cert = encodeCertificate(&[], identity.chain())
        self.transcript.extendFromSlice(cert.asSlice())
        flight.extendFromSlice(cert.asSlice())
        let cv = self.certificateVerifyMessage(&identity, true)?
        self.transcript.extendFromSlice(cv.asSlice())
        flight.extendFromSlice(cv.asSlice())

        // Finished
        let mac = h.finishedMac(self.serverHs.asSlice(), self.transcriptHash().asSlice())
        let fin = handshakeMessage(HS_FINISHED, mac.asSlice())
        self.transcript.extendFromSlice(fin.asSlice())
        flight.extendFromSlice(fin.asSlice())
        self.writeHandshake(flight.asSlice())

        let th2 = self.transcriptHash()
        schedule.toMaster()
        self.clientAp = schedule.derive("c ap traffic", th2.asSlice())
        let serverAp = schedule.derive("s ap traffic", th2.asSlice())
        self.schedule = Some(schedule)
        self.logSecret("CLIENT_TRAFFIC_SECRET_0", self.clientAp.asSlice())
        self.logSecret("SERVER_TRAFFIC_SECRET_0", serverAp.asSlice())
        self.writeCipher = Some(RecordCipher.new(suite, serverAp.asSlice()))
        self.state = if askClient { State.ServerWaitCertificate } else { State.ServerWaitFinished }
        Ok(())
    }

    func serverClientCertificate(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        let config = self.serverConfig()
        let (context, chain) = parseCertificate(body)?
        if !context.isEmpty() {
            return Err(Error.illegal("tls: client certificate has the wrong request context"))
        }
        self.transcript.extendFromSlice(raw)
        if chain.isEmpty() {
            match &config.inner.clientAuth {
                ClientAuth.Required(_) => {
                    return Err(Error.new(ErrorKind.BadCertificate, ALERT_CERTIFICATE_REQUIRED, "tls: client sent no certificate"))
                }
                _ => {
                    self.state = State.ServerWaitFinished
                    return Ok(())
                }
            }
        }
        let roots = match &config.inner.clientAuth {
            ClientAuth.Required(r) => r.clone()
            ClientAuth.Optional(r) => r.clone()
            ClientAuth.None => RootStore.empty()
        }
        let options = x509.VerifyOptions.new(nowSecs()).withPurpose(x509.Purpose.ClientAuth)
        match x509.verifyChain(&chain[0], &chain[1..], roots.certificates(), &options) {
            Ok(_) => {}
            Err(e) => return Err(Error.badCertificate(e))
        }
        self.peerChain = chain
        self.state = State.ServerWaitCertificateVerify
        Ok(())
    }

    func serverFinished(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        let suite = self.suite.unwrap()
        let expected = self.hash().finishedMac(self.clientHs.asSlice(), self.transcriptHash().asSlice())
        if !constantTimeEquals(expected.asSlice(), body) {
            return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_DECRYPT_ERROR, "tls: client Finished doesn't verify"))
        }
        self.transcript.extendFromSlice(raw)
        self.readCipher = Some(RecordCipher.new(suite, self.clientAp.asSlice()))
        self.keyChanged = true
        self.finish()
        Ok(())
    }
}
