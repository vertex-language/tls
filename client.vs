// The client's half of the TLS 1.3 handshake.

package tls

import { SignatureAlgorithm, constantTimeEquals } from "crypto"

const DOWNGRADE_TLS12: [uint8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]
const DOWNGRADE_TLS11: [uint8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00]

implement Connection {
    func clientConfig(&self) -> ClientConfig {
        match &self.role {
            Role.Client(c) => c.clone()
            Role.Server(_) => panic("tls: not a client")
        }
    }

    internal func buildClientHello(&self, cookie: Option<&[uint8]>) -> Vec<uint8> {
        let config = self.clientConfig()
        var body: Vec<uint8> = Vec.new()
        putU16(&mut body, VERSION_TLS12)
        body.extendFromSlice(&self.clientRandom)
        putVec8(&mut body, self.sessionId.asSlice())
        var suites: Vec<uint8> = Vec.new()
        for s in config.inner.suites.iter() {
            putU16(&mut suites, s.code())
        }
        putVec16(&mut body, suites.asSlice())
        putVec8(&mut body, &[0])

        var ext: Vec<uint8> = Vec.new()
        if let Some(name) = &self.serverName {
            if !isIpLiteral(name.asStr()) {
                var entry: Vec<uint8> = Vec.new()
                entry.push(0)
                putVec16(&mut entry, name.asBytes())
                var list: Vec<uint8> = Vec.new()
                putVec16(&mut list, entry.asSlice())
                putExtension(&mut ext, EXT_SERVER_NAME, list.asSlice())
            }
        }
        var versions: Vec<uint8> = Vec.new()
        putU16(&mut versions, VERSION_TLS13)
        var vbody: Vec<uint8> = Vec.new()
        putVec8(&mut vbody, versions.asSlice())
        putExtension(&mut ext, EXT_SUPPORTED_VERSIONS, vbody.asSlice())

        var groups: Vec<uint8> = Vec.new()
        for g in config.inner.groups.iter() {
            putU16(&mut groups, g.code())
        }
        var gbody: Vec<uint8> = Vec.new()
        putVec16(&mut gbody, groups.asSlice())
        putExtension(&mut ext, EXT_SUPPORTED_GROUPS, gbody.asSlice())

        putExtension(&mut ext, EXT_SIGNATURE_ALGORITHMS, encodeSchemes(supportedSchemes().asSlice()).asSlice())

        var shares: Vec<uint8> = Vec.new()
        for (group, key) in self.shares.iter() {
            putU16(&mut shares, group.code())
            putVec16(&mut shares, keySharePublic(key).asSlice())
        }
        var sbody: Vec<uint8> = Vec.new()
        putVec16(&mut sbody, shares.asSlice())
        putExtension(&mut ext, EXT_KEY_SHARE, sbody.asSlice())

        if !config.inner.alpn.isEmpty() {
            putExtension(&mut ext, EXT_ALPN, encodeAlpn(config.inner.alpn.asSlice()).asSlice())
        }
        if let Some(c) = cookie {
            var cbody: Vec<uint8> = Vec.new()
            putVec16(&mut cbody, c)
            putExtension(&mut ext, EXT_COOKIE, cbody.asSlice())
        }
        putVec16(&mut body, ext.asSlice())
        handshakeMessage(HS_CLIENT_HELLO, body.asSlice())
    }

    func clientServerHello(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        let config = self.clientConfig()
        let sh = ServerHello.parse(body)?
        if sh.version != Some(VERSION_TLS13) {
            return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_PROTOCOL_VERSION, "tls: server doesn't speak TLS 1.3"))
        }
        let tail = &sh.random[24..32]
        if bytesEqual(tail, &DOWNGRADE_TLS12) || bytesEqual(tail, &DOWNGRADE_TLS11) {
            return Err(Error.illegal("tls: downgrade detected"))
        }
        if !bytesEqual(sh.sessionIdEcho.asSlice(), self.sessionId.asSlice()) {
            return Err(Error.illegal("tls: server didn't echo the session id"))
        }
        let suite = match CipherSuite.fromCode(sh.suite) {
            Some(s) => s
            None => return Err(Error.illegal("tls: server chose a cipher suite that wasn't offered"))
        }
        var offered = false
        for s in config.inner.suites.iter() {
            if *s == suite {
                offered = true
            }
        }
        if !offered {
            return Err(Error.illegal("tls: server chose a cipher suite that wasn't offered"))
        }
        if self.seenRetry && self.suite != Some(suite) {
            return Err(Error.illegal("tls: server changed cipher suite after HelloRetryRequest"))
        }

        if sh.isRetry() {
            if self.seenRetry {
                return Err(Error.unexpected("tls: second HelloRetryRequest"))
            }
            self.seenRetry = true
            self.suite = Some(suite)
            let group = match sh.selectedGroup {
                Some(code) => match Group.fromCode(code) {
                    Some(g) => g
                    None => return Err(Error.illegal("tls: HelloRetryRequest asks for an unknown group"))
                }
                None => return Err(Error.illegal("tls: HelloRetryRequest names no group"))
            }
            var allowed = false
            for g in config.inner.groups.iter() {
                if *g == group {
                    allowed = true
                }
            }
            for (g, _) in self.shares.iter() {
                if *g == group {
                    allowed = false
                }
            }
            if !allowed {
                return Err(Error.illegal("tls: HelloRetryRequest asks for a group that can't be used"))
            }
            let first = self.transcript.clone()
            self.hashFirstClientHello(first.asSlice())
            self.transcript.extendFromSlice(raw)
            let (k, _) = KeySharePrivate.generate(group)
            self.shares = Vec.new()
            self.shares.push((group, k))
            self.writeChangeCipherSpec()
            let hello = match &sh.cookie {
                Some(c) => self.buildClientHello(Some(c.asSlice()))
                None => self.buildClientHello(None)
            }
            self.transcript.extendFromSlice(hello.asSlice())
            self.writeHandshake(hello.asSlice())
            return Ok(())
        }

        let (groupCode, serverShare) = match &sh.keyShare {
            Some((g, s)) => (*g, s.clone())
            None => return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_MISSING_EXTENSION, "tls: server sent no key share"))
        }
        var shared: Option<Vec<uint8>> = None
        var chosen: Option<Group> = None
        for (g, key) in self.shares.iter() {
            if g.code() == groupCode {
                shared = Some(key.complete(serverShare.asSlice())?)
                chosen = Some(*g)
            }
        }
        let secret = match shared {
            Some(s) => s
            None => return Err(Error.illegal("tls: server key share is for a group that wasn't offered"))
        }
        self.shares = Vec.new()
        self.group = chosen
        self.suite = Some(suite)
        self.transcript.extendFromSlice(raw)

        var schedule = KeySchedule.new(suite.hash())
        schedule.toHandshake(secret.asSlice())
        let th = self.transcriptHash()
        self.clientHs = schedule.derive("c hs traffic", th.asSlice())
        self.serverHs = schedule.derive("s hs traffic", th.asSlice())
        self.schedule = Some(schedule)
        self.logSecret("CLIENT_HANDSHAKE_TRAFFIC_SECRET", self.clientHs.asSlice())
        self.logSecret("SERVER_HANDSHAKE_TRAFFIC_SECRET", self.serverHs.asSlice())
        self.readCipher = Some(RecordCipher.new(suite, self.serverHs.asSlice()))
        self.writeCipher = Some(RecordCipher.new(suite, self.clientHs.asSlice()))
        self.keyChanged = true
        self.state = State.ClientWaitEncryptedExtensions
        Ok(())
    }

    func clientEncryptedExtensions(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        let config = self.clientConfig()
        var d = Dec.new(body)
        var ed = Dec.new(d.vec16()?)
        d.expectEnd()?
        while !ed.isEmpty() {
            let kind = ed.u16()?
            var x = Dec.new(ed.vec16()?)
            if kind == EXT_ALPN {
                var list = Dec.new(x.vec16()?)
                let proto = list.vec8()?
                list.expectEnd()?
                var offered = false
                for p in config.inner.alpn.iter() {
                    if bytesEqual(p.asSlice(), proto) {
                        offered = true
                    }
                }
                if !offered {
                    return Err(Error.illegal("tls: server chose an application protocol that wasn't offered"))
                }
                self.alpn = Some(toVec(proto))
            } else if kind == EXT_EARLY_DATA || kind == EXT_KEY_SHARE || kind == EXT_SUPPORTED_VERSIONS || kind == EXT_PRE_SHARED_KEY {
                return Err(Error.new(ErrorKind.Unsupported, ALERT_UNSUPPORTED_EXTENSION, "tls: unexpected extension in EncryptedExtensions"))
            }
        }
        self.transcript.extendFromSlice(raw)
        self.state = State.ClientWaitCertificateOrRequest
        Ok(())
    }

    func clientCertificateRequest(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        var d = Dec.new(body)
        let context = toVec(d.vec8()?)
        var ed = Dec.new(d.vec16()?)
        d.expectEnd()?
        var schemes: Vec<uint16> = Vec.new()
        while !ed.isEmpty() {
            let kind = ed.u16()?
            var x = Dec.new(ed.vec16()?)
            if kind == EXT_SIGNATURE_ALGORITHMS {
                var list = Dec.new(x.vec16()?)
                while !list.isEmpty() {
                    schemes.push(list.u16()?)
                }
            }
        }
        if schemes.isEmpty() {
            return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_MISSING_EXTENSION, "tls: CertificateRequest has no signature_algorithms"))
        }
        self.certRequest = Some((context, schemes))
        self.transcript.extendFromSlice(raw)
        self.state = State.ClientWaitCertificate
        Ok(())
    }

    func clientCertificate(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        let (context, chain) = parseCertificate(body)?
        if !context.isEmpty() {
            return Err(Error.illegal("tls: server certificate has a request context"))
        }
        if chain.isEmpty() {
            return Err(Error.decode("tls: server sent no certificate"))
        }
        let name = self.serverName.clone().unwrap()
        match self.clientConfig().verify(chain.asSlice(), name.asStr()) {
            Ok(()) => {}
            Err(e) => return Err(Error.badCertificate(e))
        }
        self.peerChain = chain
        self.transcript.extendFromSlice(raw)
        self.state = State.ClientWaitCertificateVerify
        Ok(())
    }

    func clientFinished(&mut self, raw: &[uint8], body: &[uint8]) -> Result<()> {
        let config = self.clientConfig()
        let h = self.hash()
        let suite = self.suite.unwrap()
        let expected = h.finishedMac(self.serverHs.asSlice(), self.transcriptHash().asSlice())
        if !constantTimeEquals(expected.asSlice(), body) {
            return Err(Error.new(ErrorKind.HandshakeFailed, ALERT_DECRYPT_ERROR, "tls: server Finished doesn't verify"))
        }
        self.transcript.extendFromSlice(raw)
        let th = self.transcriptHash()
        var schedule = self.schedule.take().unwrap()
        schedule.toMaster()
        self.clientAp = schedule.derive("c ap traffic", th.asSlice())
        let serverAp = schedule.derive("s ap traffic", th.asSlice())
        self.schedule = Some(schedule)
        self.logSecret("CLIENT_TRAFFIC_SECRET_0", self.clientAp.asSlice())
        self.logSecret("SERVER_TRAFFIC_SECRET_0", serverAp.asSlice())
        self.readCipher = Some(RecordCipher.new(suite, serverAp.asSlice()))
        self.keyChanged = true

        // The second flight: [Certificate, CertificateVerify,] Finished.
        self.writeChangeCipherSpec()
        if let Some((context, schemes)) = self.certRequest.clone() {
            var usable: Option<Identity> = None
            if let Some(id) = &config.inner.identity {
                let code = id.signer().algorithm().tlsCode()
                for s in schemes.iter() {
                    if *s == code && schemeAllowedInHandshake(code) {
                        usable = Some(id.clone())
                    }
                }
            }
            match usable {
                Some(id) => {
                    let cert = encodeCertificate(context.asSlice(), id.chain())
                    self.transcript.extendFromSlice(cert.asSlice())
                    self.writeHandshake(cert.asSlice())
                    let cv = self.certificateVerifyMessage(&id, false)?
                    self.transcript.extendFromSlice(cv.asSlice())
                    self.writeHandshake(cv.asSlice())
                }
                None => {
                    let cert = encodeCertificate(context.asSlice(), &[])
                    self.transcript.extendFromSlice(cert.asSlice())
                    self.writeHandshake(cert.asSlice())
                }
            }
        }
        let mac = h.finishedMac(self.clientHs.asSlice(), self.transcriptHash().asSlice())
        let fin = handshakeMessage(HS_FINISHED, mac.asSlice())
        self.transcript.extendFromSlice(fin.asSlice())
        self.writeHandshake(fin.asSlice())
        self.writeCipher = Some(RecordCipher.new(suite, self.clientAp.asSlice()))
        self.finish()
        Ok(())
    }
}

/// The public bytes of a client key share, regenerated from the key.
internal func keySharePublic(key: &KeySharePrivate) -> Vec<uint8> {
    match key {
        KeySharePrivate.Hybrid(k) => k.publicKey().toBytes()
        KeySharePrivate.X(k) => toVec(&k.publicKey().toBytes())
        KeySharePrivate.P256(k) => k.publicKey().toBytes()
        KeySharePrivate.P384(k) => k.publicKey().toBytes()
    }
}
