// Handshake messages (RFC 8446 section 4).

package tls

import { SignatureAlgorithm } from "crypto"
import x509 from "crypto/x509"
import str from "str"

internal const HS_CLIENT_HELLO: uint8 = 1
internal const HS_SERVER_HELLO: uint8 = 2
internal const HS_NEW_SESSION_TICKET: uint8 = 4
internal const HS_END_OF_EARLY_DATA: uint8 = 5
internal const HS_ENCRYPTED_EXTENSIONS: uint8 = 8
internal const HS_CERTIFICATE: uint8 = 11
internal const HS_CERTIFICATE_REQUEST: uint8 = 13
internal const HS_CERTIFICATE_VERIFY: uint8 = 15
internal const HS_FINISHED: uint8 = 20
internal const HS_KEY_UPDATE: uint8 = 24
internal const HS_MESSAGE_HASH: uint8 = 254

internal const EXT_SERVER_NAME: uint16 = 0
internal const EXT_SUPPORTED_GROUPS: uint16 = 10
internal const EXT_SIGNATURE_ALGORITHMS: uint16 = 13
internal const EXT_ALPN: uint16 = 16
internal const EXT_PRE_SHARED_KEY: uint16 = 41
internal const EXT_EARLY_DATA: uint16 = 42
internal const EXT_SUPPORTED_VERSIONS: uint16 = 43
internal const EXT_COOKIE: uint16 = 44
internal const EXT_PSK_MODES: uint16 = 45
internal const EXT_SIGNATURE_ALGORITHMS_CERT: uint16 = 50
internal const EXT_KEY_SHARE: uint16 = 51

internal const VERSION_TLS12: uint16 = 0x0303
internal const VERSION_TLS13: uint16 = 0x0304

/// SHA-256("HelloRetryRequest"): a ServerHello with this random is a
/// HelloRetryRequest.
internal const HRR_RANDOM: [uint8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]

/// The signature schemes this version checks, in preference order.
/// PKCS #1 v1.5 is only for certificates, never CertificateVerify.
internal func supportedSchemes() -> Vec<uint16> {
    vec[0x0403, 0x0804, 0x0807, 0x0503, 0x0805, 0x0603, 0x0806, 0x0401, 0x0501, 0x0601]
}

/// Whether a scheme may sign a TLS 1.3 CertificateVerify.
internal func schemeAllowedInHandshake(code: uint16) -> bool {
    match SignatureAlgorithm.fromTlsCode(code) {
        Some(SignatureAlgorithm.RsaPkcs1Sha256) | Some(SignatureAlgorithm.RsaPkcs1Sha384) | Some(SignatureAlgorithm.RsaPkcs1Sha512) => false
        Some(_) => true
        None => false
    }
}

/// What a server sees of a ClientHello when picking a certificate.
@derive(Clone)
public struct ClientHello {
    random: [uint8; 32]
    sessionId: Vec<uint8>
    suites: Vec<uint16>
    serverName: Option<string>
    groups: Vec<uint16>
    schemes: Vec<uint16>
    alpn: Vec<Vec<uint8>>
    versions: Vec<uint16>
    keyShares: Vec<(uint16, Vec<uint8>)>
    cookie: Option<Vec<uint8>>
    hasEarlyData: bool
}

implement ClientHello {
    /// The name from the server_name extension (SNI), lowercased.
    public func serverName(&self) -> Option<&string> {
        match &self.serverName {
            Some(n) => Some(n.asStr())
            None => None
        }
    }

    /// The signature schemes the client accepts that this version knows.
    public func signatureSchemes(&self) -> Vec<SignatureAlgorithm> {
        var out: Vec<SignatureAlgorithm> = Vec.new()
        for code in self.schemes.iter() {
            if let Some(alg) = SignatureAlgorithm.fromTlsCode(*code) {
                out.push(alg)
            }
        }
        out
    }

    /// The application protocols the client offered (ALPN), in its order.
    public func alpn(&self) -> Vec<string> {
        var out: Vec<string> = Vec.new()
        for p in self.alpn.iter() {
            out.push(string.fromUtf8Lossy(p.asSlice()).intoOwned())
        }
        out
    }

    internal func parse(body: &[uint8]) -> Result<ClientHello> {
        var d = Dec.new(body)
        let _legacyVersion = d.u16()?
        var random: [uint8; 32] = [0; 32]
        let r = d.bytes(32)?
        var i: uint = 0
        while i < 32 {
            random[i] = r[i]
            i += 1
        }
        let sessionId = d.vec8()?
        if sessionId.len() > 32 {
            return Err(Error.decode("tls: session id too long"))
        }
        var suites: Vec<uint16> = Vec.new()
        var sd = Dec.new(d.vec16()?)
        while !sd.isEmpty() {
            suites.push(sd.u16()?)
        }
        let compression = d.vec8()?
        if compression.len() != 1 || compression[0] != 0 {
            return Err(Error.illegal("tls: compression offered"))
        }
        var hello = ClientHello {
            random,
            sessionId: toVec(sessionId),
            suites,
            serverName: None,
            groups: Vec.new(),
            schemes: Vec.new(),
            alpn: Vec.new(),
            versions: Vec.new(),
            keyShares: Vec.new(),
            cookie: None,
            hasEarlyData: false,
        }
        if d.isEmpty() {
            return Ok(hello)
        }
        var ed = Dec.new(d.vec16()?)
        d.expectEnd()?
        var seen: Vec<uint16> = Vec.new()
        while !ed.isEmpty() {
            let kind = ed.u16()?
            let data = ed.vec16()?
            for s in seen.iter() {
                if *s == kind {
                    return Err(Error.illegal("tls: duplicate extension"))
                }
            }
            seen.push(kind)
            var x = Dec.new(data)
            if kind == EXT_SERVER_NAME {
                var list = Dec.new(x.vec16()?)
                while !list.isEmpty() {
                    let nameType = list.u8()?
                    let name = list.vec16()?
                    if nameType == 0 {
                        match str.fromUtf8(name) {
                            Ok(s) => hello.serverName = Some(s.toAsciiLowercase())
                            Err(_) => return Err(Error.decode("tls: server name isn't UTF-8"))
                        }
                    }
                }
            } else if kind == EXT_SUPPORTED_GROUPS {
                var list = Dec.new(x.vec16()?)
                while !list.isEmpty() {
                    hello.groups.push(list.u16()?)
                }
            } else if kind == EXT_SIGNATURE_ALGORITHMS {
                var list = Dec.new(x.vec16()?)
                while !list.isEmpty() {
                    hello.schemes.push(list.u16()?)
                }
            } else if kind == EXT_ALPN {
                var list = Dec.new(x.vec16()?)
                while !list.isEmpty() {
                    let p = list.vec8()?
                    if p.len() == 0 {
                        return Err(Error.decode("tls: empty ALPN protocol"))
                    }
                    hello.alpn.push(toVec(p))
                }
            } else if kind == EXT_SUPPORTED_VERSIONS {
                var list = Dec.new(x.vec8()?)
                while !list.isEmpty() {
                    hello.versions.push(list.u16()?)
                }
            } else if kind == EXT_KEY_SHARE {
                var list = Dec.new(x.vec16()?)
                while !list.isEmpty() {
                    let group = list.u16()?
                    let share = list.vec16()?
                    hello.keyShares.push((group, toVec(share)))
                }
            } else if kind == EXT_COOKIE {
                hello.cookie = Some(toVec(x.vec16()?))
            } else if kind == EXT_EARLY_DATA {
                hello.hasEarlyData = true
            } else if kind == EXT_PRE_SHARED_KEY {
                // Must be last; resumption isn't offered by this server, so
                // the PSK is ignored and a full handshake follows.
                if !ed.isEmpty() {
                    return Err(Error.illegal("tls: pre_shared_key isn't the last extension"))
                }
            }
        }
        Ok(hello)
    }
}

/// A parsed ServerHello (or HelloRetryRequest).
internal struct ServerHello {
    random: [uint8; 32]
    sessionIdEcho: Vec<uint8>
    suite: uint16
    version: Option<uint16>
    keyShare: Option<(uint16, Vec<uint8>)>
    selectedGroup: Option<uint16>
    cookie: Option<Vec<uint8>>
}

implement ServerHello {
    internal func isRetry(&self) -> bool { bytesEqual(&self.random, &HRR_RANDOM) }

    internal func parse(body: &[uint8]) -> Result<ServerHello> {
        var d = Dec.new(body)
        let _legacyVersion = d.u16()?
        var random: [uint8; 32] = [0; 32]
        let r = d.bytes(32)?
        var i: uint = 0
        while i < 32 {
            random[i] = r[i]
            i += 1
        }
        let sessionIdEcho = toVec(d.vec8()?)
        let suite = d.u16()?
        if d.u8()? != 0 {
            return Err(Error.illegal("tls: server chose compression"))
        }
        var sh = ServerHello { random, sessionIdEcho, suite, version: None, keyShare: None, selectedGroup: None, cookie: None }
        if d.isEmpty() {
            return Ok(sh)
        }
        let retry = sh.isRetry()
        var ed = Dec.new(d.vec16()?)
        d.expectEnd()?
        while !ed.isEmpty() {
            let kind = ed.u16()?
            var x = Dec.new(ed.vec16()?)
            if kind == EXT_SUPPORTED_VERSIONS {
                sh.version = Some(x.u16()?)
                x.expectEnd()?
            } else if kind == EXT_KEY_SHARE {
                let group = x.u16()?
                if retry {
                    sh.selectedGroup = Some(group)
                } else {
                    sh.keyShare = Some((group, toVec(x.vec16()?)))
                }
                x.expectEnd()?
            } else if kind == EXT_COOKIE && retry {
                sh.cookie = Some(toVec(x.vec16()?))
            } else if kind == EXT_PRE_SHARED_KEY {
                return Err(Error.new(ErrorKind.Unsupported, ALERT_UNSUPPORTED_EXTENSION, "tls: server selected a PSK that wasn't offered"))
            } else {
                return Err(Error.new(ErrorKind.Unsupported, ALERT_UNSUPPORTED_EXTENSION, "tls: server sent an extension that wasn't offered"))
            }
        }
        Ok(sh)
    }
}

/// Encodes a ServerHello or HelloRetryRequest body.
internal func encodeServerHello(random: &[uint8], sessionId: &[uint8], suite: uint16, keyShare: &[uint8], cookie: Option<&[uint8]>) -> Vec<uint8> {
    var body: Vec<uint8> = Vec.new()
    putU16(&mut body, VERSION_TLS12)
    body.extendFromSlice(random)
    putVec8(&mut body, sessionId)
    putU16(&mut body, suite)
    body.push(0)
    var ext: Vec<uint8> = Vec.new()
    var v: Vec<uint8> = Vec.new()
    putU16(&mut v, VERSION_TLS13)
    putExtension(&mut ext, EXT_SUPPORTED_VERSIONS, v.asSlice())
    putExtension(&mut ext, EXT_KEY_SHARE, keyShare)
    if let Some(c) = cookie {
        var cv: Vec<uint8> = Vec.new()
        putVec16(&mut cv, c)
        putExtension(&mut ext, EXT_COOKIE, cv.asSlice())
    }
    putVec16(&mut body, ext.asSlice())
    handshakeMessage(HS_SERVER_HELLO, body.asSlice())
}

/// Encodes a Certificate message body.
internal func encodeCertificate(context: &[uint8], chain: &[x509.Certificate]) -> Vec<uint8> {
    var list: Vec<uint8> = Vec.new()
    for c in chain.iter() {
        putVec24(&mut list, c.toDer())
        putU16(&mut list, 0)
    }
    var body: Vec<uint8> = Vec.new()
    putVec8(&mut body, context)
    putVec24(&mut body, list.asSlice())
    handshakeMessage(HS_CERTIFICATE, body.asSlice())
}

/// Parses a Certificate message body into its context and chain.
internal func parseCertificate(body: &[uint8]) -> Result<(Vec<uint8>, Vec<x509.Certificate>)> {
    var d = Dec.new(body)
    let context = toVec(d.vec8()?)
    var list = Dec.new(d.vec24()?)
    d.expectEnd()?
    var chain: Vec<x509.Certificate> = Vec.new()
    while !list.isEmpty() {
        let der = list.vec24()?
        let _ext = list.vec16()?
        match x509.Certificate.fromDer(der) {
            Ok(c) => chain.push(c)
            Err(e) => return Err(Error.badCertificate(e))
        }
    }
    Ok((context, chain))
}

/// The content a CertificateVerify signs.
internal func certificateVerifyContent(server: bool, transcriptHash: &[uint8]) -> Vec<uint8> {
    var out: Vec<uint8> = Vec.new()
    var i: uint = 0
    while i < 64 {
        out.push(0x20)
        i += 1
    }
    if server {
        out.extendFromSlice("TLS 1.3, server CertificateVerify".asBytes())
    } else {
        out.extendFromSlice("TLS 1.3, client CertificateVerify".asBytes())
    }
    out.push(0)
    out.extendFromSlice(transcriptHash)
    out
}

/// The signature_algorithms extension body.
internal func encodeSchemes(schemes: &[uint16]) -> Vec<uint8> {
    var list: Vec<uint8> = Vec.new()
    for s in schemes.iter() {
        putU16(&mut list, *s)
    }
    var out: Vec<uint8> = Vec.new()
    putVec16(&mut out, list.asSlice())
    out
}

/// The ALPN extension body.
internal func encodeAlpn(protocols: &[Vec<uint8>]) -> Vec<uint8> {
    var list: Vec<uint8> = Vec.new()
    for p in protocols.iter() {
        putVec8(&mut list, p.asSlice())
    }
    var out: Vec<uint8> = Vec.new()
    putVec16(&mut out, list.asSlice())
    out
}
