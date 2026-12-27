// Cipher suites, the TLS 1.3 key schedule (RFC 8446 section 7) and record
// protection.

package tls

import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import {
    Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, HashFunction, Hkdf, Hmac, Sha256, Sha384,
} from "crypto"

/// A TLS 1.3 cipher suite.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256`
    Aes128GcmSha256
    /// `TLS_AES_256_GCM_SHA384`
    Aes256GcmSha384
    /// `TLS_CHACHA20_POLY1305_SHA256`
    ChaCha20Poly1305Sha256
}

implement CipherSuite {
    /// The suite's IANA code point.
    public func code(&self) -> uint16 {
        match self {
            CipherSuite.Aes128GcmSha256 => 0x1301
            CipherSuite.Aes256GcmSha384 => 0x1302
            CipherSuite.ChaCha20Poly1305Sha256 => 0x1303
        }
    }

    /// The suite for a code point, if it's one this version speaks.
    public func fromCode(code: uint16) -> Option<CipherSuite> {
        match code {
            0x1301 => Some(CipherSuite.Aes128GcmSha256)
            0x1302 => Some(CipherSuite.Aes256GcmSha384)
            0x1303 => Some(CipherSuite.ChaCha20Poly1305Sha256)
            _ => None
        }
    }

    /// The IANA name, such as `TLS_AES_128_GCM_SHA256`.
    public func name(&self) -> &static string {
        match self {
            CipherSuite.Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256"
            CipherSuite.Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384"
            CipherSuite.ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256"
        }
    }

    internal func hash(&self) -> HashAlg {
        match self {
            CipherSuite.Aes256GcmSha384 => HashAlg.Sha384
            _ => HashAlg.Sha256
        }
    }

    internal func keyLen(&self) -> uint {
        match self {
            CipherSuite.Aes128GcmSha256 => 16
            _ => 32
        }
    }
}

implement Display for CipherSuite {
    func fmt(&self, f: &mut Formatter) -> error<FmtError> { f.writeStr(self.name())? }
}

/// The suites in default preference order.
internal func defaultSuites() -> Vec<CipherSuite> {
    vec[CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384, CipherSuite.ChaCha20Poly1305Sha256]
}

/// The transcript and key schedule hash.
@derive(Clone, Copy, PartialEq, Eq, Debug)
internal enum HashAlg {
    Sha256
    Sha384
}

implement HashAlg {
    internal func len(&self) -> uint {
        match self {
            HashAlg.Sha256 => 32
            HashAlg.Sha384 => 48
        }
    }

    internal func hash(&self, data: &[uint8]) -> Vec<uint8> {
        match self {
            HashAlg.Sha256 => Sha256.hash(data).toVec()
            HashAlg.Sha384 => Sha384.hash(data).toVec()
        }
    }

    internal func hmac(&self, key: &[uint8], data: &[uint8]) -> Vec<uint8> {
        match self {
            HashAlg.Sha256 => Hmac<Sha256>.sign(key, data).toVec()
            HashAlg.Sha384 => Hmac<Sha384>.sign(key, data).toVec()
        }
    }

    /// HKDF-Extract: HMAC(salt, ikm).
    internal func extract(&self, salt: &[uint8], ikm: &[uint8]) -> Vec<uint8> {
        self.hmac(salt, ikm)
    }

    /// HKDF-Expand-Label(secret, label, context, length).
    internal func expandLabel(&self, secret: &[uint8], label: &string, context: &[uint8], length: uint) -> Vec<uint8> {
        var info: Vec<uint8> = Vec.new()
        putU16(&mut info, length as uint16)
        info.push((6 + label.len()) as uint8)
        info.extendFromSlice("tls13 ".asBytes())
        info.extendFromSlice(label.asBytes())
        putVec8(&mut info, context)
        var out: Vec<uint8> = Vec.new()
        out.resize(length, 0)
        match self {
            HashAlg.Sha256 => Hkdf<Sha256>.fromPseudorandomKey(secret).unwrap().expand(info.asSlice(), out.asMutSlice()).unwrap()
            HashAlg.Sha384 => Hkdf<Sha384>.fromPseudorandomKey(secret).unwrap().expand(info.asSlice(), out.asMutSlice()).unwrap()
        }
        out
    }

    /// Derive-Secret(secret, label, messages), given the transcript hash.
    internal func deriveSecret(&self, secret: &[uint8], label: &string, transcriptHash: &[uint8]) -> Vec<uint8> {
        self.expandLabel(secret, label, transcriptHash, self.len())
    }

    /// The Finished message's verify_data for a traffic secret.
    internal func finishedMac(&self, baseKey: &[uint8], transcriptHash: &[uint8]) -> Vec<uint8> {
        let key = self.expandLabel(baseKey, "finished", &[], self.len())
        self.hmac(key.asSlice(), transcriptHash)
    }
}

/// The key schedule's running secret: early, then handshake, then master.
internal struct KeySchedule {
    hash: HashAlg
    secret: Vec<uint8>
}

implement KeySchedule {
    /// The early secret, with no pre-shared key.
    internal func new(hash: HashAlg) -> KeySchedule {
        var zeros: Vec<uint8> = Vec.new()
        zeros.resize(hash.len(), 0)
        let secret = hash.extract(zeros.asSlice(), zeros.asSlice())
        KeySchedule { hash, secret }
    }

    /// Moves to the handshake secret with the (EC)DHE shared secret.
    internal func toHandshake(&mut self, shared: &[uint8]) {
        let salt = self.derivedSalt()
        self.secret = self.hash.extract(salt.asSlice(), shared)
    }

    /// Moves to the master secret.
    internal func toMaster(&mut self) {
        let salt = self.derivedSalt()
        var zeros: Vec<uint8> = Vec.new()
        zeros.resize(self.hash.len(), 0)
        self.secret = self.hash.extract(salt.asSlice(), zeros.asSlice())
    }

    func derivedSalt(&self) -> Vec<uint8> {
        let empty = self.hash.hash(&[])
        self.hash.deriveSecret(self.secret.asSlice(), "derived", empty.asSlice())
    }

    internal func derive(&self, label: &string, transcriptHash: &[uint8]) -> Vec<uint8> {
        self.hash.deriveSecret(self.secret.asSlice(), label, transcriptHash)
    }
}

/// An AEAD keyed for one direction.
internal enum AeadKey {
    A128(Aes128Gcm)
    A256(Aes256Gcm)
    ChaCha(ChaCha20Poly1305)
}

implement AeadKey {
    internal func new(suite: CipherSuite, key: &[uint8]) -> AeadKey {
        match suite {
            CipherSuite.Aes128GcmSha256 => AeadKey.A128(Aes128Gcm.fromBytes(key).unwrap())
            CipherSuite.Aes256GcmSha384 => AeadKey.A256(Aes256Gcm.fromBytes(key).unwrap())
            CipherSuite.ChaCha20Poly1305Sha256 => AeadKey.ChaCha(ChaCha20Poly1305.fromBytes(key).unwrap())
        }
    }

    internal func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], aad: &[uint8]) -> Vec<uint8> {
        match self {
            AeadKey.A128(k) => k.seal(nonce, plaintext, aad)
            AeadKey.A256(k) => k.seal(nonce, plaintext, aad)
            AeadKey.ChaCha(k) => k.seal(nonce, plaintext, aad)
        }
    }

    /// Encrypts `buffer` in place and returns the tag.
    internal func sealInPlace(&self, nonce: &[uint8; 12], aad: &[uint8], buffer: &mut [uint8]) -> [uint8; 16] {
        match self {
            AeadKey.A128(k) => k.sealInPlaceDetached(nonce, aad, buffer)
            AeadKey.A256(k) => k.sealInPlaceDetached(nonce, aad, buffer)
            AeadKey.ChaCha(k) => k.sealInPlaceDetached(nonce, aad, buffer)
        }
    }

    /// Checks and decrypts `buffer` (ciphertext then tag) in place,
    /// returning the plaintext length.
    internal func openInPlace(&self, nonce: &[uint8; 12], aad: &[uint8], buffer: &mut [uint8]) -> Option<uint> {
        let opened = match self {
            AeadKey.A128(k) => k.openInPlace(nonce, aad, buffer)
            AeadKey.A256(k) => k.openInPlace(nonce, aad, buffer)
            AeadKey.ChaCha(k) => k.openInPlace(nonce, aad, buffer)
        }
        match opened {
            Ok(p) => Some(p.len())
            Err(_) => None
        }
    }

    internal func open(&self, nonce: &[uint8; 12], sealed: &[uint8], aad: &[uint8]) -> Option<Vec<uint8>> {
        let opened = match self {
            AeadKey.A128(k) => k.open(nonce, sealed, aad)
            AeadKey.A256(k) => k.open(nonce, sealed, aad)
            AeadKey.ChaCha(k) => k.open(nonce, sealed, aad)
        }
        opened.ok()
    }
}

internal const CONTENT_CHANGE_CIPHER_SPEC: uint8 = 20
internal const CONTENT_ALERT: uint8 = 21
internal const CONTENT_HANDSHAKE: uint8 = 22
internal const CONTENT_APPLICATION_DATA: uint8 = 23

/// The most plaintext one record carries.
internal const MAX_PLAINTEXT: uint = 16384

/// Record protection for one direction under one traffic secret.
internal struct RecordCipher {
    suite: CipherSuite
    secret: Vec<uint8>
    aead: AeadKey
    iv: [uint8; 12]
    seq: uint64
}

implement RecordCipher {
    internal func new(suite: CipherSuite, secret: &[uint8]) -> RecordCipher {
        let h = suite.hash()
        let key = h.expandLabel(secret, "key", &[], suite.keyLen())
        let ivBytes = h.expandLabel(secret, "iv", &[], 12)
        var iv: [uint8; 12] = [0; 12]
        var i: uint = 0
        while i < 12 {
            iv[i] = ivBytes[i]
            i += 1
        }
        RecordCipher { suite, secret: toVec(secret), aead: AeadKey.new(suite, key.asSlice()), iv, seq: 0 }
    }

    /// The cipher for the next traffic secret (KeyUpdate).
    internal func next(&self) -> RecordCipher {
        let h = self.suite.hash()
        let secret = h.expandLabel(self.secret.asSlice(), "traffic upd", &[], h.len())
        RecordCipher.new(self.suite, secret.asSlice())
    }

    func nonce(&self) -> [uint8; 12] {
        var n = self.iv
        var i: uint = 0
        while i < 8 {
            n[4 + i] ^= (self.seq >> (56 - 8 * i as uint64)) as uint8
            i += 1
        }
        n
    }

    /// Protects one record's worth of `payload` of `contentType`, returning
    /// the whole record.
    internal func encrypt(&mut self, contentType: uint8, payload: &[uint8]) -> Vec<uint8> {
        var out: Vec<uint8> = Vec.withCapacity(payload.len() + 22)
        self.encryptInto(contentType, payload, &mut out)
        out
    }

    /// Appends the protected record for `payload` to `out`: the header and
    /// inner plaintext are written there, then encrypted in place.
    internal func encryptInto(&mut self, contentType: uint8, payload: &[uint8], out: &mut Vec<uint8>) {
        let length = payload.len() + 1 + 16
        let header: [uint8; 5] = [CONTENT_APPLICATION_DATA, 0x03, 0x03, (length >> 8) as uint8, length as uint8]
        out.reserve(5 + length)
        let start = out.len() + 5
        out.extendFromSlice(&header)
        out.extendFromSlice(payload)
        out.push(contentType)
        let end = out.len()
        let tag = self.aead.sealInPlace(&self.nonce(), &header, &mut out[start..end])
        out.extendFromSlice(&tag)
        self.seq += 1
    }

    /// Opens a record in place: `body` is its ciphertext and tag, `header`
    /// its 5 bytes. Returns the real content type and how many bytes at the
    /// start of `body` are now plaintext.
    internal func decryptInPlace(&mut self, header: &[uint8], body: &mut [uint8]) -> (uint8, uint, error<Error>) {
        if body.len() > MAX_PLAINTEXT + 256 {
            return (nil, nil, Error.new(ErrorKind.Decode, ALERT_RECORD_OVERFLOW, "tls: record too large"))
        }
        let opened = match self.aead.openInPlace(&self.nonce(), header, body) {
            Some(n) => n
            None => return (nil, nil, Error.new(ErrorKind.Decode, ALERT_BAD_RECORD_MAC, "tls: record failed to decrypt"))
        }
        self.seq += 1
        // Strip zero padding; the last non-zero byte is the content type.
        var end = opened
        while end > 0 && body[end - 1] == 0 {
            end -= 1
        }
        if end == 0 {
            return (nil, nil, Error.unexpected("tls: record has no content type"))
        }
        if end - 1 > MAX_PLAINTEXT {
            return (nil, nil, Error.new(ErrorKind.Decode, ALERT_RECORD_OVERFLOW, "tls: record too large"))
        }
        (body[end - 1], end - 1)
    }

    /// Opens a record (`header` is its 5 bytes), returning the real content
    /// type and plaintext.
    internal func decrypt(&mut self, header: &[uint8], body: &[uint8]) -> (uint8, Vec<uint8>, error<Error>) {
        if body.len() > MAX_PLAINTEXT + 256 {
            return (nil, nil, Error.new(ErrorKind.Decode, ALERT_RECORD_OVERFLOW, "tls: record too large"))
        }
        let opened = match self.aead.open(&self.nonce(), body, header) {
            Some(p) => p
            None => return (nil, nil, Error.new(ErrorKind.Decode, ALERT_BAD_RECORD_MAC, "tls: record failed to decrypt"))
        }
        self.seq += 1
        // Strip zero padding; the last non-zero byte is the content type.
        var end = opened.len()
        while end > 0 && opened[end - 1] == 0 {
            end -= 1
        }
        if end == 0 {
            return (nil, nil, Error.unexpected("tls: record has no content type"))
        }
        let contentType = opened[end - 1]
        if end - 1 > MAX_PLAINTEXT {
            return (nil, nil, Error.new(ErrorKind.Decode, ALERT_RECORD_OVERFLOW, "tls: record too large"))
        }
        var plaintext = opened
        plaintext.truncate(end - 1)
        (contentType, plaintext)
    }
}
