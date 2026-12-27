// Key exchange groups.

package tls

import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import crypto from "crypto"
import { P256, P384, X25519MlKem768 } from "crypto"
import ecdh from "crypto/ecdh"
import hybrid from "crypto/hybrid"
import x25519 from "crypto/x25519"
import mlkem from "crypto/mlkem"
import { MlKem768 } from "crypto"

/// A key exchange group.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum Group {
    /// The post-quantum hybrid of ML-KEM-768 and X25519, offered first.
    X25519MlKem768
    /// X25519.
    X25519
    /// ECDH over P-256 (`secp256r1`).
    P256
    /// ECDH over P-384 (`secp384r1`).
    P384
}

implement Group {
    /// The group's IANA code point.
    public func code(&self) -> uint16 {
        match self {
            Group.X25519MlKem768 => 0x11ec
            Group.X25519 => 0x001d
            Group.P256 => 0x0017
            Group.P384 => 0x0018
        }
    }

    /// The group for a code point, if it's one this version speaks.
    public func fromCode(code: uint16) -> Option<Group> {
        match code {
            0x11ec => Some(Group.X25519MlKem768)
            0x001d => Some(Group.X25519)
            0x0017 => Some(Group.P256)
            0x0018 => Some(Group.P384)
            _ => None
        }
    }

    /// The IANA name, such as `X25519MLKEM768`.
    public func name(&self) -> &static string {
        match self {
            Group.X25519MlKem768 => "X25519MLKEM768"
            Group.X25519 => "x25519"
            Group.P256 => "secp256r1"
            Group.P384 => "secp384r1"
        }
    }
}

implement Display for Group {
    func fmt(&self, f: &mut Formatter) -> error<FmtError> { f.writeStr(self.name())? }
}

/// The groups in default preference order.
internal func defaultGroups() -> Vec<Group> {
    vec[Group.X25519MlKem768, Group.X25519, Group.P256, Group.P384]
}

/// A client's private half of one key share.
internal enum KeySharePrivate {
    Hybrid(hybrid.PrivateKey<X25519MlKem768>)
    X(x25519.PrivateKey)
    P256(ecdh.PrivateKey<P256>)
    P384(ecdh.PrivateKey<P384>)
}

implement KeySharePrivate {
    /// A fresh key share for `group`, and its public bytes.
    internal func generate(group: Group) -> (KeySharePrivate, Vec<uint8>) {
        match group {
            Group.X25519MlKem768 => {
                let k = hybrid.PrivateKey<X25519MlKem768>.generate()
                let publicBytes = k.publicKey().toBytes()
                (KeySharePrivate.Hybrid(k), publicBytes)
            }
            Group.X25519 => {
                let k = x25519.PrivateKey.generate()
                let publicBytes = toVec(&k.publicKey().toBytes())
                (KeySharePrivate.X(k), publicBytes)
            }
            Group.P256 => {
                let k = ecdh.PrivateKey<P256>.generate()
                let publicBytes = k.publicKey().toBytes()
                (KeySharePrivate.P256(k), publicBytes)
            }
            Group.P384 => {
                let k = ecdh.PrivateKey<P384>.generate()
                let publicBytes = k.publicKey().toBytes()
                (KeySharePrivate.P384(k), publicBytes)
            }
        }
    }

    /// The client's first key shares for `groups`, each with its public
    /// bytes. With the hybrid first and X25519 also configured, both shares
    /// are sent and share one X25519 key (as Chrome does), so servers
    /// without ML-KEM needn't ask again and the key costs one base-point
    /// multiply.
    internal func clientShares(groups: &[Group]) -> Vec<(Group, KeySharePrivate, Vec<uint8>)> {
        var out: Vec<(Group, KeySharePrivate, Vec<uint8>)> = Vec.new()
        var withX25519 = false
        if groups[0] == Group.X25519MlKem768 {
            for g in groups.iter() {
                if *g == Group.X25519 {
                    withX25519 = true
                }
            }
        }
        if !withX25519 {
            let (k, publicBytes) = KeySharePrivate.generate(groups[0])
            out.push((groups[0], k, publicBytes))
            return out
        }
        let classic = x25519.PrivateKey.generate()
        let classicPub = classic.publicKey().toBytes()
        let copy = x25519.PrivateKey.fromBytes(classic.toBytes().exposeSecret()).unwrap()
        let pq = mlkem.PrivateKey<MlKem768>.generate()
        var hybridPub = pq.publicKey().toBytes()
        hybridPub.extendFromSlice(&classicPub)
        let hybridKey = hybrid.PrivateKey<X25519MlKem768>.fromComponents(pq, copy)
        out.push((Group.X25519MlKem768, KeySharePrivate.Hybrid(hybridKey), hybridPub))
        out.push((Group.X25519, KeySharePrivate.X(classic), toVec(&classicPub)))
        out
    }

    /// The shared secret from the server's key share.
    internal func complete(&self, serverShare: &[uint8]) -> (Vec<uint8>, error<Error>) {
        let (shared, err) = self.agree(serverShare)
        if err != nil { return (nil, Error.illegal("tls: invalid server key share")) }
        shared
    }

    func agree(&self, serverShare: &[uint8]) -> (Vec<uint8>, error<crypto.Error>) {
        match self {
            KeySharePrivate.Hybrid(k) => toVec(k.decapsulate(serverShare)?.exposeSecret())
            KeySharePrivate.X(k) => {
                let peer = x25519.PublicKey.fromBytes(serverShare)?
                toVec(k.sharedSecret(&peer)?.exposeSecret())
            }
            KeySharePrivate.P256(k) => {
                let peer = ecdh.PublicKey<P256>.fromBytes(serverShare)?
                toVec(k.sharedSecret(&peer)?.exposeSecret())
            }
            KeySharePrivate.P384(k) => {
                let peer = ecdh.PublicKey<P384>.fromBytes(serverShare)?
                toVec(k.sharedSecret(&peer)?.exposeSecret())
            }
        }
    }
}

/// The server's side: answers the client's key share, returning the
/// server's key share and the shared secret.
internal func serverKeyExchange(group: Group, clientShare: &[uint8]) -> (Vec<uint8>, Vec<uint8>, error<Error>) {
    let bad = Error.illegal("tls: invalid client key share")
    match group {
        Group.X25519MlKem768 => {
            let (publicBytes, err) = hybrid.PublicKey<X25519MlKem768>.fromBytes(clientShare)
            if err != nil {
                return (nil, nil, bad)
            }
            let (ss, ct) = publicBytes.encapsulate()
            (ct, toVec(ss.exposeSecret()))
        }
        _ => {
            let (k, publicBytes) = KeySharePrivate.generate(group)
            let (shared, err) = k.complete(clientShare)
            if err != nil { return (nil, nil, bad) }
            (publicBytes, shared)
        }
    }
}
