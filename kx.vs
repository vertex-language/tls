// Key exchange groups.

package tls

import { Debug, Display, Formatter, Result as FmtResult } from "fmt"
import { P256, P384, X25519MlKem768 } from "crypto"
import ecdh from "crypto/ecdh"
import hybrid from "crypto/hybrid"
import x25519 from "crypto/x25519"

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
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr(self.name()) }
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

    /// The shared secret from the server's key share.
    internal func complete(&self, serverShare: &[uint8]) -> Result<Vec<uint8>> {
        let bad = Error.illegal("tls: invalid server key share")
        match self {
            KeySharePrivate.Hybrid(k) => match k.decapsulate(serverShare) {
                Ok(ss) => Ok(toVec(ss.exposeSecret()))
                Err(_) => Err(bad)
            }
            KeySharePrivate.X(k) => {
                let peer = match x25519.PublicKey.fromBytes(serverShare) {
                    Ok(p) => p
                    Err(_) => return Err(bad)
                }
                match k.sharedSecret(&peer) {
                    Ok(ss) => Ok(toVec(ss.exposeSecret()))
                    Err(_) => Err(bad)
                }
            }
            KeySharePrivate.P256(k) => {
                let peer = match ecdh.PublicKey<P256>.fromBytes(serverShare) {
                    Ok(p) => p
                    Err(_) => return Err(bad)
                }
                match k.sharedSecret(&peer) {
                    Ok(ss) => Ok(toVec(ss.exposeSecret()))
                    Err(_) => Err(bad)
                }
            }
            KeySharePrivate.P384(k) => {
                let peer = match ecdh.PublicKey<P384>.fromBytes(serverShare) {
                    Ok(p) => p
                    Err(_) => return Err(bad)
                }
                match k.sharedSecret(&peer) {
                    Ok(ss) => Ok(toVec(ss.exposeSecret()))
                    Err(_) => Err(bad)
                }
            }
        }
    }
}

/// The server's side: answers the client's key share, returning the
/// server's key share and the shared secret.
internal func serverKeyExchange(group: Group, clientShare: &[uint8]) -> Result<(Vec<uint8>, Vec<uint8>)> {
    let bad = Error.illegal("tls: invalid client key share")
    match group {
        Group.X25519MlKem768 => {
            let publicBytes = match hybrid.PublicKey<X25519MlKem768>.fromBytes(clientShare) {
                Ok(p) => p
                Err(_) => return Err(bad)
            }
            let (ss, ct) = publicBytes.encapsulate()
            Ok((ct, toVec(ss.exposeSecret())))
        }
        _ => {
            let (k, publicBytes) = KeySharePrivate.generate(group)
            let shared = match k.complete(clientShare) {
                Ok(s) => s
                Err(_) => return Err(bad)
            }
            Ok((publicBytes, shared))
        }
    }
}
