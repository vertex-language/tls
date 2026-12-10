// The operating system's trusted roots.
//
// macOS: /etc/ssl/cert.pem, the bundle macOS keeps in step with its system
// roots. Roots added to the login or System keychain by hand aren't in it;
// checking those needs Security.framework's SecTrust, which is planned.
//
// Linux and the BSDs: SSL_CERT_FILE and SSL_CERT_DIR when set, as OpenSSL
// reads them, then the first distribution bundle that exists.

package tls

import { Arc } from "sync"
import { OnceLock } from "sync"
import env from "env"
import fs from "fs"
import x509 from "crypto/x509"

static SYSTEM_ROOTS: OnceLock<RootStore> = OnceLock.new()

const BUNDLE_PATHS: [&static string; 7] = [
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/usr/local/etc/openssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
]

internal func systemRoots() -> RootStore {
    SYSTEM_ROOTS.getOrInit(loadSystemRoots).clone()
}

func loadSystemRoots() -> RootStore {
    var certs: Vec<x509.Certificate> = Vec.new()
    var fromEnv = false
    if let Some(file) = env.get("SSL_CERT_FILE") {
        fromEnv = true
        if let Ok(text) = fs.readTextBlocking(&file) {
            certs.extend(x509.Certificate.parsePemLenient(&text))
        }
    }
    if let Some(dirs) = env.get("SSL_CERT_DIR") {
        fromEnv = true
        for dir in dirs.split(":") {
            if let Ok(entries) = fs.readDirBlocking(dir) {
                for entry in entries.iter() {
                    if let Ok(text) = fs.readTextBlocking(entry.path().asStr()) {
                        certs.extend(x509.Certificate.parsePemLenient(&text))
                    }
                }
            }
        }
    }
    if !fromEnv {
        for path in BUNDLE_PATHS.iter() {
            if let Ok(text) = fs.readTextBlocking(*path) {
                certs.extend(x509.Certificate.parsePemLenient(&text))
                if !certs.isEmpty() {
                    break
                }
            }
        }
    }
    RootStore { certs: Arc.new(certs) }
}
