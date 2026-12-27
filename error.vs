// `tls.Error`, `tls.ErrorKind` and `tls.Result`.

package tls

import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import { Error as CoreError } from "error"
import { Result as CoreResult } from "result"
import io from "io"
import x509 from "crypto/x509"

/// What went wrong.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum ErrorKind {
    /// The underlying connection failed; `ioError` has the cause.
    Io
    /// The handshake took longer than the configured timeout.
    TimedOut
    /// The peer's certificate wasn't trusted; `certificateError` says why.
    BadCertificate
    /// The two sides couldn't agree: no shared version, cipher suite, key
    /// exchange group, signature scheme or application protocol.
    HandshakeFailed
    /// The peer sent a fatal alert; `alert` names it.
    AlertReceived
    /// The peer sent something malformed or out of order.
    Decode
    /// The peer asked for something this version doesn't do.
    Unsupported
    /// The connection ended without `close_notify`, so the data may have
    /// been cut short.
    ClosedWithoutNotify
}

/// A TLS error. Messages are fixed text.
@derive(Clone)
public struct Error {
    kind: ErrorKind
    message: &static string
    sendAlert: Option<uint8>
    receivedAlert: Option<uint8>
    certificate: Option<x509.Error>
    io: Option<io.Error>
}

/// `Result` with `tls.Error`.
public type Result<T> = CoreResult<T, Error>

implement Error {
    internal func new(kind: ErrorKind, alert: uint8, message: &static string) -> Error {
        Error { kind, message, sendAlert: Some(alert), receivedAlert: None, certificate: None, io: None }
    }

    internal func decode(message: &static string) -> Error {
        Error.new(ErrorKind.Decode, ALERT_DECODE_ERROR, message)
    }

    internal func unexpected(message: &static string) -> Error {
        Error.new(ErrorKind.Decode, ALERT_UNEXPECTED_MESSAGE, message)
    }

    internal func illegal(message: &static string) -> Error {
        Error.new(ErrorKind.Decode, ALERT_ILLEGAL_PARAMETER, message)
    }

    internal func handshake(message: &static string) -> Error {
        Error.new(ErrorKind.HandshakeFailed, ALERT_HANDSHAKE_FAILURE, message)
    }

    internal func local(message: &static string) -> Error {
        Error.new(ErrorKind.HandshakeFailed, ALERT_INTERNAL_ERROR, message)
    }

    /// The TLS error an `io.Error` from a TLS stream's `Reader` or `Writer`
    /// stands for: the one `toIo` wrapped, or an `Io` error (`TimedOut` for
    /// a timeout) holding it.
    public func fromIo(e: io.Error) -> Error {
        let wrapped = match e.getRef() {
            Some(inner) => inner.downcastRef<Error>().cloned()
            None => None
        }
        if let Some(original) = wrapped {
            return original
        }
        let kind = if e.kind() == io.ErrorKind.TimedOut { ErrorKind.TimedOut } else { ErrorKind.Io }
        Error { kind, message: "tls: I/O error", sendAlert: None, receivedAlert: None, certificate: None, io: Some(e) }
    }

    internal func timedOut() -> Error {
        Error { kind: ErrorKind.TimedOut, message: "tls: handshake timed out", sendAlert: None, receivedAlert: None, certificate: None, io: None }
    }

    internal func closedWithoutNotify() -> Error {
        Error { kind: ErrorKind.ClosedWithoutNotify, message: "tls: connection closed without close_notify", sendAlert: None, receivedAlert: None, certificate: None, io: None }
    }

    internal func received(alert: uint8) -> Error {
        Error { kind: ErrorKind.AlertReceived, message: alertMessage(alert), sendAlert: None, receivedAlert: Some(alert), certificate: None, io: None }
    }

    internal func badCertificate(e: x509.Error) -> Error {
        let alert = match e.kind() {
            x509.ErrorKind.UnknownIssuer => ALERT_UNKNOWN_CA
            x509.ErrorKind.Expired | x509.ErrorKind.NotYetValid => ALERT_CERTIFICATE_EXPIRED
            x509.ErrorKind.UnsupportedAlgorithm | x509.ErrorKind.UnsupportedExtension => ALERT_UNSUPPORTED_CERTIFICATE
            _ => ALERT_BAD_CERTIFICATE
        }
        Error { kind: ErrorKind.BadCertificate, message: e.message(), sendAlert: Some(alert), receivedAlert: None, certificate: Some(e), io: None }
    }

    /// What went wrong.
    public func kind(&self) -> ErrorKind { self.kind }

    /// A fixed description.
    public func message(&self) -> &static string { self.message }

    /// For `AlertReceived`, the alert's name, such as `handshake_failure`.
    public func alert(&self) -> Option<&static string> {
        match self.receivedAlert {
            Some(a) => Some(alertName(a))
            None => None
        }
    }

    /// For `BadCertificate`, why the certificate wasn't trusted.
    public func certificateError(&self) -> Option<x509.Error> { self.certificate }

    /// For `Io` and some `TimedOut` errors, the underlying error.
    public func ioError(&self) -> Option<&io.Error> {
        match &self.io {
            Some(e) => Some(e)
            None => None
        }
    }

    /// As an `io.Error`, for `Reader` and `Writer`: I/O errors pass through;
    /// the rest wrap this error, as `TimedOut` for a timeout, `UnexpectedEof`
    /// for a missing `close_notify` and `InvalidData` otherwise, so
    /// `Error.fromIo` gets it back.
    public func toIo(&self) -> io.Error {
        match &self.io {
            Some(e) => return e.clone()
            None => {}
        }
        let kind = match self.kind {
            ErrorKind.TimedOut => io.ErrorKind.TimedOut
            ErrorKind.ClosedWithoutNotify => io.ErrorKind.UnexpectedEof
            _ => io.ErrorKind.InvalidData
        }
        io.Error.wrap(kind, self.clone())
    }
}

implement Display for Error {
    func fmt(&self, f: &mut Formatter) -> error<FmtError> {
        match &self.io {
            Some(e) => {
                f.writeStr("tls: ")?;
                Display.fmt(e, f)?
            }
            None => f.writeStr(self.message)?
        }
    }
}

implement Debug for Error {
    func fmt(&self, f: &mut Formatter) -> error<FmtError> {
        var d = f.debugStruct("Error")
        d.field("kind", &self.kind)
        d.field("message", &self.message)
        if let Some(e) = &self.io {
            d.field("io", e)
        }
        if let Some(e) = &self.certificate {
            d.field("certificate", e)
        }
        if let Some(a) = self.receivedAlert {
            d.field("alert", &alertName(a))
        }
        d.finish()?
    }
}

implement CoreError for Error {}

/// As `Error.fromIo`.
implement From<io.Error> for Error {
    func from(e: io.Error) -> Error { Error.fromIo(e) }
}

/// A certificate that couldn't be read or wasn't trusted: `BadCertificate`,
/// with the reason in `certificateError`.
implement From<x509.Error> for Error {
    func from(e: x509.Error) -> Error { Error.badCertificate(e) }
}

/// As `Error.toIo`.
implement From<Error> for io.Error {
    func from(e: Error) -> io.Error { e.toIo() }
}

// Alert descriptions (RFC 8446 section 6).
internal const ALERT_CLOSE_NOTIFY: uint8 = 0
internal const ALERT_UNEXPECTED_MESSAGE: uint8 = 10
internal const ALERT_BAD_RECORD_MAC: uint8 = 20
internal const ALERT_RECORD_OVERFLOW: uint8 = 22
internal const ALERT_HANDSHAKE_FAILURE: uint8 = 40
internal const ALERT_BAD_CERTIFICATE: uint8 = 42
internal const ALERT_UNSUPPORTED_CERTIFICATE: uint8 = 43
internal const ALERT_CERTIFICATE_EXPIRED: uint8 = 45
internal const ALERT_CERTIFICATE_UNKNOWN: uint8 = 46
internal const ALERT_ILLEGAL_PARAMETER: uint8 = 47
internal const ALERT_UNKNOWN_CA: uint8 = 48
internal const ALERT_DECODE_ERROR: uint8 = 50
internal const ALERT_DECRYPT_ERROR: uint8 = 51
internal const ALERT_PROTOCOL_VERSION: uint8 = 70
internal const ALERT_INTERNAL_ERROR: uint8 = 80
internal const ALERT_USER_CANCELED: uint8 = 90
internal const ALERT_MISSING_EXTENSION: uint8 = 109
internal const ALERT_UNSUPPORTED_EXTENSION: uint8 = 110
internal const ALERT_UNRECOGNIZED_NAME: uint8 = 112
internal const ALERT_CERTIFICATE_REQUIRED: uint8 = 116
internal const ALERT_NO_APPLICATION_PROTOCOL: uint8 = 120

internal func alertName(code: uint8) -> &static string {
    match code {
        0 => "close_notify"
        10 => "unexpected_message"
        20 => "bad_record_mac"
        22 => "record_overflow"
        40 => "handshake_failure"
        42 => "bad_certificate"
        43 => "unsupported_certificate"
        44 => "certificate_revoked"
        45 => "certificate_expired"
        46 => "certificate_unknown"
        47 => "illegal_parameter"
        48 => "unknown_ca"
        49 => "access_denied"
        50 => "decode_error"
        51 => "decrypt_error"
        70 => "protocol_version"
        71 => "insufficient_security"
        80 => "internal_error"
        86 => "inappropriate_fallback"
        90 => "user_canceled"
        109 => "missing_extension"
        110 => "unsupported_extension"
        112 => "unrecognized_name"
        113 => "bad_certificate_status_response"
        115 => "unknown_psk_identity"
        116 => "certificate_required"
        120 => "no_application_protocol"
        _ => "unknown alert"
    }
}

func alertMessage(code: uint8) -> &static string {
    match code {
        10 => "tls: peer sent alert unexpected_message"
        20 => "tls: peer sent alert bad_record_mac"
        40 => "tls: peer sent alert handshake_failure"
        42 => "tls: peer sent alert bad_certificate"
        43 => "tls: peer sent alert unsupported_certificate"
        45 => "tls: peer sent alert certificate_expired"
        46 => "tls: peer sent alert certificate_unknown"
        47 => "tls: peer sent alert illegal_parameter"
        48 => "tls: peer sent alert unknown_ca"
        50 => "tls: peer sent alert decode_error"
        51 => "tls: peer sent alert decrypt_error"
        70 => "tls: peer sent alert protocol_version"
        80 => "tls: peer sent alert internal_error"
        109 => "tls: peer sent alert missing_extension"
        112 => "tls: peer sent alert unrecognized_name"
        116 => "tls: peer sent alert certificate_required"
        120 => "tls: peer sent alert no_application_protocol"
        _ => "tls: peer sent a fatal alert"
    }
}
