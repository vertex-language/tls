// Reading and writing the TLS presentation language: big-endian integers
// and length-prefixed vectors.

package tls

internal func putU8(out: &mut Vec<uint8>, v: uint8) { out.push(v) }

internal func putU16(out: &mut Vec<uint8>, v: uint16) {
    out.push((v >> 8) as uint8)
    out.push(v as uint8)
}

internal func putU24(out: &mut Vec<uint8>, v: uint) {
    out.push((v >> 16) as uint8)
    out.push((v >> 8) as uint8)
    out.push(v as uint8)
}

internal func putU32(out: &mut Vec<uint8>, v: uint32) {
    out.push((v >> 24) as uint8)
    out.push((v >> 16) as uint8)
    out.push((v >> 8) as uint8)
    out.push(v as uint8)
}

internal func putVec8(out: &mut Vec<uint8>, data: &[uint8]) {
    out.push(data.len() as uint8)
    out.extendFromSlice(data)
}

internal func putVec16(out: &mut Vec<uint8>, data: &[uint8]) {
    putU16(out, data.len() as uint16)
    out.extendFromSlice(data)
}

internal func putVec24(out: &mut Vec<uint8>, data: &[uint8]) {
    putU24(out, data.len())
    out.extendFromSlice(data)
}

/// An extension: type, then a 16-bit length and the body.
internal func putExtension(out: &mut Vec<uint8>, kind: uint16, body: &[uint8]) {
    putU16(out, kind)
    putVec16(out, body)
}

/// A handshake message: type, then a 24-bit length and the body.
internal func handshakeMessage(kind: uint8, body: &[uint8]) -> Vec<uint8> {
    var out: Vec<uint8> = Vec.withCapacity(body.len() + 4)
    out.push(kind)
    putVec24(&mut out, body)
    out
}

/// A bounds-checked reader over a message body.
internal struct Dec<a> {
    data: &a [uint8]
    pos: uint
}

implement<a> Dec<a> {
    internal func new(data: &a [uint8]) -> Dec<a> { Dec { data, pos: 0 } }

    internal func isEmpty(&self) -> bool { self.pos >= self.data.len() }

    internal func remaining(&self) -> uint { self.data.len() - self.pos }

    internal func u8(&mut self) -> (uint8, error<Error>) {
        if self.pos + 1 > self.data.len() {
            return (nil, Error.decode("tls: message too short"))
        }
        let v = self.data[self.pos]
        self.pos += 1
        v
    }

    internal func u16(&mut self) -> (uint16, error<Error>) {
        let b = self.bytes(2)?
        ((b[0] as uint16) << 8) | (b[1] as uint16)
    }

    internal func u24(&mut self) -> (uint, error<Error>) {
        let b = self.bytes(3)?
        ((b[0] as uint) << 16) | ((b[1] as uint) << 8) | (b[2] as uint)
    }

    internal func u32(&mut self) -> (uint32, error<Error>) {
        let b = self.bytes(4)?
        ((b[0] as uint32) << 24) | ((b[1] as uint32) << 16) | ((b[2] as uint32) << 8) | (b[3] as uint32)
    }

    internal func bytes(&mut self, n: uint) -> (&a [uint8], error<Error>) {
        if n > self.data.len() - self.pos {
            return (nil, Error.decode("tls: message too short"))
        }
        let s = &self.data[self.pos..self.pos + n]
        self.pos += n
        s
    }

    internal func vec8(&mut self) -> (&a [uint8], error<Error>) {
        let n = self.u8()? as uint
        self.bytes(n)?
    }

    internal func vec16(&mut self) -> (&a [uint8], error<Error>) {
        let n = self.u16()? as uint
        self.bytes(n)?
    }

    internal func vec24(&mut self) -> (&a [uint8], error<Error>) {
        let n = self.u24()?
        self.bytes(n)?
    }

    internal func expectEnd(&self) -> error<Error> {
        if self.pos != self.data.len() {
            return Error.decode("tls: trailing bytes in message")
        }
    }
}

internal func toVec(data: &[uint8]) -> Vec<uint8> {
    var v: Vec<uint8> = Vec.withCapacity(data.len())
    v.extendFromSlice(data)
    v
}

internal func bytesEqual(a: &[uint8], b: &[uint8]) -> bool {
    if a.len() != b.len() {
        return false
    }
    var i: uint = 0
    while i < a.len() {
        if a[i] != b[i] {
            return false
        }
        i += 1
    }
    true
}

internal func hexString(data: &[uint8]) -> string {
    let digits = "0123456789abcdef".asBytes()
    var out = string.withCapacity(data.len() * 2)
    for b in data.iter() {
        out.push(digits[(*b >> 4) as uint] as char)
        out.push(digits[(*b & 15) as uint] as char)
    }
    out
}
