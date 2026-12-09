//! OpenSSH agent protocol: framing and message encoding/decoding.
//!
//! Mirrors `libagent/ssh/protocol.py`. The protocol is a sequence of
//! length-prefixed messages over a Unix socket. Each message is
//! `u32_be(len) || payload`, where `payload[0]` is the message type.
//!
//! See <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.agent>.

use std::io::{self, Read, Write};

/// SSH agent message type codes (from `authfd.h`).
pub mod msg {
    pub const SSH_AGENT_FAILURE: u8 = 5;
    pub const SSH_AGENT_SUCCESS: u8 = 6;
    pub const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
    pub const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
    pub const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
    pub const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
    pub const SSH_AGENTC_EXTENSION: u8 = 27;
    pub const SSH_AGENT_EXTENSION_FAILURE: u8 = 28;
}

/// Maximum accepted frame size (guards against malformed/hostile input).
pub const MAX_FRAME: usize = 256 * 1024;

/// Append a length-prefixed frame (`u32_be(len) || data`).
pub fn frame(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Read a single length-prefixed frame from a reader.
///
/// Returns `Ok(None)` on clean EOF (no bytes read).
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame too large: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Write a length-prefixed frame to a writer.
pub fn write_frame<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    w.write_all(&frame(data))
}

/// A cursor over a frame payload for reading SSH wire-format fields.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    /// Read a single byte.
    pub fn u8(&mut self) -> io::Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "u8"));
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Read a `u32_be`.
    pub fn u32(&mut self) -> io::Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "u32"));
        }
        let v = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    /// Read a length-prefixed byte string.
    pub fn string(&mut self) -> io::Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if self.pos + len > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "string"));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    /// Whether the reader is exhausted.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

/// Build an `SSH2_AGENT_IDENTITIES_ANSWER` payload.
///
/// `identities` is a list of `(blob, comment)` pairs.
pub fn identities_answer(identities: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(msg::SSH2_AGENT_IDENTITIES_ANSWER);
    body.extend_from_slice(&(identities.len() as u32).to_be_bytes());
    for (blob, comment) in identities {
        body.extend_from_slice(&frame(blob));
        body.extend_from_slice(&frame(comment));
    }
    body
}

/// Build an `SSH2_AGENT_SIGN_RESPONSE` payload.
///
/// The signature is wrapped as `frame(frame(key_type) || frame(sig))`.
pub fn sign_response(key_type: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&frame(key_type));
    inner.extend_from_slice(&frame(signature));
    let mut body = Vec::new();
    body.push(msg::SSH2_AGENT_SIGN_RESPONSE);
    body.extend_from_slice(&frame(&inner));
    body
}

/// Build a bare `SSH_AGENT_FAILURE` payload.
pub fn failure() -> Vec<u8> {
    vec![msg::SSH_AGENT_FAILURE]
}

/// Build a bare `SSH_AGENT_EXTENSION_FAILURE` payload.
pub fn extension_failure() -> Vec<u8> {
    vec![msg::SSH_AGENT_EXTENSION_FAILURE]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let data = b"hello";
        let framed = frame(data);
        assert_eq!(&framed[..4], &5u32.to_be_bytes());
        let mut cursor = std::io::Cursor::new(framed);
        let got = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn read_frame_eof() {
        let mut cursor = std::io::Cursor::new(Vec::new());
        assert!(read_frame(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn reader_fields() {
        let mut buf = Vec::new();
        buf.push(0x42);
        buf.extend_from_slice(&7u32.to_be_bytes());
        buf.extend_from_slice(&frame(b"abc"));
        let mut r = Reader::new(&buf);
        assert_eq!(r.u8().unwrap(), 0x42);
        assert_eq!(r.u32().unwrap(), 7);
        assert_eq!(r.string().unwrap(), b"abc");
        assert!(r.is_empty());
    }

    #[test]
    fn identities_answer_shape() {
        let ids = vec![(vec![1, 2, 3], b"comment".to_vec())];
        let body = identities_answer(&ids);
        assert_eq!(body[0], msg::SSH2_AGENT_IDENTITIES_ANSWER);
        assert_eq!(&body[1..5], &1u32.to_be_bytes());
    }

    #[test]
    fn sign_response_shape() {
        let body = sign_response(b"ssh-ed25519", &[0u8; 64]);
        assert_eq!(body[0], msg::SSH2_AGENT_SIGN_RESPONSE);
    }
}
