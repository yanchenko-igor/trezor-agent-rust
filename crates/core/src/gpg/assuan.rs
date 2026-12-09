//! Assuan protocol primitives for the gpg-agent interface.
//!
//! Assuan is a line-based protocol: commands are `\n`-terminated lines, and
//! responses are `OK`, `ERR <code> <desc>`, `D <data>`, `S <status>`, or
//! `INQUIRE <keyword>`. Data is percent-escaped (`%XX`).
//!
//! See <https://www.gnupg.org/documentation/manuals/assuan/>.

/// Percent-escape a byte string for Assuan (`%`, `\n`, `\r`).
pub fn escape(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        match b {
            b'%' => out.extend_from_slice(b"%25"),
            b'\n' => out.extend_from_slice(b"%0A"),
            b'\r' => out.extend_from_slice(b"%0D"),
            _ => out.push(b),
        }
    }
    out
}

/// Percent-unescape an Assuan byte string.
pub fn unescape(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'%' && i + 2 < data.len() {
            if let Ok(v) = u8::from_str_radix(
                std::str::from_utf8(&data[i + 1..i + 3]).unwrap_or(""),
                16,
            ) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

/// Build an `OK` response line.
pub fn ok() -> Vec<u8> {
    b"OK".to_vec()
}

/// Build an `ERR <code> <desc>` response line.
pub fn err(code: u32, desc: &str) -> Vec<u8> {
    format!("ERR {code} {desc}").into_bytes()
}

/// Build a `D <data>` response line (data is escaped).
pub fn data(payload: &[u8]) -> Vec<u8> {
    let mut out = b"D ".to_vec();
    out.extend_from_slice(&escape(payload));
    out
}

/// Build an `S <status>` response line.
pub fn status(text: &str) -> Vec<u8> {
    format!("S {text}").into_bytes()
}

/// Build an `INQUIRE <keyword>` response line.
pub fn inquire(keyword: &str) -> Vec<u8> {
    format!("INQUIRE {keyword}").into_bytes()
}

/// Serialize an ECDSA signature as the GPG `sig-val` S-expression.
///
/// `(7:sig-val(5:ecdsa(1:r32:<r>)(1:s32:<s>)))`
///
/// The `r` and `s` bytes are percent-escaped; the result is the final
/// `D`-line payload (do not escape it again).
pub fn sig_val_ecdsa(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut out = b"(7:sig-val(5:ecdsa(1:r32:".to_vec();
    out.extend_from_slice(&escape(r));
    out.extend_from_slice(b")(1:s32:");
    out.extend_from_slice(&escape(s));
    out.extend_from_slice(b")))");
    out
}

/// Serialize an ECDH point as the GPG `value` S-expression.
///
/// `(5:value<len>:<point>)`
///
/// The point is percent-escaped; the result is the final `D`-line payload.
pub fn value_point(point: &[u8]) -> Vec<u8> {
    let prefix = format!("{}:", point.len());
    let mut inner = prefix.into_bytes();
    inner.extend_from_slice(point);
    let mut out = b"(5:value".to_vec();
    out.extend_from_slice(&escape(&inner));
    out.push(b')');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_roundtrip() {
        let data = b"a%b\nc\rd";
        let esc = escape(data);
        assert_eq!(unescape(&esc), data);
    }

    #[test]
    fn sig_val_shape() {
        let r = [0x11u8; 32];
        let s = [0x22u8; 32];
        let out = sig_val_ecdsa(&r, &s);
        assert!(out.starts_with(b"(7:sig-val(5:ecdsa(1:r32:"));
        assert!(out.ends_with(b")))"));
    }

    #[test]
    fn value_point_shape() {
        let point = [0x04u8; 65];
        let out = value_point(&point);
        assert!(out.starts_with(b"(5:value65:"));
    }
}