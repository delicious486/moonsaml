// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
const B64_ALPHABET : String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

///|
/// Encodes bytes into standard RFC 4648 Base64 (no line breaks).
pub fn base64_encode(data : BytesView) -> String {
  let n = data.length()
  if n == 0 {
    return ""
  }
  let sb = StringBuilder(capacity=(n + 2) / 3 * 4)
  let mut i = 0
  while i < n {
    let b0 = data[i].to_int()
    let b1 = if i + 1 < n { data[i + 1].to_int() } else { 0 }
    let b2 = if i + 2 < n { data[i + 2].to_int() } else { 0 }
    let triple = (b0 << 16) | (b1 << 8) | b2
    sb.write_char(
      Int32::unsafe_to_char(B64_ALPHABET[(triple >> 18) & 0x3F].to_int()),
    )
    sb.write_char(
      Int32::unsafe_to_char(B64_ALPHABET[(triple >> 12) & 0x3F].to_int()),
    )
    if i + 1 < n {
      sb.write_char(
        Int32::unsafe_to_char(B64_ALPHABET[(triple >> 6) & 0x3F].to_int()),
      )
    } else {
      sb.write_char('=')
    }
    if i + 2 < n {
      sb.write_char(Int32::unsafe_to_char(B64_ALPHABET[triple & 0x3F].to_int()))
    } else {
      sb.write_char('=')
    }
    i += 3
  }
  sb.to_string()
}

///|
fn b64_val(cu : UInt16) -> Int32 {
  if cu >= 'A' && cu <= 'Z' {
    cu.to_int() - 'A'.to_int()
  } else if cu >= 'a' && cu <= 'z' {
    cu.to_int() - 'a'.to_int() + 26
  } else if cu >= '0' && cu <= '9' {
    cu.to_int() - '0'.to_int() + 52
  } else if cu == '+' {
    62
  } else if cu == '/' {
    63
  } else {
    -1
  }
}

///|
/// Decodes standard RFC 4648 Base64, ignoring ASCII whitespace (` `, `\t`, `\r`, `\n`).
pub fn base64_decode(input : String) -> Bytes raise DsigError {
  let clean : Array[UInt16] = []
  let n = input.length()
  for i in 0..<n {
    let c = input[i]
    if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
      continue
    }
    clean.push(c)
  }
  let m = clean.length()
  if m == 0 {
    return b""
  }
  if m % 4 != 0 {
    raise DsigError::InvalidBase64(reason="length not a multiple of 4")
  }
  let out : Array[Byte] = []
  let mut i = 0
  while i < m {
    let c0 = clean[i]
    let c1 = clean[i + 1]
    let c2 = clean[i + 2]
    let c3 = clean[i + 3]
    let v0 = b64_val(c0)
    let v1 = b64_val(c1)
    if v0 < 0 || v1 < 0 {
      raise DsigError::InvalidBase64(reason="invalid base64 character")
    }
    if c2 == '=' {
      if c3 != '=' || i + 4 != m {
        raise DsigError::InvalidBase64(reason="invalid base64 padding")
      }
      out.push(((v0 << 2) | (v1 >> 4)).to_byte())
    } else {
      let v2 = b64_val(c2)
      if v2 < 0 {
        raise DsigError::InvalidBase64(reason="invalid base64 character")
      }
      if c3 == '=' {
        if i + 4 != m {
          raise DsigError::InvalidBase64(reason="invalid base64 padding")
        }
        out.push(((v0 << 2) | (v1 >> 4)).to_byte())
        out.push((((v1 & 0xF) << 4) | (v2 >> 2)).to_byte())
      } else {
        let v3 = b64_val(c3)
        if v3 < 0 {
          raise DsigError::InvalidBase64(reason="invalid base64 character")
        }
        out.push(((v0 << 2) | (v1 >> 4)).to_byte())
        out.push((((v1 & 0xF) << 4) | (v2 >> 2)).to_byte())
        out.push((((v2 & 0x3) << 6) | v3).to_byte())
      }
    }
    i += 4
  }
  Bytes::from_array(out)
}

///|
/// Constant-time byte slice equality comparison.
pub fn ct_bytes_eq(a : BytesView, b : BytesView) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff : Int32 = 0
  for i in 0..<a.length() {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}
