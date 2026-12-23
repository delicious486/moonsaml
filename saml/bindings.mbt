// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
const DEFAULT_MAX_INFLATED_BYTES : Int32 = 1048576

///|
fn is_unreserved_rfc3986(b : Byte) -> Bool {
  let c = b.to_int()
  (c >= 0x41 && c <= 0x5A) || // A-Z
  (c >= 0x61 && c <= 0x7A) || // a-z
  (c >= 0x30 && c <= 0x39) || // 0-9
  c == 0x2D || // -
  c == 0x2E || // .
  c == 0x5F || // _
  c == 0x7E // ~
}

///|
/// Percent-encodes UTF-8 text per RFC 3986 with uppercase hexadecimal digits
/// (required by OASIS SAML 2.0 Bindings §3.4.4.1 for HTTP-Redirect signatures).
pub fn percent_encode(input : String) -> String {
  let bytes = @utf8.encode(input)
  let hex = "0123456789ABCDEF"
  let sb = StringBuilder(capacity=bytes.length() * 2)
  for i in 0..<bytes.length() {
    let b = bytes[i]
    if is_unreserved_rfc3986(b) {
      sb.write_char(Int32::unsafe_to_char(b.to_int()))
    } else {
      let v = b.to_int()
      sb.write_char('%')
      sb.write_char(Int32::unsafe_to_char(hex[(v >> 4) & 0xF].to_int()))
      sb.write_char(Int32::unsafe_to_char(hex[v & 0xF].to_int()))
    }
  }
  sb.to_string()
}

///|
fn hex_nibble(cu : UInt16) -> Int32 {
  if cu >= '0' && cu <= '9' {
    cu.to_int() - '0'.to_int()
  } else if cu >= 'A' && cu <= 'F' {
    cu.to_int() - 'A'.to_int() + 10
  } else if cu >= 'a' && cu <= 'f' {
    cu.to_int() - 'a'.to_int() + 10
  } else {
    -1
  }
}

///|
/// Percent-decodes an RFC 3986 URL-encoded query value into UTF-8 text.
pub fn percent_decode(input : String) -> String raise SamlError {
  let out : Array[Byte] = []
  let n = input.length()
  let mut i = 0
  while i < n {
    let c = input[i]
    if c == '%' {
      if i + 2 >= n {
        raise SamlError::InvalidBinding(
          reason="truncated percent-escape in query",
        )
      }
      let hi = hex_nibble(input[i + 1])
      let lo = hex_nibble(input[i + 2])
      if hi < 0 || lo < 0 {
        raise SamlError::InvalidBinding(reason="invalid hex escape in query")
      }
      out.push(((hi << 4) | lo).to_byte())
      i += 3
    } else if c == '+' {
      out.push(b' ')
      i += 1
    } else if c < 128 {
      out.push(c.to_int().to_byte())
      i += 1
    } else {
      raise SamlError::InvalidBinding(
        reason="non-ASCII character in percent-encoded query value",
      )
    }
  }
  let raw = Bytes::from_array(out)
  @utf8.decode(raw[:]) catch {
    _ =>
      raise SamlError::InvalidBinding(
        reason="invalid UTF-8 after percent-decoding",
      )
  }
}

///|
/// Encodes a SAML XML message for the OASIS HTTP-POST binding (Base64 UTF-8).
pub fn encode_post_payload(xml_str : String) -> String {
  @xmldsig.base64_encode(@utf8.encode(xml_str)[:])
}

///|
/// Decodes an OASIS HTTP-POST binding Base64 `SAMLResponse` or `SAMLRequest`.
pub fn decode_post_payload(b64_str : String) -> String raise SamlError {
  let raw = @xmldsig.base64_decode(b64_str) catch {
    err =>
      raise SamlError::InvalidBinding(reason="HTTP-POST Base64 error: \{err}")
  }
  @utf8.decode(raw[:]) catch {
    _ =>
      raise SamlError::InvalidBinding(
        reason="HTTP-POST payload is not valid UTF-8",
      )
  }
}

///|
/// Result of decoding and verifying an OASIS SAML 2.0 HTTP-Redirect query string.
#derive(Eq, Debug, ToJson)
pub(all) struct RedirectPayload {
  param_name : String
  xml : String
  relay_state : String?
  sig_alg : @xmldsig.SignatureAlgorithm?
  signature_verified : Bool
}

///|
/// Encodes a SAML `AuthnRequest` (or `LogoutRequest`/`LogoutResponse`) into an
/// OASIS HTTP-Redirect query string (`SAMLRequest=...[&RelayState=...][&SigAlg=...&Signature=...]`).
///
/// Uses bounded RFC 1951 Raw DEFLATE (`gaato/deflate`) + Base64 + RFC 3986 encoding.
/// When `signing_key` is supplied, signs the exact encoded query string per OASIS Bindings §3.4.4.1
/// (RSA PKCS#1 v1.5 or ECDSA ASN.1 DER).
pub fn encode_redirect_query(
  xml_str : String,
  param_name~ : String = "SAMLRequest",
  relay_state~ : String = "",
  signing_key? : @xmldsig.SigningKey,
  sig_alg~ : @xmldsig.SignatureAlgorithm = RsaSha256,
) -> String raise SamlError {
  let utf8 = @utf8.encode(xml_str)
  let deflated = @deflate.compress(utf8[:])
  let b64 = @xmldsig.base64_encode(deflated[:])
  let enc_saml = percent_encode(b64)

  let sb = StringBuilder()
  sb.write_string(param_name)
  sb.write_char('=')
  sb.write_string(enc_saml)

  if relay_state != "" {
    sb.write_string("&RelayState=")
    sb.write_string(percent_encode(relay_state))
  }

  match signing_key {
    Some(sk) => {
      sb.write_string("&SigAlg=")
      sb.write_string(percent_encode(sig_alg.uri()))
      let signed_query = sb.to_string()
      let raw_sig = @xmldsig.sign_raw_bytes(
        @utf8.encode(signed_query)[:],
        sk,
        sig_alg,
      ) catch {
        err => raise SamlError::DsigError(message="\{err}")
      }
      // OASIS SAML 2.0 Bindings §3.4.4.1: ECDSA Redirect signatures use ASN.1 DER
      let wire_sig = match sig_alg {
        EcdsaSha256 =>
          @xmldsig.ecdsa_raw_to_der(raw_sig[:], P256) catch {
            err => raise SamlError::DsigError(message="\{err}")
          }
        EcdsaSha384 =>
          @xmldsig.ecdsa_raw_to_der(raw_sig[:], P384) catch {
            err => raise SamlError::DsigError(message="\{err}")
          }
        _ => raw_sig
      }
      sb.write_string("&Signature=")
      sb.write_string(percent_encode(@xmldsig.base64_encode(wire_sig[:])))
    }
    None => ()
  }
  sb.to_string()
}

///|
fn split_query_raw(query : String) -> Array[(String, String)] {
  // Strip optional leading URL prefix up to '?'
  let mut start_idx = 0
  for i in 0..<query.length() {
    if query[i] == '?' {
      start_idx = i + 1
      break
    }
  }
  let q = query[start_idx:].to_owned()
  let out : Array[(String, String)] = []
  let n = q.length()
  let mut seg_start = 0
  for i in 0..<=n {
    if i == n || q[i] == '&' {
      if i > seg_start {
        let seg = q[seg_start:i].to_owned()
        let mut eq = -1
        for j in 0..<seg.length() {
          if seg[j] == '=' {
            eq = j
            break
          }
        }
        if eq >= 0 {
          out.push((seg[:eq].to_owned(), seg[eq + 1:].to_owned()))
        } else {
          out.push((seg, ""))
        }
      }
      seg_start = i + 1
    }
  }
  out
}

///|
/// Decodes and (optionally) verifies an OASIS SAML 2.0 HTTP-Redirect query string or URL.
///
/// Strictly enforces:
/// - Exact OASIS §3.4.4.1 raw percent-encoded signing order (`SAMLRequest`/`SAMLResponse` + optional `RelayState` + `SigAlg`);
/// - Bounded Raw DEFLATE decompression (`max_inflated_bytes`) preventing decompression bomb DoS;
/// - SHA-1 rejection unless `allow_sha1 = true`.
pub fn decode_and_verify_redirect_query(
  query_or_url : String,
  trusted_keys~ : Array[@xmldsig.VerifyingKey] = [],
  require_signature~ : Bool = false,
  allow_sha1~ : Bool = false,
  max_inflated_bytes~ : Int32 = DEFAULT_MAX_INFLATED_BYTES,
) -> RedirectPayload raise SamlError {
  let pairs = split_query_raw(query_or_url)
  let mut param_name = ""
  let mut raw_saml = ""
  let mut raw_relay : String? = None
  let mut raw_sig_alg : String? = None
  let mut raw_signature : String? = None

  for p in pairs {
    let (k, v) = p
    if k == "SAMLRequest" || k == "SAMLResponse" {
      if param_name != "" {
        raise SamlError::InvalidBinding(
          reason="duplicate SAMLRequest/SAMLResponse query parameter",
        )
      }
      param_name = k
      raw_saml = v
    } else if k == "RelayState" {
      raw_relay = Some(v)
    } else if k == "SigAlg" {
      raw_sig_alg = Some(v)
    } else if k == "Signature" {
      raw_signature = Some(v)
    }
  }

  if param_name == "" || raw_saml == "" {
    raise SamlError::InvalidBinding(
      reason="missing SAMLRequest or SAMLResponse query parameter",
    )
  }

  let mut sig_alg_parsed : @xmldsig.SignatureAlgorithm? = None
  let mut sig_verified = false

  match (raw_sig_alg, raw_signature) {
    (Some(rsa_enc), Some(sig_enc)) => {
      let alg_uri = percent_decode(rsa_enc)
      let alg = match @xmldsig.signature_algorithm_from_uri(alg_uri) {
        Some(a) => a
        None =>
          raise SamlError::InvalidBinding(
            reason="unsupported Redirect SigAlg: \{alg_uri}",
          )
      }
      if alg == RsaSha1 && !allow_sha1 {
        raise SamlError::InvalidBinding(
          reason="insecure Redirect SigAlg rejected: \{alg_uri}",
        )
      }
      sig_alg_parsed = Some(alg)
      if trusted_keys.length() == 0 {
        if require_signature {
          raise SamlError::InvalidBinding(
            reason="signature present and required, but no trusted keys provided",
          )
        }
      } else {
        // Reconstruct exact signed payload using the raw percent-encoded parameter values
        let signed_sb = StringBuilder()
        signed_sb.write_string(param_name)
        signed_sb.write_char('=')
        signed_sb.write_string(raw_saml)
        match raw_relay {
          Some(rr) => {
            signed_sb.write_string("&RelayState=")
            signed_sb.write_string(rr)
          }
          None => ()
        }
        signed_sb.write_string("&SigAlg=")
        signed_sb.write_string(rsa_enc)
        let payload_bytes = @utf8.encode(signed_sb.to_string())

        let sig_b64 = percent_decode(sig_enc)
        let wire_sig = @xmldsig.base64_decode(sig_b64) catch {
          err =>
            raise SamlError::InvalidBinding(
              reason="Redirect Signature Base64 error: \{err}",
            )
        }
        // Convert ECDSA ASN.1 DER to raw r||s (also accept raw r||s fallback if exact length)
        let verify_sig : Bytes = match alg {
          EcdsaSha256 =>
            if wire_sig.length() == 64 {
              wire_sig
            } else {
              @xmldsig.ecdsa_der_to_raw(wire_sig[:], P256) catch {
                err => raise SamlError::DsigError(message="\{err}")
              }
            }
          EcdsaSha384 =>
            if wire_sig.length() == 96 {
              wire_sig
            } else {
              @xmldsig.ecdsa_der_to_raw(wire_sig[:], P384) catch {
                err => raise SamlError::DsigError(message="\{err}")
              }
            }
          _ => wire_sig
        }
        let mut ok = false
        for k in trusted_keys {
          if @xmldsig.verify_raw_bytes(payload_bytes[:], verify_sig[:], k, alg) {
            ok = true
            break
          }
        }
        if !ok {
          raise SamlError::InvalidBinding(
            reason="HTTP-Redirect query signature verification failed",
          )
        }
        sig_verified = true
      }
    }
    (None, None) =>
      if require_signature {
        raise SamlError::InvalidBinding(
          reason="HTTP-Redirect signature is required but missing",
        )
      }
    _ =>
      raise SamlError::InvalidBinding(
        reason="HTTP-Redirect must provide both SigAlg and Signature or neither",
      )
  }

  let saml_b64 = percent_decode(raw_saml)
  let deflated = @xmldsig.base64_decode(saml_b64) catch {
    err =>
      raise SamlError::InvalidBinding(reason="Redirect Base64 error: \{err}")
  }
  let inflated = @deflate.decompress(deflated[:], max_output=max_inflated_bytes) catch {
    err =>
      raise SamlError::DecompressionError(
        reason="Raw DEFLATE inflate failed: \{Repr(err)}",
      )
  }
  let xml = @utf8.decode(inflated[:]) catch {
    _ =>
      raise SamlError::InvalidBinding(
        reason="inflated SAML payload is not valid UTF-8",
      )
  }
  let relay_decoded : String? = match raw_relay {
    Some(r) => Some(percent_decode(r))
    None => None
  }
  {
    param_name,
    xml,
    relay_state: relay_decoded,
    sig_alg: sig_alg_parsed,
    signature_verified: sig_verified,
  }
}
