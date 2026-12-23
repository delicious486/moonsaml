// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
const OID_RSA_ENCRYPTION : String = "1.2.840.113549.1.1.1"

///|
const OID_EC_PUBLIC_KEY : String = "1.2.840.10045.2.1"

///|
/// Public key extracted from X.509 certificate or SPKI for XML-DSig / SAML verification.
#derive(Eq, Debug)
pub(all) enum VerifyingKey {
  Rsa(modulus~ : Bytes, exponent~ : Bytes)
  Ecdsa(curve~ : @curve.Curve, point~ : Bytes)
}

///|
/// Private signing key for XML-DSig / SAML signing (pure Sans-IO, deterministic RFC 6979 for ECDSA).
#derive(Eq, Debug)
pub(all) enum SigningKey {
  Rsa(
    modulus~ : Bytes,
    exponent~ : Bytes,
    private_exponent~ : Bytes,
    prime_p~ : Bytes,
    prime_q~ : Bytes,
  )
  Ecdsa(curve~ : @curve.Curve, scalar~ : Bytes)
}

///|
/// Metadata parsed from an X.509 certificate alongside its verifying key.
#derive(Eq, Debug)
pub(all) struct X509CertInfo {
  verifying_key : VerifyingKey
  der : Bytes
  sha256_fingerprint_hex : String
  not_before_unix : Int64?
  not_after_unix : Int64?
}

///|
fn bytes_to_hex(data : BytesView) -> String {
  let hex = "0123456789abcdef"
  let sb = StringBuilder(capacity=data.length() * 2)
  for i in 0..<data.length() {
    let b = data[i].to_int()
    sb.write_char(Int32::unsafe_to_char(hex[(b >> 4) & 0xF].to_int()))
    sb.write_char(Int32::unsafe_to_char(hex[b & 0xF].to_int()))
  }
  sb.to_string()
}

///|
/// Extracts a `VerifyingKey` from an ASN.1 DER SubjectPublicKeyInfo (SPKI) TLV.
pub fn parse_spki_der(spki_der : BytesView) -> VerifyingKey raise DsigError {
  let root = @asn1.only(spki_der) catch {
    err => raise DsigError::InvalidKey(reason="SPKI ASN.1 error: \{err}")
  }
  let items = root.items() catch {
    err => raise DsigError::InvalidKey(reason="SPKI sequence error: \{err}")
  }
  if items.length() < 2 {
    raise DsigError::InvalidKey(reason="SPKI sequence has fewer than 2 items")
  }
  let alg_items = items[0].items() catch {
    err =>
      raise DsigError::InvalidKey(
        reason="SPKI AlgorithmIdentifier error: \{err}",
      )
  }
  if alg_items.length() < 1 {
    raise DsigError::InvalidKey(reason="empty SPKI AlgorithmIdentifier")
  }
  let alg_oid = alg_items[0].oid() catch {
    err =>
      raise DsigError::InvalidKey(reason="SPKI algorithm OID error: \{err}")
  }
  if alg_oid == OID_RSA_ENCRYPTION {
    let pub_bits = @key.parse_spki(spki_der) catch {
      err => raise DsigError::InvalidKey(reason="RSA SPKI error: \{err}")
    }
    let rsa_pub = @key.parse_rsa_public(pub_bits[:]) catch {
      err =>
        raise DsigError::InvalidKey(reason="RSA public key parse error: \{err}")
    }
    VerifyingKey::Rsa(
      modulus=rsa_pub.modulus.to_octets(),
      exponent=rsa_pub.exponent.to_octets(),
    )
  } else if alg_oid == OID_EC_PUBLIC_KEY {
    let (curve, pt) = @key.parse_spki_ec(spki_der) catch {
      err => raise DsigError::InvalidKey(reason="EC SPKI error: \{err}")
    }
    VerifyingKey::Ecdsa(curve~, point=pt)
  } else {
    raise DsigError::InvalidKey(
      reason="unsupported SPKI algorithm OID: \{alg_oid}",
    )
  }
}

///|
/// Parses a DER-encoded X.509 certificate (RFC 5280) and extracts its `VerifyingKey`,
/// validity window, and SHA-256 fingerprint.
pub fn parse_x509_certificate_der(
  cert_der : BytesView,
) -> X509CertInfo raise DsigError {
  let cert_tlv = @asn1.only(cert_der) catch {
    err =>
      raise DsigError::InvalidCertificate(reason="X.509 ASN.1 error: \{err}")
  }
  let top = cert_tlv.items() catch {
    err =>
      raise DsigError::InvalidCertificate(
        reason="X.509 top sequence error: \{err}",
      )
  }
  if top.length() < 3 {
    raise DsigError::InvalidCertificate(
      reason="X.509 Certificate requires 3 fields",
    )
  }
  let tbs = top[0].items() catch {
    err =>
      raise DsigError::InvalidCertificate(
        reason="TBSCertificate sequence error: \{err}",
      )
  }
  // Optional [0] EXPLICIT version (tag 0xA0)
  let offset = if tbs.length() > 0 && tbs[0].tag == 0xA0 { 1 } else { 0 }
  let validity_idx = offset + 3
  let spki_idx = offset + 5
  if tbs.length() <= spki_idx {
    raise DsigError::InvalidCertificate(
      reason="TBSCertificate too short to contain SubjectPublicKeyInfo",
    )
  }
  let mut not_before_unix : Int64? = None
  let mut not_after_unix : Int64? = None
  let val_items = tbs[validity_idx].items() catch { _ => [] }
  if val_items.length() >= 2 {
    not_before_unix = Some(val_items[0].time()) catch { _ => None }
    not_after_unix = Some(val_items[1].time()) catch { _ => None }
  }
  let verifying_key = parse_spki_der(tbs[spki_idx].raw)
  let der_owned = cert_der.to_owned()
  let fp = @sha2.hash(der_owned[:], kind=Sha256)
  {
    verifying_key,
    der: der_owned,
    sha256_fingerprint_hex: bytes_to_hex(fp[:]),
    not_before_unix,
    not_after_unix,
  }
}

///|
/// Parses a PEM-encoded X.509 certificate (`-----BEGIN CERTIFICATE-----`).
pub fn parse_x509_certificate_pem(pem : String) -> X509CertInfo raise DsigError {
  let (label, der) = @key.dearmor(pem[:]) catch {
    err =>
      raise DsigError::InvalidCertificate(reason="PEM dearmor error: \{err}")
  }
  if label != "CERTIFICATE" && label != "X509 CERTIFICATE" {
    raise DsigError::InvalidCertificate(
      reason="expected CERTIFICATE PEM label, got '\{label}'",
    )
  }
  parse_x509_certificate_der(der[:])
}

///|
/// Parses a raw Base64 DER X.509 certificate (as found in `<ds:X509Certificate>`).
pub fn parse_x509_certificate_base64(
  b64 : String,
) -> X509CertInfo raise DsigError {
  let der = base64_decode(b64)
  parse_x509_certificate_der(der[:])
}

///|
/// Parses a PEM-encoded SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`)
/// or X.509 certificate (`-----BEGIN CERTIFICATE-----`) into a `VerifyingKey`.
pub fn parse_verifying_key_pem(pem : String) -> VerifyingKey raise DsigError {
  let (label, der) = @key.dearmor(pem[:]) catch {
    err => raise DsigError::InvalidKey(reason="PEM dearmor error: \{err}")
  }
  match label {
    "CERTIFICATE" | "X509 CERTIFICATE" =>
      parse_x509_certificate_der(der[:]).verifying_key
    "PUBLIC KEY" => parse_spki_der(der[:])
    "RSA PUBLIC KEY" => {
      let rsa_pub = @key.parse_rsa_public(der[:]) catch {
        err =>
          raise DsigError::InvalidKey(reason="RSA public key error: \{err}")
      }
      VerifyingKey::Rsa(
        modulus=rsa_pub.modulus.to_octets(),
        exponent=rsa_pub.exponent.to_octets(),
      )
    }
    _ =>
      raise DsigError::InvalidKey(
        reason="unsupported public PEM label: \{label}",
      )
  }
}

///|
/// Parses a PEM-encoded private key (PKCS#8 `PRIVATE KEY`, PKCS#1 `RSA PRIVATE KEY`,
/// or SEC1 `EC PRIVATE KEY`) into a `SigningKey`.
pub fn parse_signing_key_pem(pem : String) -> SigningKey raise DsigError {
  let (label, der) = @key.dearmor(pem[:]) catch {
    err => raise DsigError::InvalidKey(reason="PEM dearmor error: \{err}")
  }
  match label {
    "RSA PRIVATE KEY" => {
      let rk = @key.parse_rsa_private(der[:]) catch {
        err =>
          raise DsigError::InvalidKey(reason="PKCS#1 RSA key error: \{err}")
      }
      SigningKey::Rsa(
        modulus=rk.modulus.to_octets(),
        exponent=rk.public_exponent.to_octets(),
        private_exponent=rk.private_exponent.to_octets(),
        prime_p=rk.prime1.to_octets(),
        prime_q=rk.prime2.to_octets(),
      )
    }
    "EC PRIVATE KEY" => {
      let ek = @key.parse_sec1(der[:]) catch {
        err => raise DsigError::InvalidKey(reason="SEC1 EC key error: \{err}")
      }
      match ek.curve {
        Some(curve) =>
          SigningKey::Ecdsa(
            curve~,
            scalar=ek.scalar.to_octets(length=curve.size()),
          )
        None =>
          raise DsigError::InvalidKey(reason="SEC1 EC key missing named curve")
      }
    }
    "PRIVATE KEY" => {
      // Inspect PKCS#8 PrivateKeyInfo ::= SEQUENCE { version, algId, privateKey OCTET STRING }
      let root = @asn1.only(der[:]) catch {
        err => raise DsigError::InvalidKey(reason="PKCS#8 ASN.1 error: \{err}")
      }
      let items = root.items() catch {
        err =>
          raise DsigError::InvalidKey(reason="PKCS#8 sequence error: \{err}")
      }
      if items.length() < 3 {
        raise DsigError::InvalidKey(reason="PKCS#8 PrivateKeyInfo too short")
      }
      let alg_items = items[1].items() catch {
        err =>
          raise DsigError::InvalidKey(
            reason="PKCS#8 AlgorithmIdentifier error: \{err}",
          )
      }
      if alg_items.length() < 1 {
        raise DsigError::InvalidKey(reason="PKCS#8 missing algorithm OID")
      }
      let alg_oid = alg_items[0].oid() catch {
        err =>
          raise DsigError::InvalidKey(
            reason="PKCS#8 algorithm OID error: \{err}",
          )
      }
      let inner = items[2].octets() catch {
        err =>
          raise DsigError::InvalidKey(
            reason="PKCS#8 privateKey octets error: \{err}",
          )
      }
      if alg_oid == OID_RSA_ENCRYPTION {
        let rk = @key.parse_rsa_private(inner) catch {
          err =>
            raise DsigError::InvalidKey(
              reason="PKCS#8 inner RSA key error: \{err}",
            )
        }
        SigningKey::Rsa(
          modulus=rk.modulus.to_octets(),
          exponent=rk.public_exponent.to_octets(),
          private_exponent=rk.private_exponent.to_octets(),
          prime_p=rk.prime1.to_octets(),
          prime_q=rk.prime2.to_octets(),
        )
      } else if alg_oid == OID_EC_PUBLIC_KEY {
        let ek = @key.parse_sec1(inner) catch {
          err =>
            raise DsigError::InvalidKey(
              reason="PKCS#8 inner EC key error: \{err}",
            )
        }
        let curve_opt : @curve.Curve? = if alg_items.length() >= 2 {
          let param_oid = alg_items[1].oid() catch { _ => "" }
          @key.curve_of_oid(param_oid[:])
        } else {
          ek.curve
        }
        match curve_opt {
          Some(curve) =>
            SigningKey::Ecdsa(
              curve~,
              scalar=ek.scalar.to_octets(length=curve.size()),
            )
          None =>
            raise DsigError::InvalidKey(
              reason="PKCS#8 EC key missing supported curve OID",
            )
        }
      } else {
        raise DsigError::InvalidKey(
          reason="unsupported PKCS#8 algorithm OID: \{alg_oid}",
        )
      }
    }
    _ =>
      raise DsigError::InvalidKey(
        reason="unsupported private PEM label: \{label}",
      )
  }
}

///|
/// Converts an ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// to fixed-width raw `r || s` (IEEE P1363) encoding for `curve`.
pub fn ecdsa_der_to_raw(
  der : BytesView,
  curve : @curve.Curve,
) -> Bytes raise DsigError {
  let tlv = @asn1.only(der) catch {
    err => raise DsigError::InvalidSignature(reason="ECDSA DER error: \{err}")
  }
  let items = tlv.items() catch {
    err =>
      raise DsigError::InvalidSignature(
        reason="ECDSA DER sequence error: \{err}",
      )
  }
  if items.length() != 2 {
    raise DsigError::InvalidSignature(reason="ECDSA DER must have 2 integers")
  }
  let r = items[0].int() catch {
    err => raise DsigError::InvalidSignature(reason="ECDSA r error: \{err}")
  }
  let s = items[1].int() catch {
    err => raise DsigError::InvalidSignature(reason="ECDSA s error: \{err}")
  }
  let size = curve.size()
  let r_bytes = r.to_octets(length=size)
  let s_bytes = s.to_octets(length=size)
  let out : Array[Byte] = []
  for i in 0..<r_bytes.length() {
    out.push(r_bytes[i])
  }
  for i in 0..<s_bytes.length() {
    out.push(s_bytes[i])
  }
  Bytes::from_array(out)
}

///|
/// Converts a fixed-width raw `r || s` ECDSA signature to ASN.1 DER
/// (used by SAML 2.0 HTTP-Redirect Query-String ECDSA signatures).
pub fn ecdsa_raw_to_der(
  raw : BytesView,
  curve : @curve.Curve,
) -> Bytes raise DsigError {
  let size = curve.size()
  if raw.length() != 2 * size {
    raise DsigError::InvalidSignature(
      reason="ECDSA raw signature length mismatch",
    )
  }
  let r = BigInt::from_octets(raw[0:size]).to_octets()
  let s = BigInt::from_octets(raw[size:]).to_octets()
  @asn1.sequence([@asn1.integer(r), @asn1.integer(s)])
}

///|
/// Signs raw bytes with `signing_key` and `sig_alg`.
/// For ECDSA, produces IEEE P1363 raw `r || s` (XML-DSig wire format).
pub fn sign_raw_bytes(
  payload : BytesView,
  signing_key : SigningKey,
  sig_alg : SignatureAlgorithm,
) -> Bytes raise DsigError {
  match (signing_key, sig_alg) {
    (
      Rsa(modulus~, exponent~, private_exponent~, prime_p~, prime_q~),
      RsaSha256
      | RsaSha384
      | RsaSha512
      | RsaSha1,
    ) => {
      let digest : @rsa.Digest = match sig_alg {
        RsaSha256 => Sha256
        RsaSha384 => Sha384
        RsaSha512 => Sha512
        RsaSha1 => Sha1
        _ => Sha256
      }
      let priv_key = @rsa.PrivateKey::new_crt(
        modulus[:],
        exponent[:],
        private_exponent[:],
        prime_p[:],
        prime_q[:],
        digest~,
        scheme=Pkcs1,
      ) catch {
        _ =>
          @rsa.PrivateKey::new(
            modulus[:],
            exponent[:],
            private_exponent[:],
            digest~,
            scheme=Pkcs1,
          ) catch {
            err =>
              raise DsigError::InvalidKey(
                reason="RSA private key construction failed: \{Repr(err)}",
              )
          }
      }
      priv_key.sign(payload)
    }
    (Ecdsa(curve~, scalar~), EcdsaSha256) => {
      if curve != P256 {
        raise DsigError::InvalidKey(reason="ecdsa-sha256 requires P-256 curve")
      }
      let priv_key = @ecdsa.PrivateKey::new(scalar[:], curve=P256) catch {
        err =>
          raise DsigError::InvalidKey(
            reason="ECDSA P-256 private key error: \{Repr(err)}",
          )
      }
      priv_key.sign(payload)
    }
    (Ecdsa(curve~, scalar~), EcdsaSha384) => {
      if curve != P384 {
        raise DsigError::InvalidKey(reason="ecdsa-sha384 requires P-384 curve")
      }
      let priv_key = @ecdsa.PrivateKey::new(scalar[:], curve=P384) catch {
        err =>
          raise DsigError::InvalidKey(
            reason="ECDSA P-384 private key error: \{Repr(err)}",
          )
      }
      priv_key.sign(payload)
    }
    _ =>
      raise DsigError::InvalidKey(
        reason="signing key type does not match requested signature algorithm",
      )
  }
}

///|
/// Verifies a raw signature over `payload` using `verifying_key` and `sig_alg`.
/// For ECDSA, accepts IEEE P1363 raw `r || s` (XML-DSig wire format).
pub fn verify_raw_bytes(
  payload : BytesView,
  signature : BytesView,
  verifying_key : VerifyingKey,
  sig_alg : SignatureAlgorithm,
) -> Bool {
  match (verifying_key, sig_alg) {
    (Rsa(modulus~, exponent~), RsaSha256 | RsaSha384 | RsaSha512 | RsaSha1) => {
      let digest : @rsa.Digest = match sig_alg {
        RsaSha256 => Sha256
        RsaSha384 => Sha384
        RsaSha512 => Sha512
        RsaSha1 => Sha1
        _ => Sha256
      }
      let pub_key = @rsa.PublicKey::new(
        modulus[:],
        exponent[:],
        digest~,
        scheme=Pkcs1,
      ) catch {
        _ => return false
      }
      pub_key.verify(payload, signature)
    }
    (Ecdsa(curve~, point~), EcdsaSha256) => {
      if curve != P256 {
        return false
      }
      let pub_key = @ecdsa.PublicKey::new(point[:], curve=P256) catch {
        _ => return false
      }
      pub_key.verify(payload, signature)
    }
    (Ecdsa(curve~, point~), EcdsaSha384) => {
      if curve != P384 {
        return false
      }
      let pub_key = @ecdsa.PublicKey::new(point[:], curve=P384) catch {
        _ => return false
      }
      pub_key.verify(payload, signature)
    }
    _ => false
  }
}
