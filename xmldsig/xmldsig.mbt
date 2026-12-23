// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
pub const DSIG_NS : String = "http://www.w3.org/2000/09/xmldsig#"

///|
pub const EXC_C14N_NS : String = "http://www.w3.org/2001/10/xml-exc-c14n#"

///|
pub const URI_ENVELOPED_SIGNATURE : String = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

///|
pub const URI_DIGEST_SHA256 : String = "http://www.w3.org/2001/04/xmlenc#sha256"

///|
pub const URI_DIGEST_SHA384 : String = "http://www.w3.org/2001/04/xmldsig-more#sha384"

///|
pub const URI_DIGEST_SHA512 : String = "http://www.w3.org/2001/04/xmlenc#sha512"

///|
pub const URI_DIGEST_SHA1 : String = "http://www.w3.org/2000/09/xmldsig#sha1"

///|
pub const URI_SIG_RSA_SHA256 : String = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

///|
pub const URI_SIG_RSA_SHA384 : String = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"

///|
pub const URI_SIG_RSA_SHA512 : String = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"

///|
pub const URI_SIG_RSA_SHA1 : String = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"

///|
pub const URI_SIG_ECDSA_SHA256 : String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"

///|
pub const URI_SIG_ECDSA_SHA384 : String = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"

///|
#derive(Eq, Debug, ToJson)
pub(all) enum DigestAlgorithm {
  Sha256
  Sha384
  Sha512
  Sha1
}

///|
pub fn DigestAlgorithm::uri(self : DigestAlgorithm) -> String {
  match self {
    Sha256 => URI_DIGEST_SHA256
    Sha384 => URI_DIGEST_SHA384
    Sha512 => URI_DIGEST_SHA512
    Sha1 => URI_DIGEST_SHA1
  }
}

///|
pub fn digest_algorithm_from_uri(uri : String) -> DigestAlgorithm? {
  match uri {
    "http://www.w3.org/2001/04/xmlenc#sha256" => Some(Sha256)
    "http://www.w3.org/2001/04/xmldsig-more#sha384" => Some(Sha384)
    "http://www.w3.org/2001/04/xmlenc#sha512" => Some(Sha512)
    "http://www.w3.org/2000/09/xmldsig#sha1" => Some(Sha1)
    _ => None
  }
}

///|
#derive(Eq, Debug, ToJson)
pub(all) enum SignatureAlgorithm {
  RsaSha256
  RsaSha384
  RsaSha512
  RsaSha1
  EcdsaSha256
  EcdsaSha384
}

///|
pub fn SignatureAlgorithm::uri(self : SignatureAlgorithm) -> String {
  match self {
    RsaSha256 => URI_SIG_RSA_SHA256
    RsaSha384 => URI_SIG_RSA_SHA384
    RsaSha512 => URI_SIG_RSA_SHA512
    RsaSha1 => URI_SIG_RSA_SHA1
    EcdsaSha256 => URI_SIG_ECDSA_SHA256
    EcdsaSha384 => URI_SIG_ECDSA_SHA384
  }
}

///|
pub fn signature_algorithm_from_uri(uri : String) -> SignatureAlgorithm? {
  match uri {
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => Some(RsaSha256)
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => Some(RsaSha384)
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Some(RsaSha512)
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1" => Some(RsaSha1)
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => Some(EcdsaSha256)
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => Some(EcdsaSha384)
    _ => None
  }
}

///|
/// Structured errors returned by XML-DSig parsing, verification, and signing.
#derive(Eq, Debug, ToJson)
pub(all) suberror DsigError {
  InvalidBase64(reason~ : String)
  InvalidCertificate(reason~ : String)
  InvalidKey(reason~ : String)
  MalformedSignature(span~ : @xml.Span, reason~ : String)
  UnsupportedAlgorithm(span~ : @xml.Span, uri~ : String)
  InsecureAlgorithm(span~ : @xml.Span, uri~ : String)
  UnsupportedTransform(span~ : @xml.Span, uri~ : String)
  UnsupportedReferenceUri(span~ : @xml.Span, uri~ : String)
  MissingReferenceTarget(span~ : @xml.Span, uri~ : String)
  DuplicateReferenceId(span~ : @xml.Span, id~ : String, count~ : Int32)
  DigestMismatch(span~ : @xml.Span, reference_uri~ : String)
  SignatureVerificationFailed(span~ : @xml.Span)
  InvalidSignature(reason~ : String)
  NoTrustedKeyProvided
  XmlParseError(message~ : String)
}

///|
pub impl Show for DsigError with fn output(self, logger) {
  match self {
    InvalidBase64(reason~) =>
      logger.write_string("DsigError::InvalidBase64(\{reason})")
    InvalidCertificate(reason~) =>
      logger.write_string("DsigError::InvalidCertificate(\{reason})")
    InvalidKey(reason~) =>
      logger.write_string("DsigError::InvalidKey(\{reason})")
    MalformedSignature(span~, reason~) =>
      logger.write_string(
        "DsigError::MalformedSignature(\{span.start}..\{span.end}: \{reason})",
      )
    UnsupportedAlgorithm(span~, uri~) =>
      logger.write_string(
        "DsigError::UnsupportedAlgorithm(\{span.start}..\{span.end}: \{uri})",
      )
    InsecureAlgorithm(span~, uri~) =>
      logger.write_string(
        "DsigError::InsecureAlgorithm(\{span.start}..\{span.end}: \{uri})",
      )
    UnsupportedTransform(span~, uri~) =>
      logger.write_string(
        "DsigError::UnsupportedTransform(\{span.start}..\{span.end}: \{uri})",
      )
    UnsupportedReferenceUri(span~, uri~) =>
      logger.write_string(
        "DsigError::UnsupportedReferenceUri(\{span.start}..\{span.end}: \{uri})",
      )
    MissingReferenceTarget(span~, uri~) =>
      logger.write_string(
        "DsigError::MissingReferenceTarget(\{span.start}..\{span.end}: \{uri})",
      )
    DuplicateReferenceId(span~, id~, count~) =>
      logger.write_string(
        "DsigError::DuplicateReferenceId(\{span.start}..\{span.end}: id=\{id}, count=\{count})",
      )
    DigestMismatch(span~, reference_uri~) =>
      logger.write_string(
        "DsigError::DigestMismatch(\{span.start}..\{span.end}: \{reference_uri})",
      )
    SignatureVerificationFailed(span~) =>
      logger.write_string(
        "DsigError::SignatureVerificationFailed(\{span.start}..\{span.end})",
      )
    InvalidSignature(reason~) =>
      logger.write_string("DsigError::InvalidSignature(\{reason})")
    NoTrustedKeyProvided =>
      logger.write_string("DsigError::NoTrustedKeyProvided")
    XmlParseError(message~) =>
      logger.write_string("DsigError::XmlParseError(\{message})")
  }
}

///|
/// Options controlling XML-DSig verification policy.
pub(all) struct VerifyOptions {
  trusted_keys : Array[VerifyingKey]
  allow_sha1 : Bool
  allow_embedded_key_info : Bool
}

///|
/// Safe defaults: rejects SHA-1 and requires explicitly trusted verifying keys.
pub fn VerifyOptions::new(
  trusted_keys : Array[VerifyingKey],
  allow_sha1~ : Bool = false,
  allow_embedded_key_info~ : Bool = false,
) -> VerifyOptions {
  { trusted_keys, allow_sha1, allow_embedded_key_info, }
}

///|
/// Cryptographically verified XML-DSig result binding the exact signed element
/// and its canonicalized XML bytes.
#derive(Eq, Debug, ToJson)
pub(all) struct VerifiedSignature {
  signature_element_id : Int32
  signature_span : @xml.Span
  signed_element_id : Int32
  signed_element_span : @xml.Span
  reference_uri : String
  canonicalized_target : String
  digest_algorithm : DigestAlgorithm
  signature_algorithm : SignatureAlgorithm
  c14n_algorithm : String
  inclusive_prefixes : Array[String]
}

///|
/// Computes the cryptographic hash digest over raw UTF-8 bytes.
pub fn compute_digest(data : BytesView, alg : DigestAlgorithm) -> Bytes {
  match alg {
    Sha256 => @sha2.hash(data, kind=Sha256)
    Sha384 => @sha2.hash(data, kind=Sha384)
    Sha512 => @sha2.hash(data, kind=Sha512)
    Sha1 => @sha1.hash(data)
  }
}

///|
fn extract_inclusive_prefixes(parent_el : @xml.Element) -> Array[String] {
  let inc_els = parent_el.children_named("InclusiveNamespaces", EXC_C14N_NS)
  if inc_els.length() == 0 {
    return []
  }
  match inc_els[0].get_attr("PrefixList") {
    Some(raw) => @c14n.parse_prefix_list(raw)
    None => []
  }
}

///|
/// Extracts all embedded `<ds:X509Certificate>` entries from a `<ds:Signature>` element.
pub fn extract_embedded_certificates(
  sig_el : @xml.Element,
) -> Array[X509CertInfo] raise DsigError {
  let out : Array[X509CertInfo] = []
  let key_infos = sig_el.children_named("KeyInfo", DSIG_NS)
  for ki in key_infos {
    let x509_datas = ki.children_named("X509Data", DSIG_NS)
    for xd in x509_datas {
      let certs = xd.children_named("X509Certificate", DSIG_NS)
      for c in certs {
        out.push(parse_x509_certificate_base64(c.text_content()))
      }
    }
  }
  out
}

///|
/// Verifies a `<ds:Signature>` element inside `doc` according to W3C XML-DSig 1.1.
///
/// Strictly enforces:
/// - Single `<Reference>` per signature with local `""` or `#ID` URI (no external HTTP fetches);
/// - Global uniqueness of referenced `ID` across the entire document (anti-XSW precondition);
/// - SHA-1 rejection unless explicitly enabled via `opts.allow_sha1`;
/// - Verification exclusively against `opts.trusted_keys` unless `opts.allow_embedded_key_info` is opted in.
pub fn verify_signature(
  doc : @xml.Document,
  sig_el : @xml.Element,
  opts : VerifyOptions,
) -> VerifiedSignature raise DsigError {
  if sig_el.local_name != "Signature" || sig_el.namespace_uri != DSIG_NS {
    raise DsigError::MalformedSignature(
      span=sig_el.span,
      reason="expected ds:Signature element",
    )
  }

  let signed_infos = sig_el.children_named("SignedInfo", DSIG_NS)
  if signed_infos.length() != 1 {
    raise DsigError::MalformedSignature(
      span=sig_el.span,
      reason="ds:Signature must contain exactly one ds:SignedInfo",
    )
  }
  let signed_info = signed_infos[0]

  let sig_vals = sig_el.children_named("SignatureValue", DSIG_NS)
  if sig_vals.length() != 1 {
    raise DsigError::MalformedSignature(
      span=sig_el.span,
      reason="ds:Signature must contain exactly one ds:SignatureValue",
    )
  }
  let sig_val_bytes = base64_decode(sig_vals[0].text_content())

  // CanonicalizationMethod for SignedInfo
  let c14n_methods = signed_info.children_named(
    "CanonicalizationMethod",
    DSIG_NS,
  )
  if c14n_methods.length() != 1 {
    raise DsigError::MalformedSignature(
      span=signed_info.span,
      reason="ds:SignedInfo must contain exactly one ds:CanonicalizationMethod",
    )
  }
  let c14n_uri = match c14n_methods[0].get_attr("Algorithm") {
    Some(u) => u
    None =>
      raise DsigError::MalformedSignature(
        span=c14n_methods[0].span,
        reason="CanonicalizationMethod missing Algorithm attribute",
      )
  }
  let si_inc_prefixes = extract_inclusive_prefixes(c14n_methods[0])
  let si_c14n_opts = match
    @c14n.options_from_uri(c14n_uri, inclusive_prefixes=si_inc_prefixes) {
    Some(o) => o
    None =>
      raise DsigError::UnsupportedAlgorithm(
        span=c14n_methods[0].span,
        uri=c14n_uri,
      )
  }

  // SignatureMethod
  let sig_methods = signed_info.children_named("SignatureMethod", DSIG_NS)
  if sig_methods.length() != 1 {
    raise DsigError::MalformedSignature(
      span=signed_info.span,
      reason="ds:SignedInfo must contain exactly one ds:SignatureMethod",
    )
  }
  let sig_alg_uri = match sig_methods[0].get_attr("Algorithm") {
    Some(u) => u
    None =>
      raise DsigError::MalformedSignature(
        span=sig_methods[0].span,
        reason="SignatureMethod missing Algorithm attribute",
      )
  }
  let sig_alg = match signature_algorithm_from_uri(sig_alg_uri) {
    Some(a) => a
    None =>
      raise DsigError::UnsupportedAlgorithm(
        span=sig_methods[0].span,
        uri=sig_alg_uri,
      )
  }
  if sig_alg == RsaSha1 && !opts.allow_sha1 {
    raise DsigError::InsecureAlgorithm(
      span=sig_methods[0].span,
      uri=sig_alg_uri,
    )
  }

  // Reference (strictly require exactly one Reference for enveloped XML/SAML signatures)
  let refs = signed_info.children_named("Reference", DSIG_NS)
  if refs.length() != 1 {
    raise DsigError::MalformedSignature(
      span=signed_info.span,
      reason="ds:SignedInfo must contain exactly one ds:Reference (got \{refs.length()})",
    )
  }
  let ref_el = refs[0]
  let ref_uri = ref_el.get_attr("URI").unwrap_or("")

  // Resolve target element strictly
  let target_el : @xml.Element = if ref_uri == "" {
    doc.root
  } else if ref_uri.has_prefix("#") {
    let target_id = ref_uri[1:].to_owned()
    if target_id == "" {
      raise DsigError::UnsupportedReferenceUri(span=ref_el.span, uri=ref_uri)
    }
    let matches = doc.find_elements_by_id(target_id)
    if matches.length() == 0 {
      raise DsigError::MissingReferenceTarget(span=ref_el.span, uri=ref_uri)
    }
    if matches.length() > 1 {
      raise DsigError::DuplicateReferenceId(
        span=ref_el.span,
        id=target_id,
        count=matches.length(),
      )
    }
    matches[0]
  } else {
    raise DsigError::UnsupportedReferenceUri(span=ref_el.span, uri=ref_uri)
  }

  // Parse Transforms
  let mut has_enveloped = false
  let mut ref_c14n_opts = @c14n.C14nOptions::exclusive()
  let mut ref_c14n_uri = @c14n.URI_EXC_C14N_10
  let mut ref_inc_prefixes : Array[String] = []

  let transforms_els = ref_el.children_named("Transforms", DSIG_NS)
  if transforms_els.length() > 1 {
    raise DsigError::MalformedSignature(
      span=ref_el.span,
      reason="ds:Reference may contain at most one ds:Transforms",
    )
  }
  if transforms_els.length() == 1 {
    let tlist = transforms_els[0].children_named("Transform", DSIG_NS)
    for t in tlist {
      let alg = match t.get_attr("Algorithm") {
        Some(u) => u
        None =>
          raise DsigError::MalformedSignature(
            span=t.span,
            reason="ds:Transform missing Algorithm attribute",
          )
      }
      if alg == URI_ENVELOPED_SIGNATURE {
        has_enveloped = true
      } else {
        let prefixes = extract_inclusive_prefixes(t)
        match @c14n.options_from_uri(alg, inclusive_prefixes=prefixes) {
          Some(o) => {
            ref_c14n_opts = o
            ref_c14n_uri = alg
            ref_inc_prefixes = prefixes
          }
          None => raise DsigError::UnsupportedTransform(span=t.span, uri=alg)
        }
      }
    }
  }

  let excluded_ids : Array[Int32] = if has_enveloped { [sig_el.id] } else { [] }
  let final_ref_c14n : @c14n.C14nOptions = {
    mode: ref_c14n_opts.mode,
    with_comments: ref_c14n_opts.with_comments,
    inclusive_prefixes: ref_c14n_opts.inclusive_prefixes,
    excluded_element_ids: excluded_ids,
  }

  // DigestMethod & DigestValue
  let dig_methods = ref_el.children_named("DigestMethod", DSIG_NS)
  if dig_methods.length() != 1 {
    raise DsigError::MalformedSignature(
      span=ref_el.span,
      reason="ds:Reference must contain exactly one ds:DigestMethod",
    )
  }
  let dig_alg_uri = match dig_methods[0].get_attr("Algorithm") {
    Some(u) => u
    None =>
      raise DsigError::MalformedSignature(
        span=dig_methods[0].span,
        reason="DigestMethod missing Algorithm attribute",
      )
  }
  let dig_alg = match digest_algorithm_from_uri(dig_alg_uri) {
    Some(a) => a
    None =>
      raise DsigError::UnsupportedAlgorithm(
        span=dig_methods[0].span,
        uri=dig_alg_uri,
      )
  }
  if dig_alg == Sha1 && !opts.allow_sha1 {
    raise DsigError::InsecureAlgorithm(
      span=dig_methods[0].span,
      uri=dig_alg_uri,
    )
  }

  let dig_vals = ref_el.children_named("DigestValue", DSIG_NS)
  if dig_vals.length() != 1 {
    raise DsigError::MalformedSignature(
      span=ref_el.span,
      reason="ds:Reference must contain exactly one ds:DigestValue",
    )
  }
  let expected_digest = base64_decode(dig_vals[0].text_content())

  // Step 1: Canonicalize target subtree (with enveloped signature excluded) and check digest
  let canon_target = @c14n.canonicalize_element(
    target_el,
    doc~,
    opts=final_ref_c14n,
  )
  let actual_digest = compute_digest(@utf8.encode(canon_target)[:], dig_alg)
  if !ct_bytes_eq(actual_digest[:], expected_digest[:]) {
    raise DsigError::DigestMismatch(span=ref_el.span, reference_uri=ref_uri)
  }

  // Step 2: Build candidate key list (trusted keys first; embedded KeyInfo only if explicitly allowed)
  let candidate_keys : Array[VerifyingKey] = []
  for k in opts.trusted_keys {
    candidate_keys.push(k)
  }
  if candidate_keys.length() == 0 && opts.allow_embedded_key_info {
    let embedded = extract_embedded_certificates(sig_el)
    for c in embedded {
      candidate_keys.push(c.verifying_key)
    }
  }
  if candidate_keys.length() == 0 {
    raise DsigError::NoTrustedKeyProvided
  }

  // Step 3: Canonicalize SignedInfo and verify SignatureValue
  let canon_signed_info = @c14n.canonicalize_element(
    signed_info,
    doc~,
    opts=si_c14n_opts,
  )
  let si_bytes = @utf8.encode(canon_signed_info)
  let mut verified = false
  for k in candidate_keys {
    if verify_raw_bytes(si_bytes[:], sig_val_bytes[:], k, sig_alg) {
      verified = true
      break
    }
  }
  if !verified {
    raise DsigError::SignatureVerificationFailed(span=sig_el.span)
  }

  {
    signature_element_id: sig_el.id,
    signature_span: sig_el.span,
    signed_element_id: target_el.id,
    signed_element_span: target_el.span,
    reference_uri: ref_uri,
    canonicalized_target: canon_target,
    digest_algorithm: dig_alg,
    signature_algorithm: sig_alg,
    c14n_algorithm: ref_c14n_uri,
    inclusive_prefixes: ref_inc_prefixes,
  }
}

///|
/// Finds the position in `xml_str` to insert an enveloped `<ds:Signature>` inside `target_el`:
/// immediately after `<Issuer>...</Issuer>` if present (OASIS SAML 2.0 XSD order),
/// otherwise immediately after `target_el`'s start tag.
fn find_signature_insert_offset(
  xml_str : String,
  target_el : @xml.Element,
) -> Int32 {
  // Check for direct child named Issuer (SAML assertion namespace)
  for ch in target_el.children {
    match ch {
      @xml.Node::Element(sub) =>
        if sub.local_name == "Issuer" {
          return sub.span.end
        }
      _ => ()
    }
  }
  // Otherwise right after opening tag '>'
  let mut i = target_el.span.start
  let mut in_quote : UInt16 = 0
  while i < target_el.span.end {
    let c = xml_str[i]
    if in_quote != 0 {
      if c == in_quote {
        in_quote = 0
      }
    } else if c == '"' || c == '\'' {
      in_quote = c
    } else if c == '>' {
      return i + 1
    }
    i += 1
  }
  target_el.span.end
}

///|
/// Signs an XML element identified by `target_id` (or the root element when `target_id == ""`)
/// using W3C XML-DSig 1.1 enveloped signature with Exclusive C14N 1.0, returning the signed XML.
///
/// When `inclusive_prefixes` is non-empty, emits `<ec:InclusiveNamespaces PrefixList="..."/>`
/// inside the Exclusive C14N `<ds:Transform>` and preserves those namespace prefixes in the
/// canonicalized target digest per RFC 3741 §3 (e.g., `["xs", "xsi"]` for typed SAML attributes).
pub fn sign_enveloped(
  xml_str : String,
  target_id : String,
  signing_key : SigningKey,
  sig_alg~ : SignatureAlgorithm = RsaSha256,
  digest_alg~ : DigestAlgorithm = Sha256,
  cert_b64~ : String = "",
  inclusive_prefixes~ : Array[String] = [],
) -> String raise DsigError {
  let doc = @xml.parse(xml_str) catch {
    err => raise DsigError::XmlParseError(message="\{err}")
  }
  let target_el : @xml.Element = if target_id == "" {
    doc.root
  } else {
    let matches = doc.find_elements_by_id(target_id)
    if matches.length() == 0 {
      raise DsigError::MissingReferenceTarget(
        span=doc.root.span,
        uri="#\{target_id}",
      )
    }
    if matches.length() > 1 {
      raise DsigError::DuplicateReferenceId(
        span=doc.root.span,
        id=target_id,
        count=matches.length(),
      )
    }
    matches[0]
  }

  let clean_prefixes : Array[String] = []
  for p in inclusive_prefixes {
    let t = p.trim().to_owned()
    if t != "" {
      clean_prefixes.push(t)
    }
  }
  let ref_uri = if target_id == "" { "" } else { "#\{target_id}" }
  let target_c14n_opts = @c14n.C14nOptions::exclusive(
    inclusive_prefixes=clean_prefixes,
  )
  let canon_target = @c14n.canonicalize_element(
    target_el,
    doc~,
    opts=target_c14n_opts,
  )
  let digest_b64 = base64_encode(
    compute_digest(@utf8.encode(canon_target)[:], digest_alg)[:],
  )

  let exc_transform_inner = if clean_prefixes.length() > 0 {
    let sb = StringBuilder()
    for i in 0..<clean_prefixes.length() {
      if i > 0 {
        sb.write_char(' ')
      }
      sb.write_string(clean_prefixes[i])
    }
    "<ec:InclusiveNamespaces xmlns:ec=\"\{EXC_C14N_NS}\" PrefixList=\"\{sb.to_string()}\"></ec:InclusiveNamespaces>"
  } else {
    ""
  }

  // Construct canonical ds:SignedInfo (self-contained xmlns:ds so Exclusive C14N is invariant)
  let signed_info_xml = "<ds:SignedInfo xmlns:ds=\"\{DSIG_NS}\"><ds:CanonicalizationMethod Algorithm=\"\{@c14n.URI_EXC_C14N_10}\"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"\{sig_alg.uri()}\"></ds:SignatureMethod><ds:Reference URI=\"\{ref_uri}\"><ds:Transforms><ds:Transform Algorithm=\"\{URI_ENVELOPED_SIGNATURE}\"></ds:Transform><ds:Transform Algorithm=\"\{@c14n.URI_EXC_C14N_10}\">\{exc_transform_inner}</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"\{digest_alg.uri()}\"></ds:DigestMethod><ds:DigestValue>\{digest_b64}</ds:DigestValue></ds:Reference></ds:SignedInfo>"

  // Canonicalize SignedInfo explicitly to guarantee byte-for-byte W3C compliance
  let si_doc = @xml.parse(signed_info_xml) catch {
    err => raise DsigError::XmlParseError(message="\{err}")
  }
  let canon_si = @c14n.canonicalize_element(
    si_doc.root,
    doc=si_doc,
    opts=@c14n.C14nOptions::exclusive(),
  )
  let sig_bytes = sign_raw_bytes(
    @utf8.encode(canon_si)[:],
    signing_key,
    sig_alg,
  )
  let sig_b64 = base64_encode(sig_bytes[:])

  let key_info_xml = if cert_b64 != "" {
    "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>\{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
  } else {
    ""
  }
  let sig_xml = "<ds:Signature xmlns:ds=\"\{DSIG_NS}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"\{@c14n.URI_EXC_C14N_10}\"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"\{sig_alg.uri()}\"></ds:SignatureMethod><ds:Reference URI=\"\{ref_uri}\"><ds:Transforms><ds:Transform Algorithm=\"\{URI_ENVELOPED_SIGNATURE}\"></ds:Transform><ds:Transform Algorithm=\"\{@c14n.URI_EXC_C14N_10}\">\{exc_transform_inner}</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"\{digest_alg.uri()}\"></ds:DigestMethod><ds:DigestValue>\{digest_b64}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>\{sig_b64}</ds:SignatureValue>\{key_info_xml}</ds:Signature>"

  let ins = find_signature_insert_offset(xml_str, target_el)
  let prefix = xml_str[:ins].to_owned()
  let suffix = xml_str[ins:].to_owned()
  "\{prefix}\{sig_xml}\{suffix}"
}
