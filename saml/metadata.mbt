// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
pub const SAMLP_NS : String = "urn:oasis:names:tc:SAML:2.0:protocol"

///|
pub const SAML_NS : String = "urn:oasis:names:tc:SAML:2.0:assertion"

///|
pub const MD_NS : String = "urn:oasis:names:tc:SAML:2.0:metadata"

///|
pub const BINDING_HTTP_POST : String = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"

///|
pub const BINDING_HTTP_REDIRECT : String = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

///|
pub const STATUS_SUCCESS : String = "urn:oasis:names:tc:SAML:2.0:status:Success"

///|
pub const NAMEID_EMAIL : String = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

///|
pub const NAMEID_PERSISTENT : String = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

///|
pub const NAMEID_TRANSIENT : String = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"

///|
pub const NAMEID_UNSPECIFIED : String = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"

///|
pub const AUTHN_CTX_PASSWORD_PROTECTED : String = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

///|
/// Structured errors across SAML 2.0 Core, Bindings, and Metadata.
#derive(Eq, Debug, ToJson)
pub(all) suberror SamlError {
  XmlError(message~ : String)
  SecurityRejected(report~ : @security.AuditReport)
  DsigError(message~ : String)
  InvalidTimestamp(raw~ : String)
  InvalidMetadata(reason~ : String)
  InvalidBinding(reason~ : String)
  DecompressionError(reason~ : String)
  MissingField(field~ : String)
  StatusNotSuccess(status_code~ : String)
  IssuerMismatch(expected~ : String, got~ : String)
  AudienceMismatch(expected~ : String, got~ : Array[String])
  RecipientMismatch(expected~ : String, got~ : String)
  InResponseToMismatch(expected~ : String, got~ : String)
  AssertionNotYetValid(not_before~ : Int64, now~ : Int64)
  AssertionExpired(not_on_or_after~ : Int64, now~ : Int64)
  ReplayDetected(assertion_id~ : String)
}

///|
pub impl Show for SamlError with fn output(self, logger) {
  match self {
    XmlError(message~) => logger.write_string("SamlError::XmlError(\{message})")
    SecurityRejected(report~) =>
      logger.write_string(
        "SamlError::SecurityRejected(findings=\{report.findings.length()})",
      )
    DsigError(message~) =>
      logger.write_string("SamlError::DsigError(\{message})")
    InvalidTimestamp(raw~) =>
      logger.write_string("SamlError::InvalidTimestamp(\{raw})")
    InvalidMetadata(reason~) =>
      logger.write_string("SamlError::InvalidMetadata(\{reason})")
    InvalidBinding(reason~) =>
      logger.write_string("SamlError::InvalidBinding(\{reason})")
    DecompressionError(reason~) =>
      logger.write_string("SamlError::DecompressionError(\{reason})")
    MissingField(field~) =>
      logger.write_string("SamlError::MissingField(\{field})")
    StatusNotSuccess(status_code~) =>
      logger.write_string("SamlError::StatusNotSuccess(\{status_code})")
    IssuerMismatch(expected~, got~) =>
      logger.write_string(
        "SamlError::IssuerMismatch(expected=\{expected}, got=\{got})",
      )
    AudienceMismatch(expected~, got~) =>
      logger.write_string(
        "SamlError::AudienceMismatch(expected=\{expected}, got=\{got.length()} audiences)",
      )
    RecipientMismatch(expected~, got~) =>
      logger.write_string(
        "SamlError::RecipientMismatch(expected=\{expected}, got=\{got})",
      )
    InResponseToMismatch(expected~, got~) =>
      logger.write_string(
        "SamlError::InResponseToMismatch(expected=\{expected}, got=\{got})",
      )
    AssertionNotYetValid(not_before~, now~) =>
      logger.write_string(
        "SamlError::AssertionNotYetValid(not_before=\{not_before}, now=\{now})",
      )
    AssertionExpired(not_on_or_after~, now~) =>
      logger.write_string(
        "SamlError::AssertionExpired(not_on_or_after=\{not_on_or_after}, now=\{now})",
      )
    ReplayDetected(assertion_id~) =>
      logger.write_string("SamlError::ReplayDetected(\{assertion_id})")
  }
}

///|
/// A SAML 2.0 Metadata service endpoint (SSO or ACS).
#derive(Eq, Debug, ToJson)
pub(all) struct ServiceEndpoint {
  binding : String
  location : String
  index : Int32?
  is_default : Bool?
}

///|
/// Parsed summary of a signing certificate in IdP Metadata.
#derive(Eq, Debug, ToJson)
pub(all) struct CertSummary {
  sha256_fingerprint_hex : String
  not_before_unix : Int64?
  not_after_unix : Int64?
}

///|
/// Parsed OASIS SAML 2.0 Identity Provider (IdP) metadata (`md:EntityDescriptor`).
pub(all) struct IdpMetadata {
  entity_id : String
  want_authn_requests_signed : Bool
  sso_services : Array[ServiceEndpoint]
  signing_certs : Array[@xmldsig.X509CertInfo]
  cert_summaries : Array[CertSummary]
}

///|
/// Returns all pinned verifying keys extracted from the IdP's signing certificates.
pub fn IdpMetadata::verifying_keys(
  self : IdpMetadata,
) -> Array[@xmldsig.VerifyingKey] {
  let out : Array[@xmldsig.VerifyingKey] = []
  for c in self.signing_certs {
    out.push(c.verifying_key)
  }
  out
}

///|
/// Returns the first SSO endpoint matching `binding` (e.g., `BINDING_HTTP_REDIRECT`).
pub fn IdpMetadata::sso_location(
  self : IdpMetadata,
  binding : String,
) -> String? {
  for ep in self.sso_services {
    if ep.binding == binding {
      return Some(ep.location)
    }
  }
  None
}

///|
/// Service Provider (SP) metadata descriptor for rendering `md:EntityDescriptor`.
#derive(Eq, Debug, ToJson)
pub(all) struct SpMetadata {
  entity_id : String
  authn_requests_signed : Bool
  want_assertions_signed : Bool
  acs_services : Array[ServiceEndpoint]
  signing_cert_b64 : String?
}

///|
/// Escapes text for safe XML attribute/element serialization.
pub fn xml_escape(s : String) -> String {
  let sb = StringBuilder(capacity=s.length())
  let n = s.length()
  let mut i = 0
  while i < n {
    let c = s[i]
    if c == '&' {
      sb.write_string("&amp;")
      i += 1
    } else if c == '<' {
      sb.write_string("&lt;")
      i += 1
    } else if c == '>' {
      sb.write_string("&gt;")
      i += 1
    } else if c == '"' {
      sb.write_string("&quot;")
      i += 1
    } else if c == '\'' {
      sb.write_string("&apos;")
      i += 1
    } else {
      match s.get_char(i) {
        Some(ch) => {
          sb.write_char(ch)
          i += if ch.to_int() > 0xFFFF { 2 } else { 1 }
        }
        None => i += 1
      }
    }
  }
  sb.to_string()
}

///|
/// Parses an OASIS SAML 2.0 IdP `md:EntityDescriptor` XML document.
/// Extracts `entityID`, SSO endpoints, and X.509 signing certificates
/// (skipping `use="encryption"` descriptors).
pub fn parse_idp_metadata(xml_str : String) -> IdpMetadata raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let root = doc.root
  if root.local_name != "EntityDescriptor" || root.namespace_uri != MD_NS {
    raise SamlError::InvalidMetadata(
      reason="expected md:EntityDescriptor root, got <\{root.qname()}>",
    )
  }
  let entity_id = match root.get_attr("entityID") {
    Some(v) if v != "" => v
    _ => raise SamlError::InvalidMetadata(reason="missing entityID attribute")
  }
  let idp_descs = root.children_named("IDPSSODescriptor", MD_NS)
  if idp_descs.length() == 0 {
    raise SamlError::InvalidMetadata(reason="missing md:IDPSSODescriptor")
  }
  let desc = idp_descs[0]
  let want_signed = desc.get_attr("WantAuthnRequestsSigned").unwrap_or("false") ==
    "true"

  let sso_services : Array[ServiceEndpoint] = []
  let sso_els = desc.children_named("SingleSignOnService", MD_NS)
  for el in sso_els {
    let binding = el.get_attr("Binding").unwrap_or("")
    let location = el.get_attr("Location").unwrap_or("")
    if binding != "" && location != "" {
      sso_services.push({ binding, location, index: None, is_default: None, })
    }
  }

  let signing_certs : Array[@xmldsig.X509CertInfo] = []
  let cert_summaries : Array[CertSummary] = []
  let key_descs = desc.children_named("KeyDescriptor", MD_NS)
  for kd in key_descs {
    let use_attr = kd.get_attr("use").unwrap_or("signing")
    if use_attr != "signing" && use_attr != "" {
      continue
    }
    let key_infos = kd.children_named("KeyInfo", @xmldsig.DSIG_NS)
    for ki in key_infos {
      let x509_datas = ki.children_named("X509Data", @xmldsig.DSIG_NS)
      for xd in x509_datas {
        let certs = xd.children_named("X509Certificate", @xmldsig.DSIG_NS)
        for c in certs {
          let info = @xmldsig.parse_x509_certificate_base64(c.text_content()) catch {
            err =>
              raise SamlError::InvalidMetadata(
                reason="invalid IdP signing certificate: \{err}",
              )
          }
          signing_certs.push(info)
          cert_summaries.push({
            sha256_fingerprint_hex: info.sha256_fingerprint_hex,
            not_before_unix: info.not_before_unix,
            not_after_unix: info.not_after_unix,
          })
        }
      }
    }
  }

  {
    entity_id,
    want_authn_requests_signed: want_signed,
    sso_services,
    signing_certs,
    cert_summaries,
  }
}

///|
/// Renders an OASIS SAML 2.0 Service Provider `md:EntityDescriptor` XML document.
pub fn render_sp_metadata(meta : SpMetadata) -> String {
  let sb = StringBuilder()
  sb.write_string(
    "<md:EntityDescriptor xmlns:md=\"\{MD_NS}\" xmlns:ds=\"\{@xmldsig.DSIG_NS}\" entityID=\"\{xml_escape(meta.entity_id)}\">",
  )
  let req_sig = if meta.authn_requests_signed { "true" } else { "false" }
  let want_sig = if meta.want_assertions_signed { "true" } else { "false" }
  sb.write_string(
    "<md:SPSSODescriptor AuthnRequestsSigned=\"\{req_sig}\" WantAssertionsSigned=\"\{want_sig}\" protocolSupportEnumeration=\"\{SAMLP_NS}\">",
  )
  match meta.signing_cert_b64 {
    Some(cert) if cert != "" =>
      sb.write_string(
        "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>\{xml_escape(cert)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
      )
    _ => ()
  }
  for i, ep in meta.acs_services {
    let idx = ep.index.unwrap_or(i)
    let def_attr = match ep.is_default {
      Some(true) => " isDefault=\"true\""
      Some(false) => " isDefault=\"false\""
      None => ""
    }
    sb.write_string(
      "<md:AssertionConsumerService Binding=\"\{xml_escape(ep.binding)}\" Location=\"\{xml_escape(ep.location)}\" index=\"\{idx}\"\{def_attr}/>",
    )
  }
  sb.write_string("</md:SPSSODescriptor></md:EntityDescriptor>")
  sb.to_string()
}

///|
fn parse_nonneg_int(s : String) -> Int32? {
  let trimmed = s.trim().to_owned()
  if trimmed == "" {
    return None
  }
  let mut acc = 0
  for i in 0..<trimmed.length() {
    let c = trimmed[i]
    if c < '0' || c > '9' {
      return None
    }
    acc = acc * 10 + (c.to_int() - '0'.to_int())
  }
  Some(acc)
}

///|
/// Extracts and parses the SP's X.509 signing public key (if `signing_cert_b64` is present).
pub fn SpMetadata::verifying_key(
  self : SpMetadata,
) -> @xmldsig.VerifyingKey? raise SamlError {
  match self.signing_cert_b64 {
    Some(b64) if b64.trim().to_owned() != "" => {
      let info = @xmldsig.parse_x509_certificate_base64(b64) catch {
        err =>
          raise SamlError::InvalidMetadata(
            reason="invalid SP signing certificate: \{err}",
          )
      }
      Some(info.verifying_key)
    }
    _ => None
  }
}

///|
/// Parses an OASIS SAML 2.0 Service Provider `md:EntityDescriptor` XML document
/// containing `<md:SPSSODescriptor>`, ACS endpoints, and optional X.509 signing certificate.
pub fn parse_sp_metadata(xml_str : String) -> SpMetadata raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let root = doc.root
  if root.local_name != "EntityDescriptor" || root.namespace_uri != MD_NS {
    raise SamlError::InvalidMetadata(
      reason="expected md:EntityDescriptor root, got <\{root.qname()}>",
    )
  }
  let entity_id = match root.get_attr("entityID") {
    Some(v) if v != "" => v
    _ => raise SamlError::InvalidMetadata(reason="missing entityID attribute")
  }
  let sp_descs = root.children_named("SPSSODescriptor", MD_NS)
  if sp_descs.length() == 0 {
    raise SamlError::InvalidMetadata(reason="missing md:SPSSODescriptor")
  }
  let desc = sp_descs[0]
  let authn_requests_signed = desc
    .get_attr("AuthnRequestsSigned")
    .unwrap_or("false") ==
    "true"
  let want_assertions_signed = desc
    .get_attr("WantAssertionsSigned")
    .unwrap_or("false") ==
    "true"

  let acs_services : Array[ServiceEndpoint] = []
  let acs_els = desc.children_named("AssertionConsumerService", MD_NS)
  for el in acs_els {
    let binding = el.get_attr("Binding").unwrap_or("")
    let location = el.get_attr("Location").unwrap_or("")
    if binding == "" || location == "" {
      raise SamlError::InvalidMetadata(
        reason="AssertionConsumerService missing Binding or Location attribute",
      )
    }
    let index : Int32? = match el.get_attr("index") {
      Some(raw) => parse_nonneg_int(raw)
      None => None
    }
    let is_default : Bool? = match el.get_attr("isDefault") {
      Some("true") => Some(true)
      Some("false") => Some(false)
      _ => None
    }
    acs_services.push({ binding, location, index, is_default, })
  }

  let mut signing_cert_b64 : String? = None
  let key_descs = desc.children_named("KeyDescriptor", MD_NS)
  for kd in key_descs {
    let use_attr = kd.get_attr("use").unwrap_or("signing")
    if use_attr != "signing" && use_attr != "" {
      continue
    }
    let key_infos = kd.children_named("KeyInfo", @xmldsig.DSIG_NS)
    for ki in key_infos {
      let x509_datas = ki.children_named("X509Data", @xmldsig.DSIG_NS)
      for xd in x509_datas {
        let certs = xd.children_named("X509Certificate", @xmldsig.DSIG_NS)
        for c in certs {
          let raw_b64 = c.text_content().trim().to_owned()
          // Validate DER/X.509 structure eagerly so malformed certificates are rejected early
          let _ = @xmldsig.parse_x509_certificate_base64(raw_b64) catch {
            err =>
              raise SamlError::InvalidMetadata(
                reason="invalid SP signing certificate: \{err}",
              )
          }
          if signing_cert_b64 is None {
            signing_cert_b64 = Some(raw_b64)
          }
        }
      }
    }
  }

  {
    entity_id,
    authn_requests_signed,
    want_assertions_signed,
    acs_services,
    signing_cert_b64,
  }
}

///|
/// Renders a minimal OASIS SAML 2.0 IdP `md:EntityDescriptor` XML document.
pub fn render_idp_metadata(
  entity_id : String,
  sso_post_url : String,
  sso_redirect_url : String,
  signing_cert_b64 : String,
  want_authn_requests_signed~ : Bool = false,
) -> String {
  let want = if want_authn_requests_signed { "true" } else { "false" }
  "<md:EntityDescriptor xmlns:md=\"\{MD_NS}\" xmlns:ds=\"\{@xmldsig.DSIG_NS}\" entityID=\"\{xml_escape(entity_id)}\"><md:IDPSSODescriptor WantAuthnRequestsSigned=\"\{want}\" protocolSupportEnumeration=\"\{SAMLP_NS}\"><md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>\{xml_escape(signing_cert_b64)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding=\"\{BINDING_HTTP_POST}\" Location=\"\{xml_escape(sso_post_url)}\"/><md:SingleSignOnService Binding=\"\{BINDING_HTTP_REDIRECT}\" Location=\"\{xml_escape(sso_redirect_url)}\"/></md:IDPSSODescriptor></md:EntityDescriptor>"
}
