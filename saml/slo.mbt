// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
/// OASIS SAML 2.0 Core §3.7.1 `<samlp:LogoutRequest>`.
#derive(Eq, Debug, ToJson)
pub(all) struct LogoutRequest {
  id : String
  version : String
  issue_instant_unix : Int64
  issuer : String
  destination : String?
  name_id : String
  name_id_format : String?
  session_indexes : Array[String]
  not_on_or_after_unix : Int64?
  reason : String?
}

///|
/// OASIS SAML 2.0 Core §3.7.2 `<samlp:LogoutResponse>`.
#derive(Eq, Debug, ToJson)
pub(all) struct LogoutResponse {
  id : String
  version : String
  issue_instant_unix : Int64
  issuer : String
  destination : String?
  in_response_to : String?
  status_code : String
}

///|
/// Builds an unsigned OASIS SAML 2.0 `<samlp:LogoutRequest>` XML document
/// (suitable for HTTP-Redirect signing or subsequent enveloped XML-DSig signing).
pub fn build_logout_request(
  id~ : String,
  issue_instant_unix~ : Int64,
  issuer~ : String,
  destination~ : String,
  name_id~ : String,
  name_id_format~ : String = NAMEID_EMAIL,
  session_indexes~ : Array[String] = [],
  not_on_or_after_unix? : Int64,
  reason? : String,
) -> String {
  let issue_ts = format_saml_timestamp(issue_instant_unix)
  let noa_attr = match not_on_or_after_unix {
    Some(ts) => " NotOnOrAfter=\"\{format_saml_timestamp(ts)}\""
    None => ""
  }
  let reason_attr = match reason {
    Some(r) if r != "" => " Reason=\"\{xml_escape(r)}\""
    _ => ""
  }
  let sess_sb = StringBuilder()
  for si in session_indexes {
    if si != "" {
      sess_sb.write_string(
        "<samlp:SessionIndex>\{xml_escape(si)}</samlp:SessionIndex>",
      )
    }
  }
  "<samlp:LogoutRequest xmlns:samlp=\"\{SAMLP_NS}\" xmlns:saml=\"\{SAML_NS}\" ID=\"\{xml_escape(id)}\" Version=\"2.0\" IssueInstant=\"\{issue_ts}\" Destination=\"\{xml_escape(destination)}\"\{noa_attr}\{reason_attr}><saml:Issuer>\{xml_escape(issuer)}</saml:Issuer><saml:NameID Format=\"\{xml_escape(name_id_format)}\">\{xml_escape(name_id)}</saml:NameID>\{sess_sb.to_string()}</samlp:LogoutRequest>"
}

///|
/// Builds and signs an OASIS SAML 2.0 `<samlp:LogoutRequest>` with an enveloped
/// W3C XML-DSig 1.1 signature (for HTTP-POST Single Logout).
pub fn build_signed_logout_request(
  id~ : String,
  issue_instant_unix~ : Int64,
  issuer~ : String,
  destination~ : String,
  name_id~ : String,
  signing_key~ : @xmldsig.SigningKey,
  name_id_format~ : String = NAMEID_EMAIL,
  session_indexes~ : Array[String] = [],
  not_on_or_after_unix? : Int64,
  reason? : String,
  sig_alg~ : @xmldsig.SignatureAlgorithm = RsaSha256,
  cert_b64~ : String = "",
) -> String raise SamlError {
  let raw = build_logout_request(
    id~,
    issue_instant_unix~,
    issuer~,
    destination~,
    name_id~,
    name_id_format~,
    session_indexes~,
    not_on_or_after_unix?,
    reason?,
  )
  @xmldsig.sign_enveloped(raw, id, signing_key, sig_alg~, cert_b64~) catch {
    err => raise SamlError::DsigError(message="\{err}")
  }
}

///|
/// Parses an OASIS SAML 2.0 `<samlp:LogoutRequest>` XML document, rejecting
/// embedded XML comments inside `<saml:NameID>` or `<saml:Issuer>` (CVE-2017-11427).
pub fn parse_logout_request(xml_str : String) -> LogoutRequest raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let root = doc.root
  if root.local_name != "LogoutRequest" || root.namespace_uri != SAMLP_NS {
    raise SamlError::MissingField(field="samlp:LogoutRequest root")
  }
  let id = match root.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="LogoutRequest/@ID")
  }
  let version = root.get_attr("Version").unwrap_or("2.0")
  let issue_instant_raw = match root.get_attr("IssueInstant") {
    Some(v) => v
    None => raise SamlError::MissingField(field="LogoutRequest/@IssueInstant")
  }
  let issue_instant_unix = parse_saml_timestamp(issue_instant_raw)
  let issuers = root.children_named("Issuer", SAML_NS)
  if issuers.length() == 0 {
    raise SamlError::MissingField(field="LogoutRequest/saml:Issuer")
  }
  if issuers[0].has_direct_comment() {
    raise SamlError::XmlError(
      message="XML comment injection detected inside LogoutRequest/saml:Issuer",
    )
  }
  let issuer = issuers[0].text_content().trim().to_owned()

  let name_ids = root.children_named("NameID", SAML_NS)
  if name_ids.length() == 0 {
    raise SamlError::MissingField(field="LogoutRequest/saml:NameID")
  }
  if name_ids[0].has_direct_comment() {
    raise SamlError::XmlError(
      message="XML comment injection detected inside LogoutRequest/saml:NameID",
    )
  }
  let name_id = name_ids[0].text_content()
  let name_id_format = name_ids[0].get_attr("Format")

  let session_indexes : Array[String] = []
  for si in root.children_named("SessionIndex", SAMLP_NS) {
    let v = si.text_content().trim().to_owned()
    if v != "" {
      session_indexes.push(v)
    }
  }

  let not_on_or_after_unix : Int64? = match root.get_attr("NotOnOrAfter") {
    Some(ts) if ts != "" => Some(parse_saml_timestamp(ts))
    _ => None
  }

  {
    id,
    version,
    issue_instant_unix,
    issuer,
    destination: root.get_attr("Destination"),
    name_id,
    name_id_format,
    session_indexes,
    not_on_or_after_unix,
    reason: root.get_attr("Reason"),
  }
}

///|
/// Cryptographically verifies an enveloped-signed `<samlp:LogoutRequest>` against
/// `trusted_keys`, enforcing duplicate-ID rejection, comment-injection blocking,
/// verify-then-reparse isolation, and optional expiry / issuer / destination checks.
pub fn verify_logout_request(
  xml_str : String,
  trusted_keys : Array[@xmldsig.VerifyingKey],
  expected_issuer? : String,
  expected_destination? : String,
  now_unix~ : Int64 = 0L,
  clock_skew_secs~ : Int64 = 60L,
  allow_sha1~ : Bool = false,
) -> LogoutRequest raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let dup_ids = doc.find_duplicate_ids()
  if dup_ids.length() > 0 {
    raise SamlError::DsigError(
      message="duplicate XML ID detected in LogoutRequest: \{dup_ids[0].0}",
    )
  }
  let root = doc.root
  if root.local_name != "LogoutRequest" || root.namespace_uri != SAMLP_NS {
    raise SamlError::MissingField(field="samlp:LogoutRequest root")
  }
  let root_id = match root.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="LogoutRequest/@ID")
  }
  // Check raw DOM for comment injection before Exc-C14N strips comments
  for nid in root.children_named("NameID", SAML_NS) {
    if nid.has_direct_comment() {
      raise SamlError::XmlError(
        message="XML comment injection detected inside LogoutRequest/saml:NameID",
      )
    }
  }
  for iss in root.children_named("Issuer", SAML_NS) {
    if iss.has_direct_comment() {
      raise SamlError::XmlError(
        message="XML comment injection detected inside LogoutRequest/saml:Issuer",
      )
    }
  }
  let all_sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  if all_sigs.length() != 1 {
    raise SamlError::DsigError(
      message="expected exactly 1 ds:Signature in LogoutRequest, found \{all_sigs.length()}",
    )
  }
  let direct_sigs = root.children_named("Signature", @xmldsig.DSIG_NS)
  if direct_sigs.length() != 1 {
    raise SamlError::DsigError(
      message="ds:Signature must be a direct child of samlp:LogoutRequest",
    )
  }
  let verified = @xmldsig.verify_signature(
    doc,
    direct_sigs[0],
    @xmldsig.VerifyOptions::new(trusted_keys, allow_sha1~),
  ) catch {
    err => raise SamlError::DsigError(message="\{err}")
  }
  if verified.signed_element_id != root.id {
    raise SamlError::DsigError(
      message="LogoutRequest signature does not cover the root LogoutRequest element",
    )
  }
  if verified.reference_uri != "" && verified.reference_uri != "#\{root_id}" {
    raise SamlError::DsigError(
      message="LogoutRequest signature reference URI '\{verified.reference_uri}' does not match '#\{root_id}'",
    )
  }
  // Verify-then-reparse strictly from cryptographically verified canonical XML bytes
  let req = parse_logout_request(verified.canonicalized_target)
  match expected_issuer {
    Some(exp) if exp != "" && req.issuer != exp =>
      raise SamlError::IssuerMismatch(expected=exp, got=req.issuer)
    _ => ()
  }
  match expected_destination {
    Some(exp) if exp != "" => {
      let got_dest = req.destination.unwrap_or("")
      if got_dest != exp {
        raise SamlError::RecipientMismatch(expected=exp, got=got_dest)
      }
    }
    _ => ()
  }
  if now_unix > 0L {
    match req.not_on_or_after_unix {
      Some(noa) =>
        if now_unix >= noa + clock_skew_secs {
          raise SamlError::AssertionExpired(not_on_or_after=noa, now=now_unix)
        }
      None => ()
    }
  }
  req
}

///|
/// Builds an unsigned OASIS SAML 2.0 `<samlp:LogoutResponse>` XML document.
pub fn build_logout_response(
  id~ : String,
  issue_instant_unix~ : Int64,
  in_response_to~ : String,
  issuer~ : String,
  destination~ : String,
  status_code~ : String = STATUS_SUCCESS,
) -> String {
  let issue_ts = format_saml_timestamp(issue_instant_unix)
  "<samlp:LogoutResponse xmlns:samlp=\"\{SAMLP_NS}\" xmlns:saml=\"\{SAML_NS}\" ID=\"\{xml_escape(id)}\" Version=\"2.0\" IssueInstant=\"\{issue_ts}\" Destination=\"\{xml_escape(destination)}\" InResponseTo=\"\{xml_escape(in_response_to)}\"><saml:Issuer>\{xml_escape(issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"\{xml_escape(status_code)}\"/></samlp:Status></samlp:LogoutResponse>"
}

///|
/// Builds and signs an OASIS SAML 2.0 `<samlp:LogoutResponse>` with an enveloped
/// W3C XML-DSig 1.1 signature.
pub fn build_signed_logout_response(
  id~ : String,
  issue_instant_unix~ : Int64,
  in_response_to~ : String,
  issuer~ : String,
  destination~ : String,
  signing_key~ : @xmldsig.SigningKey,
  status_code~ : String = STATUS_SUCCESS,
  sig_alg~ : @xmldsig.SignatureAlgorithm = RsaSha256,
  cert_b64~ : String = "",
) -> String raise SamlError {
  let raw = build_logout_response(
    id~,
    issue_instant_unix~,
    in_response_to~,
    issuer~,
    destination~,
    status_code~,
  )
  @xmldsig.sign_enveloped(raw, id, signing_key, sig_alg~, cert_b64~) catch {
    err => raise SamlError::DsigError(message="\{err}")
  }
}

///|
/// Parses an OASIS SAML 2.0 `<samlp:LogoutResponse>` XML document.
pub fn parse_logout_response(
  xml_str : String,
) -> LogoutResponse raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let root = doc.root
  if root.local_name != "LogoutResponse" || root.namespace_uri != SAMLP_NS {
    raise SamlError::MissingField(field="samlp:LogoutResponse root")
  }
  let id = match root.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="LogoutResponse/@ID")
  }
  let version = root.get_attr("Version").unwrap_or("2.0")
  let issue_instant_raw = match root.get_attr("IssueInstant") {
    Some(v) => v
    None => raise SamlError::MissingField(field="LogoutResponse/@IssueInstant")
  }
  let issue_instant_unix = parse_saml_timestamp(issue_instant_raw)
  let issuers = root.children_named("Issuer", SAML_NS)
  if issuers.length() == 0 {
    raise SamlError::MissingField(field="LogoutResponse/saml:Issuer")
  }
  let issuer = issuers[0].text_content().trim().to_owned()
  let statuses = root.children_named("Status", SAMLP_NS)
  if statuses.length() == 0 {
    raise SamlError::MissingField(field="LogoutResponse/samlp:Status")
  }
  let codes = statuses[0].children_named("StatusCode", SAMLP_NS)
  if codes.length() == 0 {
    raise SamlError::MissingField(field="LogoutResponse/samlp:StatusCode")
  }
  let status_code = match codes[0].get_attr("Value") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="StatusCode/@Value")
  }
  {
    id,
    version,
    issue_instant_unix,
    issuer,
    destination: root.get_attr("Destination"),
    in_response_to: root.get_attr("InResponseTo"),
    status_code,
  }
}

///|
/// Cryptographically verifies an enveloped-signed `<samlp:LogoutResponse>` against
/// `trusted_keys`, checking duplicate IDs, verify-then-reparse isolation, status code,
/// issuer, destination, and `InResponseTo`.
pub fn verify_logout_response(
  xml_str : String,
  trusted_keys : Array[@xmldsig.VerifyingKey],
  expected_issuer? : String,
  expected_destination? : String,
  expected_in_response_to? : String,
  require_success~ : Bool = true,
  allow_sha1~ : Bool = false,
) -> LogoutResponse raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let dup_ids = doc.find_duplicate_ids()
  if dup_ids.length() > 0 {
    raise SamlError::DsigError(
      message="duplicate XML ID detected in LogoutResponse: \{dup_ids[0].0}",
    )
  }
  let root = doc.root
  if root.local_name != "LogoutResponse" || root.namespace_uri != SAMLP_NS {
    raise SamlError::MissingField(field="samlp:LogoutResponse root")
  }
  let root_id = match root.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="LogoutResponse/@ID")
  }
  let all_sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  if all_sigs.length() != 1 {
    raise SamlError::DsigError(
      message="expected exactly 1 ds:Signature in LogoutResponse, found \{all_sigs.length()}",
    )
  }
  let direct_sigs = root.children_named("Signature", @xmldsig.DSIG_NS)
  if direct_sigs.length() != 1 {
    raise SamlError::DsigError(
      message="ds:Signature must be a direct child of samlp:LogoutResponse",
    )
  }
  let verified = @xmldsig.verify_signature(
    doc,
    direct_sigs[0],
    @xmldsig.VerifyOptions::new(trusted_keys, allow_sha1~),
  ) catch {
    err => raise SamlError::DsigError(message="\{err}")
  }
  if verified.signed_element_id != root.id {
    raise SamlError::DsigError(
      message="LogoutResponse signature does not cover the root LogoutResponse element",
    )
  }
  if verified.reference_uri != "" && verified.reference_uri != "#\{root_id}" {
    raise SamlError::DsigError(
      message="LogoutResponse signature reference URI '\{verified.reference_uri}' does not match '#\{root_id}'",
    )
  }
  let resp = parse_logout_response(verified.canonicalized_target)
  if require_success && resp.status_code != STATUS_SUCCESS {
    raise SamlError::StatusNotSuccess(status_code=resp.status_code)
  }
  match expected_issuer {
    Some(exp) if exp != "" && resp.issuer != exp =>
      raise SamlError::IssuerMismatch(expected=exp, got=resp.issuer)
    _ => ()
  }
  match expected_destination {
    Some(exp) if exp != "" => {
      let got_dest = resp.destination.unwrap_or("")
      if got_dest != exp {
        raise SamlError::RecipientMismatch(expected=exp, got=got_dest)
      }
    }
    _ => ()
  }
  match expected_in_response_to {
    Some(exp) if exp != "" => {
      let got_irt = resp.in_response_to.unwrap_or("")
      if got_irt != exp {
        raise SamlError::InResponseToMismatch(expected=exp, got=got_irt)
      }
    }
    _ => ()
  }
  resp
}
