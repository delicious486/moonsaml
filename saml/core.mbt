// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
/// Parsed OASIS SAML 2.0 `<samlp:AuthnRequest>`.
#derive(Eq, Debug, ToJson)
pub(all) struct AuthnRequest {
  id : String
  version : String
  issue_instant_unix : Int64
  issuer : String
  destination : String?
  acs_url : String?
  protocol_binding : String?
  name_id_format : String?
  force_authn : Bool
}

///|
/// Builds an OASIS SAML 2.0 `<samlp:AuthnRequest>` XML string.
pub fn build_authn_request(
  id~ : String,
  issue_instant_unix~ : Int64,
  issuer~ : String,
  destination~ : String,
  acs_url~ : String,
  protocol_binding~ : String = BINDING_HTTP_POST,
  name_id_format~ : String = NAMEID_EMAIL,
  force_authn~ : Bool = false,
) -> String {
  let instant = format_saml_timestamp(issue_instant_unix)
  let force_attr = if force_authn { " ForceAuthn=\"true\"" } else { "" }
  "<samlp:AuthnRequest xmlns:samlp=\"\{SAMLP_NS}\" xmlns:saml=\"\{SAML_NS}\" ID=\"\{xml_escape(id)}\" Version=\"2.0\" IssueInstant=\"\{instant}\" Destination=\"\{xml_escape(destination)}\" ProtocolBinding=\"\{xml_escape(protocol_binding)}\" AssertionConsumerServiceURL=\"\{xml_escape(acs_url)}\"\{force_attr}><saml:Issuer>\{xml_escape(issuer)}</saml:Issuer><samlp:NameIDPolicy Format=\"\{xml_escape(name_id_format)}\" AllowCreate=\"true\"/></samlp:AuthnRequest>"
}

///|
/// Parses an OASIS SAML 2.0 `<samlp:AuthnRequest>` XML string.
pub fn parse_authn_request(xml_str : String) -> AuthnRequest raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let root = doc.root
  if root.local_name != "AuthnRequest" || root.namespace_uri != SAMLP_NS {
    raise SamlError::MissingField(field="samlp:AuthnRequest root")
  }
  let id = match root.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="AuthnRequest/@ID")
  }
  let version = root.get_attr("Version").unwrap_or("2.0")
  let issue_instant_raw = match root.get_attr("IssueInstant") {
    Some(v) => v
    None => raise SamlError::MissingField(field="AuthnRequest/@IssueInstant")
  }
  let issue_instant_unix = parse_saml_timestamp(issue_instant_raw)
  let issuers = root.children_named("Issuer", SAML_NS)
  let issuer = if issuers.length() > 0 {
    issuers[0].text_content().trim().to_owned()
  } else {
    raise SamlError::MissingField(field="AuthnRequest/saml:Issuer")
  }
  let policies = root.children_named("NameIDPolicy", SAMLP_NS)
  let name_id_format = if policies.length() > 0 {
    policies[0].get_attr("Format")
  } else {
    None
  }
  let force_authn = root.get_attr("ForceAuthn").unwrap_or("false") == "true"
  {
    id,
    version,
    issue_instant_unix,
    issuer,
    destination: root.get_attr("Destination"),
    acs_url: root.get_attr("AssertionConsumerServiceURL"),
    protocol_binding: root.get_attr("ProtocolBinding"),
    name_id_format,
    force_authn,
  }
}

///|
/// Builds and signs an OASIS SAML 2.0 `<samlp:AuthnRequest>` with an enveloped
/// W3C XML-DSig 1.1 signature (for HTTP-POST signed AuthnRequests).
pub fn build_signed_authn_request(
  id~ : String,
  issue_instant_unix~ : Int64,
  issuer~ : String,
  destination~ : String,
  acs_url~ : String,
  signing_key~ : @xmldsig.SigningKey,
  protocol_binding~ : String = BINDING_HTTP_POST,
  name_id_format~ : String = NAMEID_EMAIL,
  force_authn~ : Bool = false,
  sig_alg~ : @xmldsig.SignatureAlgorithm = RsaSha256,
  cert_b64~ : String = "",
) -> String raise SamlError {
  let raw = build_authn_request(
    id~,
    issue_instant_unix~,
    issuer~,
    destination~,
    acs_url~,
    protocol_binding~,
    name_id_format~,
    force_authn~,
  )
  @xmldsig.sign_enveloped(raw, id, signing_key, sig_alg~, cert_b64~) catch {
    err => raise SamlError::DsigError(message="\{err}")
  }
}

///|
/// Cryptographically verifies an enveloped-signed `<samlp:AuthnRequest>` against
/// `trusted_keys` (e.g., extracted from SP Metadata), enforcing duplicate-ID rejection
/// and verify-then-reparse isolation from the verified canonical XML bytes.
pub fn verify_signed_authn_request(
  xml_str : String,
  trusted_keys : Array[@xmldsig.VerifyingKey],
  expected_issuer? : String,
  expected_destination? : String,
  allow_sha1~ : Bool = false,
) -> AuthnRequest raise SamlError {
  let doc = @xml.parse(xml_str) catch {
    err => raise SamlError::XmlError(message="\{err}")
  }
  let dup_ids = doc.find_duplicate_ids()
  if dup_ids.length() > 0 {
    raise SamlError::DsigError(
      message="duplicate XML ID detected in AuthnRequest: \{dup_ids[0].0}",
    )
  }
  let root = doc.root
  if root.local_name != "AuthnRequest" || root.namespace_uri != SAMLP_NS {
    raise SamlError::MissingField(field="samlp:AuthnRequest root")
  }
  let root_id = match root.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="AuthnRequest/@ID")
  }
  let all_sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  if all_sigs.length() != 1 {
    raise SamlError::DsigError(
      message="expected exactly 1 ds:Signature in AuthnRequest, found \{all_sigs.length()}",
    )
  }
  let direct_sigs = root.children_named("Signature", @xmldsig.DSIG_NS)
  if direct_sigs.length() != 1 {
    raise SamlError::DsigError(
      message="ds:Signature must be a direct child of samlp:AuthnRequest",
    )
  }
  let sig_el = direct_sigs[0]
  let verified = @xmldsig.verify_signature(
    doc,
    sig_el,
    @xmldsig.VerifyOptions::new(trusted_keys, allow_sha1~),
  ) catch {
    err => raise SamlError::DsigError(message="\{err}")
  }
  if verified.signed_element_id != root.id {
    raise SamlError::DsigError(
      message="AuthnRequest signature does not cover the root AuthnRequest element",
    )
  }
  if verified.reference_uri != "" && verified.reference_uri != "#\{root_id}" {
    raise SamlError::DsigError(
      message="AuthnRequest signature reference URI '\{verified.reference_uri}' does not match '#\{root_id}'",
    )
  }
  // Verify-then-reparse strictly from cryptographically verified canonical XML bytes
  let req = parse_authn_request(verified.canonicalized_target)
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
  req
}

///|
/// Pure Sans-IO validation policy for `verify_saml_response`.
pub(all) struct ValidationPolicy {
  trusted_keys : Array[@xmldsig.VerifyingKey]
  expected_audience : String
  expected_issuer : String?
  expected_recipient : String?
  expected_in_response_to : String?
  now_unix : Int64
  clock_skew_secs : Int64
  require_response_signed : Bool
  allow_sha1 : Bool
  seen_assertion_ids : Array[String]
}

///|
/// Constructs a strict default `ValidationPolicy` (60s clock skew, SHA-1 disabled).
pub fn ValidationPolicy::new(
  trusted_keys~ : Array[@xmldsig.VerifyingKey],
  expected_audience~ : String,
  now_unix~ : Int64,
  expected_issuer? : String,
  expected_recipient? : String,
  expected_in_response_to? : String,
  clock_skew_secs~ : Int64 = 60L,
  require_response_signed~ : Bool = false,
  allow_sha1~ : Bool = false,
  seen_assertion_ids~ : Array[String] = [],
) -> ValidationPolicy {
  {
    trusted_keys,
    expected_audience,
    expected_issuer,
    expected_recipient,
    expected_in_response_to,
    now_unix,
    clock_skew_secs,
    require_response_signed,
    allow_sha1,
    seen_assertion_ids,
  }
}

///|
/// Verified identity assertion extracted strictly from a cryptographically
/// verified and Anti-XSW isolated SAML 2.0 Response.
#derive(Eq, Debug, ToJson)
pub(all) struct VerifiedAssertion {
  response_id : String
  assertion_id : String
  in_response_to : String?
  issuer : String
  name_id : String
  name_id_format : String?
  session_index : String?
  authn_context : String?
  audiences : Array[String]
  attributes : Map[String, Array[String]]
  not_before_unix : Int64?
  not_on_or_after_unix : Int64?
  response_signed : Bool
  assertion_signed : Bool
  audit : @security.AuditReport
}

///|
/// Verifies an OASIS SAML 2.0 `<samlp:Response>` end-to-end:
/// 1. Runs Anti-XSW 1–8 structural + XML-DSig verification (`@security.verify_saml_response_tree`);
/// 2. Extracts all claims strictly from the re-parsed canonical verified tree;
/// 3. Enforces Status, Issuer, AudienceRestriction, Recipient, InResponseTo,
///    NotBefore/NotOnOrAfter with clock skew, and AssertionID replay checks.
pub fn verify_saml_response(
  xml_str : String,
  policy : ValidationPolicy,
) -> VerifiedAssertion raise SamlError {
  let tree = @security.verify_saml_response_tree(
    xml_str,
    policy.trusted_keys,
    allow_sha1=policy.allow_sha1,
    require_response_signed=policy.require_response_signed,
  ) catch {
    @security.SecurityError::VerificationRejected(report~) =>
      raise SamlError::SecurityRejected(report~)
  }

  let resp = tree.response_element()
  let assertion = tree.assertion_element()

  let response_id = match resp.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="Response/@ID")
  }
  let assertion_id = match assertion.get_attr("ID") {
    Some(v) if v != "" => v
    _ => raise SamlError::MissingField(field="Assertion/@ID")
  }

  // Anti-replay check on AssertionID
  for seen in policy.seen_assertion_ids {
    if seen == assertion_id {
      raise SamlError::ReplayDetected(assertion_id~)
    }
  }

  // Response Status check
  let statuses = resp.children_named("Status", SAMLP_NS)
  if statuses.length() != 1 {
    raise SamlError::MissingField(field="Response/samlp:Status")
  }
  let status_codes = statuses[0].children_named("StatusCode", SAMLP_NS)
  if status_codes.length() == 0 {
    raise SamlError::MissingField(field="Status/samlp:StatusCode")
  }
  let status_val = status_codes[0].get_attr("Value").unwrap_or("")
  if status_val != STATUS_SUCCESS {
    raise SamlError::StatusNotSuccess(status_code=status_val)
  }

  // Issuer check (Assertion Issuer mandatory; if Response Issuer also present, must match expected)
  let a_issuers = assertion.children_named("Issuer", SAML_NS)
  let issuer = if a_issuers.length() == 1 {
    a_issuers[0].text_content().trim().to_owned()
  } else {
    raise SamlError::MissingField(field="Assertion/saml:Issuer")
  }
  match policy.expected_issuer {
    Some(exp) => {
      if issuer != exp {
        raise SamlError::IssuerMismatch(expected=exp, got=issuer)
      }
      let r_issuers = resp.children_named("Issuer", SAML_NS)
      if r_issuers.length() > 0 {
        let ri = r_issuers[0].text_content().trim().to_owned()
        if ri != exp {
          raise SamlError::IssuerMismatch(expected=exp, got=ri)
        }
      }
    }
    None => ()
  }

  // Subject -> NameID + SubjectConfirmationData
  let subjects = assertion.children_named("Subject", SAML_NS)
  if subjects.length() != 1 {
    raise SamlError::MissingField(field="Assertion/saml:Subject")
  }
  let subject = subjects[0]
  let name_ids = subject.children_named("NameID", SAML_NS)
  if name_ids.length() != 1 {
    raise SamlError::MissingField(field="Subject/saml:NameID")
  }
  let name_id = name_ids[0].text_content()
  let name_id_format = name_ids[0].get_attr("Format")

  let mut subj_recipient : String? = None
  let mut subj_in_response_to : String? = None
  let mut subj_not_on_or_after : Int64? = None
  let confs = subject.children_named("SubjectConfirmation", SAML_NS)
  for c in confs {
    let datas = c.children_named("SubjectConfirmationData", SAML_NS)
    if datas.length() > 0 {
      let d = datas[0]
      subj_recipient = d.get_attr("Recipient")
      subj_in_response_to = d.get_attr("InResponseTo")
      match d.get_attr("NotOnOrAfter") {
        Some(ts) => subj_not_on_or_after = Some(parse_saml_timestamp(ts))
        None => ()
      }
      break
    }
  }

  // InResponseTo check
  let resp_in_response_to = resp.get_attr("InResponseTo")
  let effective_irt = match subj_in_response_to {
    Some(v) => Some(v)
    None => resp_in_response_to
  }
  match policy.expected_in_response_to {
    Some(exp_irt) => {
      match effective_irt {
        Some(got) if got == exp_irt => ()
        Some(got) =>
          raise SamlError::InResponseToMismatch(expected=exp_irt, got~)
        None => raise SamlError::InResponseToMismatch(expected=exp_irt, got="")
      }
      match resp_in_response_to {
        Some(got) if got != exp_irt =>
          raise SamlError::InResponseToMismatch(expected=exp_irt, got~)
        _ => ()
      }
    }
    None => ()
  }

  // Recipient / Destination check
  match policy.expected_recipient {
    Some(exp_rec) => {
      let got_rec = match subj_recipient {
        Some(r) => r
        None => resp.get_attr("Destination").unwrap_or("")
      }
      if got_rec != exp_rec {
        raise SamlError::RecipientMismatch(expected=exp_rec, got=got_rec)
      }
    }
    None => ()
  }

  // SubjectConfirmationData NotOnOrAfter check
  match subj_not_on_or_after {
    Some(noa) =>
      if policy.now_unix >= noa + policy.clock_skew_secs {
        raise SamlError::AssertionExpired(
          not_on_or_after=noa,
          now=policy.now_unix,
        )
      }
    None => ()
  }

  // Conditions: NotBefore, NotOnOrAfter, AudienceRestriction
  let mut cond_not_before : Int64? = None
  let mut cond_not_on_or_after : Int64? = None
  let audiences : Array[String] = []
  let conds = assertion.children_named("Conditions", SAML_NS)
  if conds.length() > 0 {
    let cond = conds[0]
    match cond.get_attr("NotBefore") {
      Some(ts) => {
        let nb = parse_saml_timestamp(ts)
        cond_not_before = Some(nb)
        if policy.now_unix + policy.clock_skew_secs < nb {
          raise SamlError::AssertionNotYetValid(
            not_before=nb,
            now=policy.now_unix,
          )
        }
      }
      None => ()
    }
    match cond.get_attr("NotOnOrAfter") {
      Some(ts) => {
        let noa = parse_saml_timestamp(ts)
        cond_not_on_or_after = Some(noa)
        if policy.now_unix >= noa + policy.clock_skew_secs {
          raise SamlError::AssertionExpired(
            not_on_or_after=noa,
            now=policy.now_unix,
          )
        }
      }
      None => ()
    }
    let aud_rests = cond.children_named("AudienceRestriction", SAML_NS)
    for ar in aud_rests {
      let auds = ar.children_named("Audience", SAML_NS)
      for a in auds {
        audiences.push(a.text_content().trim().to_owned())
      }
    }
  }

  // Mandatory Audience match
  if policy.expected_audience != "" {
    let mut matched = false
    for a in audiences {
      if a == policy.expected_audience {
        matched = true
        break
      }
    }
    if !matched {
      raise SamlError::AudienceMismatch(
        expected=policy.expected_audience,
        got=audiences,
      )
    }
  }

  // AuthnStatement
  let mut session_index : String? = None
  let mut authn_context : String? = None
  let authn_stmts = assertion.children_named("AuthnStatement", SAML_NS)
  if authn_stmts.length() > 0 {
    session_index = authn_stmts[0].get_attr("SessionIndex")
    let ctxs = authn_stmts[0].children_named("AuthnContext", SAML_NS)
    if ctxs.length() > 0 {
      let refs = ctxs[0].children_named("AuthnContextClassRef", SAML_NS)
      if refs.length() > 0 {
        authn_context = Some(refs[0].text_content().trim().to_owned())
      }
    }
  }

  // AttributeStatement (multi-valued attributes preserved)
  let attributes : Map[String, Array[String]] = Map([])
  let attr_stmts = assertion.children_named("AttributeStatement", SAML_NS)
  for stmt in attr_stmts {
    let attrs = stmt.children_named("Attribute", SAML_NS)
    for a in attrs {
      let aname = match a.get_attr("Name") {
        Some(n) if n != "" => n
        _ => continue
      }
      let vals = a.children_named("AttributeValue", SAML_NS)
      let bucket = match attributes.get(aname) {
        Some(arr) => arr
        None => {
          let arr : Array[String] = []
          attributes[aname] = arr
          arr
        }
      }
      for v in vals {
        bucket.push(v.text_content())
      }
    }
  }

  let effective_noa = match cond_not_on_or_after {
    Some(v) => Some(v)
    None => subj_not_on_or_after
  }

  {
    response_id,
    assertion_id,
    in_response_to: effective_irt,
    issuer,
    name_id,
    name_id_format,
    session_index,
    authn_context,
    audiences,
    attributes,
    not_before_unix: cond_not_before,
    not_on_or_after_unix: effective_noa,
    response_signed: tree.is_response_signed(),
    assertion_signed: tree.is_assertion_signed(),
    audit: tree.audit_report(),
  }
}

///|
/// Builds and signs a complete OASIS SAML 2.0 `<samlp:Response>` containing a
/// single `<saml:Assertion>` (supports signing the Assertion, the Response, or both).
pub fn build_signed_saml_response(
  response_id~ : String,
  assertion_id~ : String,
  in_response_to~ : String,
  issuer~ : String,
  destination~ : String,
  audience~ : String,
  name_id~ : String,
  issue_instant_unix~ : Int64,
  not_before_unix~ : Int64,
  not_on_or_after_unix~ : Int64,
  signing_key~ : @xmldsig.SigningKey,
  attributes~ : Array[(String, Array[String])] = [],
  sig_alg~ : @xmldsig.SignatureAlgorithm = RsaSha256,
  cert_b64~ : String = "",
  sign_assertion~ : Bool = true,
  sign_response~ : Bool = false,
) -> String raise SamlError {
  let issue_ts = format_saml_timestamp(issue_instant_unix)
  let nb_ts = format_saml_timestamp(not_before_unix)
  let noa_ts = format_saml_timestamp(not_on_or_after_unix)

  let attr_sb = StringBuilder()
  if attributes.length() > 0 {
    attr_sb.write_string("<saml:AttributeStatement>")
    for pair in attributes {
      let (k, vals) = pair
      attr_sb.write_string("<saml:Attribute Name=\"\{xml_escape(k)}\">")
      for v in vals {
        attr_sb.write_string(
          "<saml:AttributeValue>\{xml_escape(v)}</saml:AttributeValue>",
        )
      }
      attr_sb.write_string("</saml:Attribute>")
    }
    attr_sb.write_string("</saml:AttributeStatement>")
  }

  let assertion_raw = "<saml:Assertion xmlns:saml=\"\{SAML_NS}\" ID=\"\{xml_escape(assertion_id)}\" Version=\"2.0\" IssueInstant=\"\{issue_ts}\"><saml:Issuer>\{xml_escape(issuer)}</saml:Issuer><saml:Subject><saml:NameID Format=\"\{NAMEID_EMAIL}\">\{xml_escape(name_id)}</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"\{xml_escape(in_response_to)}\" NotOnOrAfter=\"\{noa_ts}\" Recipient=\"\{xml_escape(destination)}\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"\{nb_ts}\" NotOnOrAfter=\"\{noa_ts}\"><saml:AudienceRestriction><saml:Audience>\{xml_escape(audience)}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant=\"\{issue_ts}\" SessionIndex=\"\{xml_escape(assertion_id)}\"><saml:AuthnContext><saml:AuthnContextClassRef>\{AUTHN_CTX_PASSWORD_PROTECTED}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>\{attr_sb.to_string()}</saml:Assertion>"

  let assertion_xml = if sign_assertion {
    @xmldsig.sign_enveloped(
      assertion_raw,
      assertion_id,
      signing_key,
      sig_alg~,
      cert_b64~,
    ) catch {
      err => raise SamlError::DsigError(message="\{err}")
    }
  } else {
    assertion_raw
  }

  let resp_raw = "<samlp:Response xmlns:samlp=\"\{SAMLP_NS}\" xmlns:saml=\"\{SAML_NS}\" ID=\"\{xml_escape(response_id)}\" Version=\"2.0\" IssueInstant=\"\{issue_ts}\" Destination=\"\{xml_escape(destination)}\" InResponseTo=\"\{xml_escape(in_response_to)}\"><saml:Issuer>\{xml_escape(issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"\{STATUS_SUCCESS}\"/></samlp:Status>\{assertion_xml}</samlp:Response>"

  if sign_response {
    @xmldsig.sign_enveloped(
      resp_raw,
      response_id,
      signing_key,
      sig_alg~,
      cert_b64~,
    ) catch {
      err => raise SamlError::DsigError(message="\{err}")
    }
  } else {
    resp_raw
  }
}
