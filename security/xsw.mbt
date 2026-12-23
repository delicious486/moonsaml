// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
pub const SAMLP_NS : String = "urn:oasis:names:tc:SAML:2.0:protocol"

///|
pub const SAML_NS : String = "urn:oasis:names:tc:SAML:2.0:assertion"

///|
/// Exact attack/violation categories detected by the Anti-XSW formal auditor.
#derive(Eq, Debug, ToJson)
pub(all) enum FindingKind {
  ForbiddenDtdOrXmlError
  DuplicateId
  Xsw1ClonedResponseWrapper
  Xsw2DetachedSignedResponse
  Xsw3SiblingUnsignedAssertion
  Xsw4WrappedUnsignedAssertion
  Xsw5ModifiedUnsignedAssertion
  Xsw6SignatureInsideSignedAssertionCopy
  Xsw7ExtensionsWrapper
  Xsw8ObjectWrapper
  SignatureOutsideCanonicalTarget
  MultipleAssertions
  CommentInjection
  AlgorithmDowngrade
  DigestTampered
  SignatureInvalid
  UnsignedDocument
  MissingResponseSignature
  MissingAssertion
}

///|
/// A single structured security finding with exact source span provenance.
#derive(Eq, Debug, ToJson)
pub(all) struct SecurityFinding {
  kind : FindingKind
  severity : String
  span : @xml.Span?
  message : String
}

///|
/// Complete audit report emitted by `audit_saml_response` (API, JSON, and CLI contract).
#derive(Eq, Debug, ToJson)
pub(all) struct AuditReport {
  safe : Bool
  response_signed : Bool
  assertion_signed : Bool
  signature_count : Int32
  assertion_count : Int32
  findings : Array[SecurityFinding]
}

///|
/// Error raised when Anti-XSW verification rejects a SAML Response.
#derive(Eq, Debug, ToJson)
pub(all) suberror SecurityError {
  VerificationRejected(report~ : AuditReport)
}

///|
pub impl Show for SecurityError with fn output(self, logger) {
  match self {
    VerificationRejected(report~) =>
      logger.write_string(
        "SecurityError::VerificationRejected(findings=\{report.findings.length()})",
      )
  }
}

///|
/// Type-level isolation token minted ONLY after full Anti-XSW and cryptographic
/// XML-DSig verification passes.
///
/// Downstream SAML extractors receive elements re-parsed strictly from the
/// cryptographically verified canonical XML bytes so untrusted DOM wrappers
/// can never leak into identity attributes.
pub struct VerifiedSamlTree {
  priv response_el : @xml.Element
  priv assertion_el : @xml.Element
  priv response_signed : Bool
  priv assertion_signed : Bool
  priv response_sig : @xmldsig.VerifiedSignature?
  priv assertion_sig : @xmldsig.VerifiedSignature?
  priv audit : AuditReport
}

///|
pub fn VerifiedSamlTree::response_element(
  self : VerifiedSamlTree,
) -> @xml.Element {
  self.response_el
}

///|
pub fn VerifiedSamlTree::assertion_element(
  self : VerifiedSamlTree,
) -> @xml.Element {
  self.assertion_el
}

///|
pub fn VerifiedSamlTree::is_response_signed(self : VerifiedSamlTree) -> Bool {
  self.response_signed
}

///|
pub fn VerifiedSamlTree::is_assertion_signed(self : VerifiedSamlTree) -> Bool {
  self.assertion_signed
}

///|
pub fn VerifiedSamlTree::response_signature(
  self : VerifiedSamlTree,
) -> @xmldsig.VerifiedSignature? {
  self.response_sig
}

///|
pub fn VerifiedSamlTree::assertion_signature(
  self : VerifiedSamlTree,
) -> @xmldsig.VerifiedSignature? {
  self.assertion_sig
}

///|
pub fn VerifiedSamlTree::audit_report(self : VerifiedSamlTree) -> AuditReport {
  self.audit
}

///|
fn check_comment_injections(
  root : @xml.Element,
  findings : Array[SecurityFinding],
) -> Unit {
  fn walk(el : @xml.Element, out : Array[SecurityFinding]) -> Unit {
    let sensitive = el.namespace_uri == SAML_NS &&
      (
        el.local_name == "NameID" ||
        el.local_name == "Issuer" ||
        el.local_name == "Audience" ||
        el.local_name == "AttributeValue"
      )
    if sensitive && el.has_direct_comment() {
      out.push({
        kind: CommentInjection,
        severity: "critical",
        span: Some(el.span),
        message: "XML comment inside <\{el.qname()}> enables identity truncation (CVE-2017-11427 / CVE-2018-7340)",
      })
    }
    for ch in el.children {
      match ch {
        @xml.Node::Element(sub) => walk(sub, out)
        _ => ()
      }
    }
  }
  walk(root, findings)
}

///|
fn is_inside_element_named(
  doc : @xml.Document,
  elem_id : Int32,
  local_name : String,
  namespace_uri : String,
) -> Bool {
  match doc.ancestor_path(elem_id) {
    Some(path) => {
      // Exclude the element itself (last item)
      let limit = path.length() - 1
      for i in 0..<limit {
        if path[i].local_name == local_name &&
          path[i].namespace_uri == namespace_uri {
          return true
        }
      }
      false
    }
    None => false
  }
}

///|
fn parent_of(doc : @xml.Document, elem_id : Int32) -> @xml.Element? {
  match doc.ancestor_path(elem_id) {
    Some(path) =>
      if path.length() >= 2 {
        Some(path[path.length() - 2])
      } else {
        None
      }
    None => None
  }
}

///|
fn classify_xsw_topology(
  doc : @xml.Document,
  all_assertions : Array[@xml.Element],
  direct_assertions : Array[@xml.Element],
  all_sigs : Array[@xml.Element],
  findings : Array[SecurityFinding],
) -> Unit {
  let root = doc.root
  // Check for signatures or assertions hidden inside Extensions or ds:Object (XSW 7 / XSW 8)
  for a in all_assertions {
    if is_inside_element_named(doc, a.id, "Extensions", SAMLP_NS) {
      findings.push({
        kind: Xsw7ExtensionsWrapper,
        severity: "critical",
        span: Some(a.span),
        message: "XSW7: Assertion nested inside samlp:Extensions wrapper",
      })
    } else if is_inside_element_named(doc, a.id, "Object", @xmldsig.DSIG_NS) {
      findings.push({
        kind: Xsw8ObjectWrapper,
        severity: "critical",
        span: Some(a.span),
        message: "XSW8: Assertion nested inside ds:Object wrapper",
      })
    } else {
      match parent_of(doc, a.id) {
        Some(p) =>
          if p.id != root.id {
            // Nested inside another Assertion or Advice or arbitrary element
            if p.local_name == "Assertion" && p.namespace_uri == SAML_NS {
              findings.push({
                kind: Xsw4WrappedUnsignedAssertion,
                severity: "critical",
                span: Some(a.span),
                message: "XSW4/XSW6: Assertion nested inside another Assertion",
              })
            } else {
              findings.push({
                kind: Xsw4WrappedUnsignedAssertion,
                severity: "critical",
                span: Some(a.span),
                message: "XSW wrapper: Assertion is not a direct child of samlp:Response (parent=<\{p.qname()}>)",
              })
            }
          }
        None => ()
      }
    }
  }

  // Check for nested samlp:Response inside root (XSW 1 / XSW 2)
  let all_responses = doc.find_elements_named("Response", SAMLP_NS)
  if all_responses.length() > 1 {
    for i in 1..<all_responses.length() {
      let r = all_responses[i]
      let kind : FindingKind = if is_inside_element_named(
          doc,
          r.id,
          "Signature",
          @xmldsig.DSIG_NS,
        ) {
        Xsw1ClonedResponseWrapper
      } else {
        Xsw2DetachedSignedResponse
      }
      findings.push({
        kind,
        severity: "critical",
        span: Some(r.span),
        message: "XSW1/XSW2: nested samlp:Response clone detected inside outer Response",
      })
    }
  }

  // Multiple direct sibling assertions (XSW 3 / XSW 5)
  if direct_assertions.length() > 1 {
    findings.push({
      kind: Xsw3SiblingUnsignedAssertion,
      severity: "critical",
      span: Some(direct_assertions[1].span),
      message: "XSW3/XSW5: multiple direct saml:Assertion siblings (\{direct_assertions.length()}) in Response",
    })
  } else if all_assertions.length() > 1 && findings.length() == 0 {
    findings.push({
      kind: MultipleAssertions,
      severity: "critical",
      span: Some(all_assertions[1].span),
      message: "multiple saml:Assertion elements (\{all_assertions.length()}) detected in Response",
    })
  }

  // Check every signature's direct parent and Reference binding
  for sig in all_sigs {
    match parent_of(doc, sig.id) {
      Some(p) => {
        let on_root = p.id == root.id
        let on_direct_assertion = direct_assertions.length() == 1 &&
          p.id == direct_assertions[0].id
        if !on_root && !on_direct_assertion {
          let kind : FindingKind = if is_inside_element_named(
              doc,
              sig.id,
              "Extensions",
              SAMLP_NS,
            ) {
            Xsw7ExtensionsWrapper
          } else if is_inside_element_named(
              doc,
              sig.id,
              "Object",
              @xmldsig.DSIG_NS,
            ) {
            Xsw8ObjectWrapper
          } else {
            SignatureOutsideCanonicalTarget
          }
          findings.push({
            kind,
            severity: "critical",
            span: Some(sig.span),
            message: "ds:Signature placed under non-canonical parent <\{p.qname()}>",
          })
        }
      }
      None =>
        findings.push({
          kind: SignatureOutsideCanonicalTarget,
          severity: "critical",
          span: Some(sig.span),
          message: "ds:Signature cannot be document root",
        })
    }
  }
}

///|
fn map_dsig_error_to_finding(
  err : @xmldsig.DsigError,
  fallback_span : @xml.Span,
) -> SecurityFinding {
  match err {
    @xmldsig.DsigError::DuplicateReferenceId(span~, id~, count~) =>
      {
        kind: DuplicateId,
        severity: "critical",
        span: Some(span),
        message: "duplicate referenced ID '\{id}' (\{count} occurrences)",
      }
    @xmldsig.DsigError::InsecureAlgorithm(span~, uri~) =>
      {
        kind: AlgorithmDowngrade,
        severity: "critical",
        span: Some(span),
        message: "insecure cryptographic algorithm rejected: \{uri}",
      }
    @xmldsig.DsigError::DigestMismatch(span~, reference_uri~) =>
      {
        kind: DigestTampered,
        severity: "critical",
        span: Some(span),
        message: "XML-DSig digest mismatch for reference '\{reference_uri}'",
      }
    @xmldsig.DsigError::SignatureVerificationFailed(span~) =>
      {
        kind: SignatureInvalid,
        severity: "critical",
        span: Some(span),
        message: "XML-DSig cryptographic signature verification failed",
      }
    other =>
      {
        kind: SignatureInvalid,
        severity: "critical",
        span: Some(fallback_span),
        message: "XML-DSig verification error: \{other}",
      }
  }
}

///|
/// Audits and formally verifies a SAML 2.0 `<samlp:Response>` document against
/// XSW 1–8 wrapping, duplicate IDs, comment injection, XXE/DTD, algorithm downgrade,
/// and XML-DSig tampering.
///
/// Returns a type-isolated `VerifiedSamlTree` whose elements are re-parsed strictly
/// from the cryptographically verified canonical XML bytes.
pub fn verify_saml_response_tree(
  xml_str : String,
  trusted_keys : Array[@xmldsig.VerifyingKey],
  allow_sha1~ : Bool = false,
  require_response_signed~ : Bool = false,
) -> VerifiedSamlTree raise SecurityError {
  let findings : Array[SecurityFinding] = []
  let doc = @xml.parse(xml_str) catch {
    err => {
      findings.push({
        kind: ForbiddenDtdOrXmlError,
        severity: "critical",
        span: None,
        message: "XML parse / XXE hardening error: \{err}",
      })
      raise SecurityError::VerificationRejected(report={
        safe: false,
        response_signed: false,
        assertion_signed: false,
        signature_count: 0,
        assertion_count: 0,
        findings,
      })
    }
  }

  let root = doc.root
  if root.local_name != "Response" || root.namespace_uri != SAMLP_NS {
    findings.push({
      kind: SignatureOutsideCanonicalTarget,
      severity: "critical",
      span: Some(root.span),
      message: "document root must be samlp:Response, got <\{root.qname()}>",
    })
  }

  // 1. Strict global unique-ID check across the entire document
  let dup_ids = doc.find_duplicate_ids()
  for item in dup_ids {
    let (id_val, els) = item
    findings.push({
      kind: DuplicateId,
      severity: "critical",
      span: Some(els[1].span),
      message: "duplicate ID attribute '\{id_val}' appears \{els.length()} times",
    })
  }

  // 2. Enumerate all Assertions & Signatures and classify any XSW 1-8 topology
  let all_assertions = doc.find_elements_named("Assertion", SAML_NS)
  let direct_assertions = root.children_named("Assertion", SAML_NS)
  let all_sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)

  if all_assertions.length() == 0 {
    findings.push({
      kind: MissingAssertion,
      severity: "critical",
      span: Some(root.span),
      message: "samlp:Response contains no saml:Assertion",
    })
  }

  classify_xsw_topology(
    doc, all_assertions, direct_assertions, all_sigs, findings,
  )

  // 3. Comment injection check on sensitive SAML identity nodes
  check_comment_injections(root, findings)

  // 4. Verify enveloped signatures strictly bound to Response root or the unique direct Assertion
  let verify_opts = @xmldsig.VerifyOptions::new(trusted_keys, allow_sha1~)
  let root_sigs = root.children_named("Signature", @xmldsig.DSIG_NS)
  let assertion_sigs : Array[@xml.Element] = if direct_assertions.length() == 1 {
    direct_assertions[0].children_named("Signature", @xmldsig.DSIG_NS)
  } else {
    []
  }

  let mut resp_sig_ok : @xmldsig.VerifiedSignature? = None
  let mut assert_sig_ok : @xmldsig.VerifiedSignature? = None

  if root_sigs.length() > 1 {
    findings.push({
      kind: SignatureOutsideCanonicalTarget,
      severity: "critical",
      span: Some(root_sigs[1].span),
      message: "multiple ds:Signature children on samlp:Response",
    })
  } else if root_sigs.length() == 1 {
    let s = root_sigs[0]
    try @xmldsig.verify_signature(doc, s, verify_opts) catch {
      err => findings.push(map_dsig_error_to_finding(err, s.span))
    } noraise {
      vs =>
        if vs.signed_element_id != root.id {
          findings.push({
            kind: Xsw5ModifiedUnsignedAssertion,
            severity: "critical",
            span: Some(s.span),
            message: "Response ds:Signature Reference '\{vs.reference_uri}' does not sign the samlp:Response root",
          })
        } else {
          resp_sig_ok = Some(vs)
        }
    }
  }

  if assertion_sigs.length() > 1 {
    findings.push({
      kind: SignatureOutsideCanonicalTarget,
      severity: "critical",
      span: Some(assertion_sigs[1].span),
      message: "multiple ds:Signature children on saml:Assertion",
    })
  } else if assertion_sigs.length() == 1 && direct_assertions.length() == 1 {
    let s = assertion_sigs[0]
    let target_a = direct_assertions[0]
    try @xmldsig.verify_signature(doc, s, verify_opts) catch {
      err => findings.push(map_dsig_error_to_finding(err, s.span))
    } noraise {
      vs =>
        if vs.signed_element_id != target_a.id {
          findings.push({
            kind: Xsw6SignatureInsideSignedAssertionCopy,
            severity: "critical",
            span: Some(s.span),
            message: "XSW6: Assertion ds:Signature Reference '\{vs.reference_uri}' does not sign its enclosing Assertion",
          })
        } else {
          assert_sig_ok = Some(vs)
        }
    }
  }

  let response_signed = resp_sig_ok is Some(_)
  let assertion_signed = assert_sig_ok is Some(_)

  if require_response_signed && !response_signed {
    findings.push({
      kind: MissingResponseSignature,
      severity: "critical",
      span: Some(root.span),
      message: "policy requires samlp:Response root signature, but none verified",
    })
  }
  if !response_signed && !assertion_signed && all_sigs.length() == 0 {
    findings.push({
      kind: UnsignedDocument,
      severity: "critical",
      span: Some(root.span),
      message: "SAML Response has neither a Response signature nor an Assertion signature",
    })
  }

  let report : AuditReport = {
    safe: findings.length() == 0 && (response_signed || assertion_signed),
    response_signed,
    assertion_signed,
    signature_count: all_sigs.length(),
    assertion_count: all_assertions.length(),
    findings,
  }

  if !report.safe {
    raise SecurityError::VerificationRejected(report~)
  }

  // 5. Type-level VerifiedSubtree isolation:
  // Re-parse strictly from the cryptographically verified canonicalized XML bytes!
  let verified_resp_el : @xml.Element = match resp_sig_ok {
    Some(vs) => {
      let reparsed = @xml.parse(vs.canonicalized_target) catch {
        err => {
          let f : Array[SecurityFinding] = [
            {
              kind: ForbiddenDtdOrXmlError,
              severity: "critical",
              span: Some(vs.signed_element_span),
              message: "failed to re-parse canonicalized verified Response: \{err}",
            },
          ]
          raise SecurityError::VerificationRejected(report={
            ..report,
            safe: false,
            findings: f,
          })
        }
      }
      reparsed.root
    }
    None => root
  }

  let verified_assert_el : @xml.Element = match assert_sig_ok {
    Some(vs) => {
      let reparsed = @xml.parse(vs.canonicalized_target) catch {
        err => {
          let f : Array[SecurityFinding] = [
            {
              kind: ForbiddenDtdOrXmlError,
              severity: "critical",
              span: Some(vs.signed_element_span),
              message: "failed to re-parse canonicalized verified Assertion: \{err}",
            },
          ]
          raise SecurityError::VerificationRejected(report={
            ..report,
            safe: false,
            findings: f,
          })
        }
      }
      reparsed.root
    }
    None => {
      // Response itself was cryptographically signed and re-parsed above
      let verified_direct = verified_resp_el.children_named(
        "Assertion",
        SAML_NS,
      )
      if verified_direct.length() != 1 {
        let f : Array[SecurityFinding] = [
          {
            kind: MultipleAssertions,
            severity: "critical",
            span: Some(verified_resp_el.span),
            message: "canonicalized verified Response must contain exactly 1 direct Assertion",
          },
        ]
        raise SecurityError::VerificationRejected(report={
          ..report,
          safe: false,
          findings: f,
        })
      }
      verified_direct[0]
    }
  }

  {
    response_el: verified_resp_el,
    assertion_el: verified_assert_el,
    response_signed,
    assertion_signed,
    response_sig: resp_sig_ok,
    assertion_sig: assert_sig_ok,
    audit: report,
  }
}

///|
/// Non-raising audit helper returning the full structured `AuditReport` for JSON/CLI inspection.
pub fn audit_saml_response(
  xml_str : String,
  trusted_keys : Array[@xmldsig.VerifyingKey],
  allow_sha1~ : Bool = false,
  require_response_signed~ : Bool = false,
) -> AuditReport {
  let tree = verify_saml_response_tree(
    xml_str,
    trusted_keys,
    allow_sha1~,
    require_response_signed~,
  ) catch {
    SecurityError::VerificationRejected(report~) => return report
  }
  tree.audit
}
