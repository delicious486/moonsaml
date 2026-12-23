// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
fn make_test_ec_keypair() -> (@xmldsig.SigningKey, @xmldsig.VerifyingKey) raise {
  let scalar : Bytes = [
    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33,
    0x83, 0x27, 0x95, 0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37, 0x51, 0x05,
    0x82, 0x09, 0x74, 0x94, 0x45, 0x92,
  ]
  let priv_key = @xmldsig.SigningKey::Ecdsa(curve=P256, scalar~)
  let raw_ec = @ecdsa.PrivateKey::new(scalar[:], curve=P256)
  let pub_key = @xmldsig.VerifyingKey::Ecdsa(
    curve=P256,
    point=raw_ec.public().bytes(),
  )
  (priv_key, pub_key)
}

///|
fn make_base_assertion(id : String, user : String) -> String {
  "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"\{id}\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>\{user}</saml:NameID></saml:Subject></saml:Assertion>"
}

///|
fn wrap_response(id : String, body : String) -> String {
  "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"\{id}\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\{body}</samlp:Response>"
}

///|
test "security accepts valid Response-signed, Assertion-signed, and dual-signed SAML Responses" {
  let (sk, vk) = make_test_ec_keypair()

  // 1. Assertion-signed
  let signed_assert = @xmldsig.sign_enveloped(
    make_base_assertion("_a1", "alice@corp.example"),
    "_a1",
    sk,
    sig_alg=EcdsaSha256,
  )
  let resp1 = wrap_response("_r1", signed_assert)
  let t1 = @security.verify_saml_response_tree(resp1, [vk])
  assert_true(!t1.is_response_signed())
  assert_true(t1.is_assertion_signed())
  assert_eq(
    t1.assertion_element().children_named("Subject", @security.SAML_NS)[0].children_named(
      "NameID",
      @security.SAML_NS,
    )[0].text_content(),
    "alice@corp.example",
  )

  // 2. Response-signed
  let resp2_raw = wrap_response(
    "_r2",
    make_base_assertion("_a2", "bob@corp.example"),
  )
  let resp2 = @xmldsig.sign_enveloped(resp2_raw, "_r2", sk, sig_alg=EcdsaSha256)
  let t2 = @security.verify_saml_response_tree(
    resp2,
    [vk],
    require_response_signed=true,
  )
  assert_true(t2.is_response_signed())
  assert_true(!t2.is_assertion_signed())

  // 3. Dual-signed (both Assertion and Response signed)
  let resp3_raw = wrap_response("_r3", signed_assert)
  let resp3 = @xmldsig.sign_enveloped(resp3_raw, "_r3", sk, sig_alg=EcdsaSha256)
  let t3 = @security.verify_saml_response_tree(
    resp3,
    [vk],
    require_response_signed=true,
  )
  assert_true(t3.is_response_signed())
  assert_true(t3.is_assertion_signed())
}

///|
test "security blocks complete XSW 1-8 attack matrix and comment injection" {
  let (sk, vk) = make_test_ec_keypair()

  // Legitimate signed Assertion and signed Response to reuse as attacker's valid signature material
  let legit_signed_assertion = @xmldsig.sign_enveloped(
    make_base_assertion("_legit_a", "alice@corp.example"),
    "_legit_a",
    sk,
    sig_alg=EcdsaSha256,
  )
  let legit_signed_resp = @xmldsig.sign_enveloped(
    wrap_response(
      "_legit_r",
      make_base_assertion("_legit_ra", "alice@corp.example"),
    ),
    "_legit_r",
    sk,
    sig_alg=EcdsaSha256,
  )
  let evil_assertion = make_base_assertion("_evil_a", "admin@corp.example")

  // XSW 1: Cloned unsigned outer Response wrapping legit signed Response inside ds:Signature/Extensions
  let xsw1 = wrap_response(
    "_outer_r",
    "<samlp:Extensions>\{legit_signed_resp}</samlp:Extensions>\{evil_assertion}",
  )
  let r1 = @security.audit_saml_response(xsw1, [vk])
  assert_true(!r1.safe)
  assert_true(r1.findings.length() >= 1)

  // XSW 2: Detached legit signed Response placed as child alongside forged Assertion
  let xsw2 = wrap_response("_outer_r2", "\{legit_signed_resp}\{evil_assertion}")
  let r2 = @security.audit_saml_response(xsw2, [vk])
  assert_true(!r2.safe)

  // XSW 3: Evil unsigned Assertion inserted as first sibling before legit signed Assertion
  let xsw3 = wrap_response(
    "_r_xsw3",
    "\{evil_assertion}\{legit_signed_assertion}",
  )
  let r3 = @security.audit_saml_response(xsw3, [vk])
  assert_true(!r3.safe)
  assert_true(
    r3.findings
    .iter()
    .any(f => f.kind == @security.FindingKind::Xsw3SiblingUnsignedAssertion),
  )

  // XSW 4: Legit signed Assertion nested inside evil unsigned Assertion
  let xsw4_evil = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_evil_xsw4\" Version=\"2.0\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>admin@corp.example</saml:NameID></saml:Subject>\{legit_signed_assertion}</saml:Assertion>"
  let xsw4 = wrap_response("_r_xsw4", xsw4_evil)
  let r4 = @security.audit_saml_response(xsw4, [vk])
  assert_true(!r4.safe)
  assert_true(
    r4.findings
    .iter()
    .any(f => f.kind == @security.FindingKind::Xsw4WrappedUnsignedAssertion),
  )

  // XSW 5: Duplicate ID attack where evil Assertion steals ID="_legit_a"
  let xsw5_evil = make_base_assertion("_legit_a", "admin@corp.example")
  let xsw5 = wrap_response("_r_xsw5", "\{xsw5_evil}\{legit_signed_assertion}")
  let r5 = @security.audit_saml_response(xsw5, [vk])
  assert_true(!r5.safe)
  assert_true(
    r5.findings.iter().any(f => f.kind == @security.FindingKind::DuplicateId),
  )

  // XSW 6: Signature kept inside evil Assertion while referencing legit Assertion placed inside ds:Object or sibling
  let xsw6 = wrap_response(
    "_r_xsw6",
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_evil_xsw6\"><saml:Subject><saml:NameID>admin@corp.example</saml:NameID></saml:Subject>\{legit_signed_assertion}</saml:Assertion>",
  )
  let r6 = @security.audit_saml_response(xsw6, [vk])
  assert_true(!r6.safe)

  // XSW 7: Legit signed Assertion hidden in samlp:Extensions, evil unsigned Assertion at top level
  let xsw7 = wrap_response(
    "_r_xsw7",
    "<samlp:Extensions>\{legit_signed_assertion}</samlp:Extensions>\{evil_assertion}",
  )
  let r7 = @security.audit_saml_response(xsw7, [vk])
  assert_true(!r7.safe)
  assert_true(
    r7.findings
    .iter()
    .any(f => f.kind == @security.FindingKind::Xsw7ExtensionsWrapper),
  )

  // XSW 8: Legit signed Assertion hidden inside ds:Object wrapper
  let xsw8 = wrap_response(
    "_r_xsw8",
    "<ds:Object xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\{legit_signed_assertion}</ds:Object>\{evil_assertion}",
  )
  let r8 = @security.audit_saml_response(xsw8, [vk])
  assert_true(!r8.safe)
  assert_true(
    r8.findings
    .iter()
    .any(f => f.kind == @security.FindingKind::Xsw8ObjectWrapper),
  )

  // Comment injection inside signed NameID (CVE-2017-11427): even with a valid signature, must be blocked!
  let comment_assert = @xmldsig.sign_enveloped(
    make_base_assertion("_a_cmt", "admin@corp.example<!--.evil.com-->"),
    "_a_cmt",
    sk,
    sig_alg=EcdsaSha256,
  )
  let r_cmt = @security.audit_saml_response(
    wrap_response("_r_cmt", comment_assert),
    [vk],
  )
  assert_true(!r_cmt.safe)
  assert_true(
    r_cmt.findings
    .iter()
    .any(f => f.kind == @security.FindingKind::CommentInjection),
  )
}
