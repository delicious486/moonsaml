// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
test "root facade end-to-end C14N, SAML verification, Anti-XSW audit, and JSON API contract" {
  assert_eq(@moonsaml.version(), "0.1.0")
  let c = @moonsaml.canonicalize_xml_exclusive(
    "<a:Root xmlns:a=\"urn:a\" xmlns:unused=\"urn:u\" b=\"2\" a=\"1\"><a:Child/></a:Root>",
  )
  assert_eq(
    c, "<a:Root xmlns:a=\"urn:a\" a=\"1\" b=\"2\"><a:Child></a:Child></a:Root>",
  )

  let scalar : Bytes = [
    0x55, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
  ]
  let sk = @moonsaml.SigningKey::Ecdsa(curve=P256, scalar~)
  let vk = @moonsaml.VerifyingKey::Ecdsa(
    curve=P256,
    point=@ecdsa.PrivateKey::new(scalar[:], curve=P256).public().bytes(),
  )
  let now = 1798027200L
  let resp = @moonsaml.build_signed_saml_response(
    response_id="_r_facade",
    assertion_id="_a_facade",
    in_response_to="_req_facade",
    issuer="https://idp.example.com",
    destination="https://sp.example.com/acs",
    audience="https://sp.example.com",
    name_id="dev@example.com",
    issue_instant_unix=now,
    not_before_unix=now - 10L,
    not_on_or_after_unix=now + 300L,
    signing_key=sk,
    sig_alg=EcdsaSha256,
  )
  let policy = @moonsaml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com",
    expected_issuer="https://idp.example.com",
    expected_in_response_to="_req_facade",
    now_unix=now,
  )
  let verified = @moonsaml.verify_saml_response(resp, policy)
  assert_eq(verified.name_id, "dev@example.com")
  assert_true(verified.audit.safe)

  // Verify JSON API contract on C14N and XXE rejection
  let ok_json = @moonsaml.eval_json_command(
    "{\"op\":\"c14n\",\"xml\":\"<r b='2' a='1'/>\",\"mode\":\"exclusive\"}",
  )
  assert_true(ok_json.contains("\"ok\":true"))
  assert_true(ok_json.contains("<r a=\\\"1\\\" b=\\\"2\\\"></r>"))

  let xxe_json = @moonsaml.eval_json_command(
    "{\"op\":\"c14n\",\"xml\":\"<!DOCTYPE x><r/>\",\"mode\":\"exclusive\"}",
  )
  assert_true(xxe_json.contains("\"ok\":false"))
  assert_true(xxe_json.contains("ForbiddenDtd"))
}
