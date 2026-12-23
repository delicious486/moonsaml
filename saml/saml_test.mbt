// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
fn saml_test_keypair() -> (@xmldsig.SigningKey, @xmldsig.VerifyingKey) raise {
  let scalar : Bytes = [
    0x42, 0x17, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
    0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0,
    0xd0, 0xe0, 0xf0, 0x11, 0x22, 0x33,
  ]
  let sk = @xmldsig.SigningKey::Ecdsa(curve=P256, scalar~)
  let raw = @ecdsa.PrivateKey::new(scalar[:], curve=P256)
  let vk = @xmldsig.VerifyingKey::Ecdsa(curve=P256, point=raw.public().bytes())
  (sk, vk)
}

///|
test "saml timestamp parsing and formatting covers leap years, fractions, and timezone offsets" {
  let t0 = @saml.parse_saml_timestamp("1970-01-01T00:00:00Z")
  assert_eq(t0, 0L)
  assert_eq(@saml.format_saml_timestamp(0L), "1970-01-01T00:00:00Z")

  let t1 = @saml.parse_saml_timestamp("2024-02-29T12:34:56.789Z")
  assert_eq(@saml.format_saml_timestamp(t1), "2024-02-29T12:34:56Z")

  // Timezone +08:00 equals UTC - 8h
  let t_utc = @saml.parse_saml_timestamp("2026-12-23T04:00:00Z")
  let t_cst = @saml.parse_saml_timestamp("2026-12-23T12:00:00+08:00")
  assert_eq(t_utc, t_cst)

  // Invalid Feb 29 on non-leap year 2026 must fail
  try @saml.parse_saml_timestamp("2026-02-29T00:00:00Z") catch {
    @saml.SamlError::InvalidTimestamp(..) => ()
    other => fail("expected InvalidTimestamp, got \{other}")
  } noraise {
    _ => fail("expected invalid leap date to fail")
  }
}

///|
test "saml HTTP-Redirect binding DEFLATE + signed query roundtrip and tamper rejection" {
  let (sk, vk) = saml_test_keypair()
  let req_xml = @saml.build_authn_request(
    id="_req_42",
    issue_instant_unix=1798027200L,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/sso/redirect",
    acs_url="https://sp.example.com/acs",
    force_authn=true,
  )
  let query = @saml.encode_redirect_query(
    req_xml,
    relay_state="https://sp.example.com/dashboard?tab=1",
    signing_key=sk,
    sig_alg=EcdsaSha256,
  )
  let decoded = @saml.decode_and_verify_redirect_query(
    "https://idp.example.com/sso/redirect?\{query}",
    trusted_keys=[vk],
    require_signature=true,
  )
  assert_true(decoded.signature_verified)
  assert_eq(decoded.relay_state, Some("https://sp.example.com/dashboard?tab=1"))
  let parsed_req = @saml.parse_authn_request(decoded.xml)
  assert_eq(parsed_req.id, "_req_42")
  assert_eq(parsed_req.issuer, "https://sp.example.com/metadata")
  assert_true(parsed_req.force_authn)

  // Tamper RelayState -> signature verification must fail
  let tampered_query = query.replace(old="tab%3D1", new="tab%3D2")
  try
    @saml.decode_and_verify_redirect_query(
      tampered_query,
      trusted_keys=[vk],
      require_signature=true,
    )
  catch {
    @saml.SamlError::InvalidBinding(..) => ()
    other => fail("expected InvalidBinding on tampered query, got \{other}")
  } noraise {
    _ => fail("expected tampered redirect query to fail")
  }
}

///|
test "saml end-to-end signed Response verification and policy rejection boundaries" {
  let (sk, vk) = saml_test_keypair()
  let now = 1798027200L // 2026-12-23T12:00:00Z
  let resp_xml = @saml.build_signed_saml_response(
    response_id="_resp_100",
    assertion_id="_assert_100",
    in_response_to="_req_42",
    issuer="https://idp.example.com",
    destination="https://sp.example.com/acs",
    audience="https://sp.example.com/metadata",
    name_id="alice@corp.example",
    issue_instant_unix=now,
    not_before_unix=now - 30L,
    not_on_or_after_unix=now + 300L,
    signing_key=sk,
    attributes=[("roles", ["engineer", "admin"]), ("dept", ["platform"])],
    sig_alg=EcdsaSha256,
    sign_assertion=true,
    sign_response=true,
  )

  // HTTP-POST Base64 roundtrip
  let post_b64 = @saml.encode_post_payload(resp_xml)
  let decoded_xml = @saml.decode_post_payload(post_b64)

  let policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    expected_issuer="https://idp.example.com",
    expected_recipient="https://sp.example.com/acs",
    expected_in_response_to="_req_42",
    now_unix=now,
    require_response_signed=true,
  )
  let verified = @saml.verify_saml_response(decoded_xml, policy)
  assert_eq(verified.name_id, "alice@corp.example")
  assert_eq(verified.assertion_id, "_assert_100")
  assert_eq(verified.attributes.get("roles"), Some(["engineer", "admin"]))
  assert_true(verified.response_signed && verified.assertion_signed)

  // Replay attack: second submission with AssertionID already seen must fail
  let replay_policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    now_unix=now,
    seen_assertion_ids=["_assert_100"],
  )
  try @saml.verify_saml_response(decoded_xml, replay_policy) catch {
    @saml.SamlError::ReplayDetected(assertion_id~) =>
      assert_eq(assertion_id, "_assert_100")
    other => fail("expected ReplayDetected, got \{other}")
  } noraise {
    _ => fail("expected replay to be rejected")
  }

  // Expired assertion (beyond clock skew)
  let expired_policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    now_unix=now + 400L,
    clock_skew_secs=60L,
  )
  try @saml.verify_saml_response(decoded_xml, expired_policy) catch {
    @saml.SamlError::AssertionExpired(..) => ()
    other => fail("expected AssertionExpired, got \{other}")
  } noraise {
    _ => fail("expected expired assertion to be rejected")
  }

  // Wrong audience
  let bad_aud_policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://other-sp.example.com",
    now_unix=now,
  )
  try @saml.verify_saml_response(decoded_xml, bad_aud_policy) catch {
    @saml.SamlError::AudienceMismatch(..) => ()
    other => fail("expected AudienceMismatch, got \{other}")
  } noraise {
    _ => fail("expected audience mismatch to be rejected")
  }

  // NotBefore not yet valid (beyond clock skew)
  let early_policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    now_unix=now - 120L,
    clock_skew_secs=30L,
  )
  try @saml.verify_saml_response(decoded_xml, early_policy) catch {
    @saml.SamlError::AssertionNotYetValid(..) => ()
    other => fail("expected AssertionNotYetValid, got \{other}")
  } noraise {
    _ => fail("expected premature assertion to be rejected")
  }

  // Issuer mismatch
  let bad_issuer_policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    expected_issuer="https://other-idp.example.com",
    now_unix=now,
  )
  try @saml.verify_saml_response(decoded_xml, bad_issuer_policy) catch {
    @saml.SamlError::IssuerMismatch(..) => ()
    other => fail("expected IssuerMismatch, got \{other}")
  } noraise {
    _ => fail("expected issuer mismatch to be rejected")
  }

  // Recipient mismatch
  let bad_rcpt_policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    expected_recipient="https://wrong-sp.example.com/acs",
    now_unix=now,
  )
  try @saml.verify_saml_response(decoded_xml, bad_rcpt_policy) catch {
    @saml.SamlError::RecipientMismatch(..) => ()
    other => fail("expected RecipientMismatch, got \{other}")
  } noraise {
    _ => fail("expected recipient mismatch to be rejected")
  }

  // InResponseTo mismatch
  let bad_irt_policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    expected_in_response_to="_req_different",
    now_unix=now,
  )
  try @saml.verify_saml_response(decoded_xml, bad_irt_policy) catch {
    @saml.SamlError::InResponseToMismatch(..) => ()
    other => fail("expected InResponseToMismatch, got \{other}")
  } noraise {
    _ => fail("expected InResponseTo mismatch to be rejected")
  }
}

///|
test "saml HTTP-Redirect enforces bounded DEFLATE max_inflated_bytes limit" {
  let req_xml = @saml.build_authn_request(
    id="_req_big",
    issue_instant_unix=1798027200L,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/sso/redirect",
    acs_url="https://sp.example.com/acs",
  )
  let query = @saml.encode_redirect_query(req_xml)
  try
    @saml.decode_and_verify_redirect_query(query, max_inflated_bytes=64)
  catch {
    @saml.SamlError::DecompressionError(..) => ()
    other => fail("expected DecompressionError, got \{other}")
  } noraise {
    _ => fail("expected inflated payload exceeding max_inflated_bytes to fail")
  }
}

///|
test "saml rejects non-Success StatusCode even when Response is validly signed" {
  let (sk, vk) = saml_test_keypair()
  let now = 1798027200L
  let failed_resp = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_r_fail\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Responder\"/></samlp:Status><saml:Assertion ID=\"_a_fail\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>alice@corp.example</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"
  let signed = @xmldsig.sign_enveloped(
    failed_resp,
    "_r_fail",
    sk,
    sig_alg=EcdsaSha256,
  )
  let policy = @saml.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com",
    now_unix=now,
  )
  try @saml.verify_saml_response(signed, policy) catch {
    @saml.SamlError::StatusNotSuccess(status_code~) =>
      assert_eq(status_code, "urn:oasis:names:tc:SAML:2.0:status:Responder")
    other => fail("expected StatusNotSuccess, got \{other}")
  } noraise {
    _ => fail("expected non-Success status to be rejected")
  }
}

///|
test "saml SP metadata render and parse_sp_metadata roundtrip plus validation errors" {
  let sp : @saml.SpMetadata = {
    entity_id: "https://sp.example.com/metadata",
    authn_requests_signed: true,
    want_assertions_signed: true,
    acs_services: [
      {
        binding: @saml.BINDING_HTTP_POST,
        location: "https://sp.example.com/acs",
        index: Some(0),
        is_default: Some(true),
      },
      {
        binding: @saml.BINDING_HTTP_REDIRECT,
        location: "https://sp.example.com/acs-alt",
        index: Some(1),
        is_default: Some(false),
      },
    ],
    signing_cert_b64: None,
  }
  let xml_out = @saml.render_sp_metadata(sp)
  let parsed = @saml.parse_sp_metadata(xml_out)
  assert_eq(parsed, sp)
  assert_eq(parsed.verifying_key(), None)

  // Missing SPSSODescriptor must fail InvalidMetadata
  try
    @saml.parse_sp_metadata(
      "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://sp.example.com\"/>",
    )
  catch {
    @saml.SamlError::InvalidMetadata(..) => ()
    other => fail("expected InvalidMetadata, got \{other}")
  } noraise {
    _ => fail("expected missing SPSSODescriptor to fail")
  }
}

///|
test "saml enveloped signed AuthnRequest build, verify, tamper and policy rejection" {
  let (sk, vk) = saml_test_keypair()
  let now = 1798027200L
  let signed_req = @saml.build_signed_authn_request(
    id="_req_post_1",
    issue_instant_unix=now,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/sso/post",
    acs_url="https://sp.example.com/acs",
    signing_key=sk,
    force_authn=true,
    sig_alg=EcdsaSha256,
  )
  let verified = @saml.verify_signed_authn_request(
    signed_req,
    [vk],
    expected_issuer="https://sp.example.com/metadata",
    expected_destination="https://idp.example.com/sso/post",
  )
  assert_eq(verified.id, "_req_post_1")
  assert_eq(verified.acs_url, Some("https://sp.example.com/acs"))
  assert_true(verified.force_authn)

  // Tampering ACS URL must fail cryptographic verification
  let tampered = signed_req.replace(
    old="https://sp.example.com/acs",
    new="https://evil.example.com/steal",
  )
  try @saml.verify_signed_authn_request(tampered, [vk]) catch {
    @saml.SamlError::DsigError(..) => ()
    other => fail("expected DsigError on tampered AuthnRequest, got \{other}")
  } noraise {
    _ => fail("expected tampered AuthnRequest to fail")
  }

  // Unsigned AuthnRequest must be rejected
  let unsigned = @saml.build_authn_request(
    id="_req_unsigned",
    issue_instant_unix=now,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/sso/post",
    acs_url="https://sp.example.com/acs",
  )
  try @saml.verify_signed_authn_request(unsigned, [vk]) catch {
    @saml.SamlError::DsigError(..) => ()
    other => fail("expected DsigError on unsigned AuthnRequest, got \{other}")
  } noraise {
    _ => fail("expected unsigned AuthnRequest to fail")
  }

  // Wrong expected_issuer must fail IssuerMismatch
  try
    @saml.verify_signed_authn_request(
      signed_req,
      [vk],
      expected_issuer="https://other-sp.example.com",
    )
  catch {
    @saml.SamlError::IssuerMismatch(..) => ()
    other => fail("expected IssuerMismatch, got \{other}")
  } noraise {
    _ => fail("expected issuer mismatch to fail")
  }
}

///|
test "saml Single Logout (SLO) signed LogoutRequest and LogoutResponse end-to-end and security checks" {
  let (sk, vk) = saml_test_keypair()
  let now = 1798027200L

  // 1. Signed LogoutRequest roundtrip + multi SessionIndex
  let slo_req = @saml.build_signed_logout_request(
    id="_slo_req_1",
    issue_instant_unix=now,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/slo",
    name_id="alice@corp.example",
    signing_key=sk,
    session_indexes=["_sess_1", "_sess_2"],
    not_on_or_after_unix=now + 300L,
    reason="urn:oasis:names:tc:SAML:2.0:logout:user",
    sig_alg=EcdsaSha256,
  )
  let verified_req = @saml.verify_logout_request(
    slo_req,
    [vk],
    expected_issuer="https://sp.example.com/metadata",
    expected_destination="https://idp.example.com/slo",
    now_unix=now,
  )
  assert_eq(verified_req.id, "_slo_req_1")
  assert_eq(verified_req.name_id, "alice@corp.example")
  assert_eq(verified_req.session_indexes, ["_sess_1", "_sess_2"])

  // Expired LogoutRequest rejected
  try
    @saml.verify_logout_request(
      slo_req,
      [vk],
      now_unix=now + 400L,
      clock_skew_secs=60L,
    )
  catch {
    @saml.SamlError::AssertionExpired(..) => ()
    other =>
      fail("expected AssertionExpired on expired SLO request, got \{other}")
  } noraise {
    _ => fail("expected expired SLO request to fail")
  }

  // Comment injection inside signed LogoutRequest NameID must be blocked
  let raw_cmt = "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_slo_cmt\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://sp.example.com/metadata</saml:Issuer><saml:NameID>admin@corp.example<!--.evil.com--></saml:NameID></samlp:LogoutRequest>"
  let signed_cmt = @xmldsig.sign_enveloped(
    raw_cmt,
    "_slo_cmt",
    sk,
    sig_alg=EcdsaSha256,
  )
  try @saml.verify_logout_request(signed_cmt, [vk]) catch {
    @saml.SamlError::XmlError(..) => ()
    other => fail("expected XmlError on SLO comment injection, got \{other}")
  } noraise {
    _ => fail("expected SLO comment injection to fail")
  }

  // 2. Signed LogoutResponse roundtrip + InResponseTo + non-Success rejection
  let slo_resp = @saml.build_signed_logout_response(
    id="_slo_resp_1",
    issue_instant_unix=now,
    in_response_to="_slo_req_1",
    issuer="https://idp.example.com",
    destination="https://sp.example.com/slo",
    signing_key=sk,
    sig_alg=EcdsaSha256,
  )
  let verified_resp = @saml.verify_logout_response(
    slo_resp,
    [vk],
    expected_issuer="https://idp.example.com",
    expected_destination="https://sp.example.com/slo",
    expected_in_response_to="_slo_req_1",
  )
  assert_eq(verified_resp.id, "_slo_resp_1")
  assert_eq(verified_resp.status_code, @saml.STATUS_SUCCESS)

  // Non-Success LogoutResponse rejected when require_success=true
  let fail_resp = @saml.build_signed_logout_response(
    id="_slo_resp_fail",
    issue_instant_unix=now,
    in_response_to="_slo_req_1",
    issuer="https://idp.example.com",
    destination="https://sp.example.com/slo",
    signing_key=sk,
    status_code="urn:oasis:names:tc:SAML:2.0:status:PartialLogout",
    sig_alg=EcdsaSha256,
  )
  try @saml.verify_logout_response(fail_resp, [vk]) catch {
    @saml.SamlError::StatusNotSuccess(status_code~) =>
      assert_eq(status_code, "urn:oasis:names:tc:SAML:2.0:status:PartialLogout")
    other => fail("expected StatusNotSuccess, got \{other}")
  } noraise {
    _ => fail("expected PartialLogout to be rejected when require_success=true")
  }
}
