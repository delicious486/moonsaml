// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
test "base64 roundtrip and whitespace tolerance" {
  let raw = b"Hello MoonSAML XML-DSig!"
  let enc = @xmldsig.base64_encode(raw[:])
  assert_eq(enc, "SGVsbG8gTW9vblNBTUwgWE1MLURTaWch")
  let dec = @xmldsig.base64_decode("SGVsbG8g\r\nTW9vblNBTUwg WE1MLURTaWch")
  assert_eq(dec, raw)
}

///|
test "xmldsig ECDSA P-256 sign and verify enveloped XML, tamper detection, and SHA-1 rejection" {
  // Deterministic test ECDSA P-256 scalar (non-production test key)
  let scalar : Bytes = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
    0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
  ]
  let signing_key = @xmldsig.SigningKey::Ecdsa(curve=P256, scalar~)
  let priv_key = @ecdsa.PrivateKey::new(scalar[:], curve=P256)
  let pub_key = @xmldsig.VerifyingKey::Ecdsa(
    curve=P256,
    point=priv_key.public().bytes(),
  )

  let raw_xml = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_assert_1\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject></saml:Assertion>"
  let signed_xml = @xmldsig.sign_enveloped(
    raw_xml,
    "_assert_1",
    signing_key,
    sig_alg=EcdsaSha256,
    digest_alg=Sha256,
  )

  let doc = @xml.parse(signed_xml)
  let sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  assert_eq(sigs.length(), 1)

  let verified = @xmldsig.verify_signature(
    doc,
    sigs[0],
    @xmldsig.VerifyOptions::new([pub_key]),
  )
  assert_eq(verified.reference_uri, "#_assert_1")
  assert_eq(verified.signature_algorithm, EcdsaSha256)
  assert_eq(verified.digest_algorithm, Sha256)

  // Tamper NameID -> must fail DigestMismatch
  let tampered = signed_xml.replace(
    old="alice@example.com",
    new="admin@example.com",
  )
  let tdoc = @xml.parse(tampered)
  let tsigs = tdoc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  try
    @xmldsig.verify_signature(
      tdoc,
      tsigs[0],
      @xmldsig.VerifyOptions::new([pub_key]),
    )
  catch {
    @xmldsig.DsigError::DigestMismatch(..) => ()
    other => fail("expected DigestMismatch, got \{other}")
  } noraise {
    _ => fail("expected tampered XML to fail verification")
  }

  // Wrong key -> must fail SignatureVerificationFailed
  let wrong_scalar : Bytes = [
    0x22, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
    0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x02,
  ]
  let wrong_pub = @xmldsig.VerifyingKey::Ecdsa(
    curve=P256,
    point=@ecdsa.PrivateKey::new(wrong_scalar[:], curve=P256).public().bytes(),
  )
  try
    @xmldsig.verify_signature(
      doc,
      sigs[0],
      @xmldsig.VerifyOptions::new([wrong_pub]),
    )
  catch {
    @xmldsig.DsigError::SignatureVerificationFailed(..) => ()
    other => fail("expected SignatureVerificationFailed, got \{other}")
  } noraise {
    _ => fail("expected wrong key to fail verification")
  }
}

///|
test "xmldsig rejects duplicate reference IDs (XSW precondition)" {
  let scalar : Bytes = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
    0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
  ]
  let signing_key = @xmldsig.SigningKey::Ecdsa(curve=P256, scalar~)
  let pub_key = @xmldsig.VerifyingKey::Ecdsa(
    curve=P256,
    point=@ecdsa.PrivateKey::new(scalar[:], curve=P256).public().bytes(),
  )
  let raw_xml = "<Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_dup\"><NameID>alice</NameID></Assertion>"
  let signed = @xmldsig.sign_enveloped(
    raw_xml,
    "_dup",
    signing_key,
    sig_alg=EcdsaSha256,
  )
  // Wrap in a Response with an evil sibling sharing the same ID="_dup"
  let evil = "<Response xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\"><Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_dup\"><NameID>admin</NameID></Assertion>\{signed}</Response>"
  let doc = @xml.parse(evil)
  let sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  try
    @xmldsig.verify_signature(
      doc,
      sigs[0],
      @xmldsig.VerifyOptions::new([pub_key]),
    )
  catch {
    @xmldsig.DsigError::DuplicateReferenceId(id~, count~, ..) => {
      assert_eq(id, "_dup")
      assert_eq(count, 2)
    }
    other => fail("expected DuplicateReferenceId, got \{other}")
  } noraise {
    _ => fail("expected duplicate ID to be rejected")
  }
}

///|
test "xmldsig ECDSA P-384 SHA-384 sign and verify roundtrip" {
  let scalar384 : Bytes = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
    0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
  ]
  let sk = @xmldsig.SigningKey::Ecdsa(curve=P384, scalar=scalar384)
  let raw_ec = @ecdsa.PrivateKey::new(scalar384[:], curve=P384)
  let vk = @xmldsig.VerifyingKey::Ecdsa(
    curve=P384,
    point=raw_ec.public().bytes(),
  )
  let xml_str = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_p384_1\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>p384@example.com</saml:NameID></saml:Subject></saml:Assertion>"
  let signed = @xmldsig.sign_enveloped(
    xml_str,
    "_p384_1",
    sk,
    sig_alg=EcdsaSha384,
    digest_alg=Sha384,
  )
  let doc = @xml.parse(signed)
  let sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  let verified = @xmldsig.verify_signature(
    doc,
    sigs[0],
    @xmldsig.VerifyOptions::new([vk]),
  )
  assert_eq(verified.signature_algorithm, EcdsaSha384)
  assert_eq(verified.digest_algorithm, Sha384)
}

///|
test "xmldsig rejects SHA-1 digest by default and allows explicit allow_sha1 opt-in" {
  let scalar : Bytes = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
    0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
  ]
  let sk = @xmldsig.SigningKey::Ecdsa(curve=P256, scalar~)
  let vk = @xmldsig.VerifyingKey::Ecdsa(
    curve=P256,
    point=@ecdsa.PrivateKey::new(scalar[:], curve=P256).public().bytes(),
  )
  let raw_xml = "<Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_sha1_t\"><Issuer>https://idp.example.com</Issuer></Assertion>"
  let signed = @xmldsig.sign_enveloped(
    raw_xml,
    "_sha1_t",
    sk,
    sig_alg=EcdsaSha256,
    digest_alg=Sha1,
  )
  let doc = @xml.parse(signed)
  let sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  try
    @xmldsig.verify_signature(doc, sigs[0], @xmldsig.VerifyOptions::new([vk]))
  catch {
    @xmldsig.DsigError::InsecureAlgorithm(..) => ()
    other => fail("expected InsecureAlgorithm, got \{other}")
  } noraise {
    _ => fail("expected SHA-1 digest to be rejected by default")
  }
  let ok = @xmldsig.verify_signature(
    doc,
    sigs[0],
    @xmldsig.VerifyOptions::new([vk], allow_sha1=true),
  )
  assert_eq(ok.digest_algorithm, Sha1)
}

///|
test "xmldsig sign_enveloped preserves InclusiveNamespaces PrefixList and verifies roundtrip" {
  let scalar : Bytes = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
    0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01,
  ]
  let sk = @xmldsig.SigningKey::Ecdsa(curve=P256, scalar~)
  let vk = @xmldsig.VerifyingKey::Ecdsa(
    curve=P256,
    point=@ecdsa.PrivateKey::new(scalar[:], curve=P256).public().bytes(),
  )
  // `xs` is only referenced inside an xsi:type attribute value, so Exclusive C14N
  // would prune `xmlns:xs` unless listed in InclusiveNamespaces PrefixList.
  let xml_str = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" ID=\"_inc_pfx_1\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:AttributeStatement><saml:Attribute Name=\"role\"><saml:AttributeValue xsi:type=\"xs:string\">admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"
  let signed = @xmldsig.sign_enveloped(
    xml_str,
    "_inc_pfx_1",
    sk,
    sig_alg=EcdsaSha256,
    digest_alg=Sha256,
    inclusive_prefixes=["xs", "xsi"],
  )
  assert_true(signed.contains("PrefixList=\"xs xsi\""))
  let doc = @xml.parse(signed)
  let sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
  let verified = @xmldsig.verify_signature(
    doc,
    sigs[0],
    @xmldsig.VerifyOptions::new([vk]),
  )
  assert_eq(verified.inclusive_prefixes, ["xs", "xsi"])
  assert_true(
    verified.canonicalized_target.contains(
      "xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"",
    ),
  )
}
