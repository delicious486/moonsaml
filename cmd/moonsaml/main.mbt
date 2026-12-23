// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
fn print_usage() -> Unit {
  println(
    "MoonSAML \{@lib.version()} — Pure Cross-Platform Sans-IO SAML 2.0 / XML-DSig / Exc-C14N CLI",
  )
  println("")
  println("Usage:")
  println(
    "  moonsaml demo                               Run end-to-end SAML 2.0 + Anti-XSW demo",
  )
  println(
    "  moonsaml c14n <exclusive|inclusive> <xml>   Canonicalize XML string",
  )
  println(
    "  moonsaml eval-json <json-payload>           Execute structured JSON command (API/Oracle contract)",
  )
}

///|
fn run_demo() -> Unit {
  let scalar : Bytes = [
    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33,
    0x83, 0x27, 0x95, 0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37, 0x51, 0x05,
    0x82, 0x09, 0x74, 0x94, 0x45, 0x92,
  ]
  let sk = @lib.SigningKey::Ecdsa(curve=P256, scalar~)
  let raw_ec = try! @ecdsa.PrivateKey::new(scalar[:], curve=P256)
  let vk = @lib.VerifyingKey::Ecdsa(curve=P256, point=raw_ec.public().bytes())
  let now = 1798027200L

  println("=== MoonSAML \{@lib.version()} Cross-Platform Sans-IO Demo ===")

  // 1. Exc-C14N
  let sample_xml = "<n0:pdu xmlns:n0=\"http://a.example\" xmlns:n1=\"http://b.example\" xmlns:unused=\"http://unused.example\" z=\"1\" a=\"2\"><n1:item/></n0:pdu>"
  let canon = try! @lib.canonicalize_xml_exclusive(sample_xml)
  println("[1] Exc-C14N: \{canon}")

  // 2. HTTP-Redirect signed AuthnRequest
  let req_xml = @lib.build_authn_request(
    id="_req_demo_1",
    issue_instant_unix=now,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/sso/redirect",
    acs_url="https://sp.example.com/acs",
  )
  let query = try! @lib.encode_redirect_query(
    req_xml,
    relay_state="/app/home",
    signing_key=sk,
    sig_alg=EcdsaSha256,
  )
  let decoded = try! @lib.decode_and_verify_redirect_query(
    query,
    trusted_keys=[vk],
    require_signature=true,
  )
  println(
    "[2] HTTP-Redirect AuthnRequest: signature_verified=\{decoded.signature_verified}, relay_state=\{Repr(decoded.relay_state)}",
  )

  // 3. Signed SAML 2.0 Response + Assertion verification
  let resp_xml = try! @lib.build_signed_saml_response(
    response_id="_resp_demo_1",
    assertion_id="_assert_demo_1",
    in_response_to="_req_demo_1",
    issuer="https://idp.example.com",
    destination="https://sp.example.com/acs",
    audience="https://sp.example.com/metadata",
    name_id="alice@corp.example",
    issue_instant_unix=now,
    not_before_unix=now - 30L,
    not_on_or_after_unix=now + 300L,
    signing_key=sk,
    attributes=[("roles", ["engineer", "maintainer"])],
    sig_alg=EcdsaSha256,
    sign_assertion=true,
    sign_response=true,
  )
  let policy = @lib.ValidationPolicy::new(
    trusted_keys=[vk],
    expected_audience="https://sp.example.com/metadata",
    expected_issuer="https://idp.example.com",
    expected_recipient="https://sp.example.com/acs",
    expected_in_response_to="_req_demo_1",
    now_unix=now,
    require_response_signed=true,
  )
  let verified = try! @lib.verify_saml_response(resp_xml, policy)
  println(
    "[3] Verified SAML Assertion: name_id=\{verified.name_id}, assertion_id=\{verified.assertion_id}, response_signed=\{verified.response_signed}, assertion_signed=\{verified.assertion_signed}",
  )

  // 4. Anti-XSW attack interception demo (XSW3 + Comment Injection)
  let evil_sibling = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_evil\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>admin@corp.example</saml:NameID></saml:Subject></saml:Assertion>"
  let legit_assert_only = try! @lib.sign_enveloped(
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_legit\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>alice@corp.example</saml:NameID></saml:Subject></saml:Assertion>",
    "_legit",
    sk,
    sig_alg=EcdsaSha256,
  )
  let xsw3_xml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_rxsw3\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\{evil_sibling}\{legit_assert_only}</samlp:Response>"
  let audit = @lib.audit_saml_response(xsw3_xml, [vk])
  println(
    "[4] Anti-XSW Audit (XSW3): safe=\{audit.safe}, findings=\{audit.findings.length()}, first=\{Repr(audit.findings[0].kind)}",
  )
}

///|
fn main {
  let args = @env.args()
  // Under Node.js (`moon run --target js` or `node moonsaml.js ...`),
  // argv is [node_binary, script_path.js, ...user_args].
  // Under native / wasm / wasm-gc, argv is [program_name, ...user_args].
  let offset = if args.length() >= 2 &&
    (
      args[1].has_suffix(".js") ||
      args[1].has_suffix(".mjs") ||
      args[1].has_suffix(".cjs")
    ) {
    2
  } else {
    1
  }
  if args.length() <= offset {
    run_demo()
    return
  }
  match args[offset] {
    "demo" => run_demo()
    "c14n" =>
      if args.length() < offset + 3 {
        eprintln("Usage: moonsaml c14n <exclusive|inclusive> <xml>")
      } else {
        let mode = args[offset + 1]
        let xml_str = args[offset + 2]
        let doc = @lib.parse_xml(xml_str) catch {
          err => {
            eprintln("XML error: \{err}")
            return
          }
        }
        let opts = if mode == "inclusive" {
          @lib.C14nOptions::inclusive()
        } else {
          @lib.C14nOptions::exclusive()
        }
        println(@lib.canonicalize_document(doc, opts~))
      }
    "eval-json" =>
      if args.length() < offset + 2 {
        eprintln("Usage: moonsaml eval-json <json-payload>")
      } else {
        println(@lib.eval_json_command(args[offset + 1]))
      }
    "help" | "--help" | "-h" => print_usage()
    other => {
      eprintln("Unknown subcommand: \{other}")
      print_usage()
    }
  }
}
