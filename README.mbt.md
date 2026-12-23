# MoonSAML

Pure cross-platform Sans-IO **W3C Exclusive/Inclusive C14N**, **XML-DSig 1.1**, **Formal Anti-XSW (1–8) Verifier**, and **OASIS SAML 2.0** protocol stack written in MoonBit.

- **Zero FFI, Zero OS Dependencies**: Compiles and passes identically across `wasm-gc`, `wasm`, `js` (Node.js / Browser / Edge Workers), and `native` (Windows, macOS, Linux).
- **Defense-in-Depth Anti-XSW Verification**: Eliminates XML Signature Wrapping (Somorovsky XSW 1–8) and XML Comment Injection (`CVE-2017-11427`) by design — callers receive a `VerifiedAssertion` extracted strictly from a `VerifiedSamlTree` re-parsed from cryptographically verified canonical bytes.
- **Independent Cross-Ecosystem Differential Oracles**: Verified against Python `lxml` (libxml2), `signxml` + `cryptography` (OpenSSL), and Go `goxmldsig`.

## Installation

```bash
moon add delicious486/moonsaml
```

---

## Architecture & Packages

| Package | Responsibility |
| :--- | :--- |
| `delicious486/moonsaml/xml` | Hardened XML 1.0 namespace-aware DOM with source `Span`s; unconditionally rejects `<!DOCTYPE>`, `<!ENTITY>` (XXE / Billion Laughs), duplicate attributes, unbound prefixes, and excessive nesting; includes global duplicate-ID scanner and comment-injection detector. |
| `delicious486/moonsaml/c14n` | W3C Canonical XML 1.0 / 1.1 and Exclusive XML Canonicalization 1.0 (RFC 3741), including `InclusiveNamespaces PrefixList` (`#default`), Unicode codepoint lexicographical sorting, ancestor `xml:*` inheritance on Inclusive subsets, and enveloped-signature exclusion. |
| `delicious486/moonsaml/xmldsig` | W3C XML-DSig 1.1 verification and enveloped signing (RSA PKCS#1 v1.5 SHA-256/384/512, ECDSA P-256/P-384 IEEE P1363 raw `r\|\|s`, explicit `InclusiveNamespaces PrefixList`), X.509 DER/PEM/Base64 SPKI & SHA-256 fingerprint extraction, PKCS#8/PKCS#1/SEC1 private key parsing, constant-time digest comparison, and secure-by-default SHA-1 rejection. |
| `delicious486/moonsaml/security` | Formal Anti-XSW 1–8 verifier, structured JSON `AuditReport` with exact XML byte/line spans, comment-injection guard, and read-only `VerifiedSamlTree` enforcing "verify-then-reparse". |
| `delicious486/moonsaml/saml` | OASIS SAML 2.0 Core (`AuthnRequest` + signed HTTP-POST `AuthnRequest`, `Response`/`Assertion`, Single Logout `LogoutRequest`/`LogoutResponse`, `ValidationPolicy`, `VerifiedAssertion`, replay & clock-skew guards), bidirectional IdP/SP Metadata (`EntityDescriptor`), HTTP-POST, and signed HTTP-Redirect (RFC 1951 Raw DEFLATE with bounded `max_inflated_bytes` + RSA/ECDSA ASN.1 DER query signatures). |
| `delicious486/moonsaml` | Root facade re-exporting core APIs plus `eval_json_command` (pure Sans-IO JSON RPC contract usable from browsers, edge runtimes, WASM hosts, and CLI). |
| `delicious486/moonsaml/cmd/moonsaml` | Cross-backend executable CLI (`demo`, `c14n`, `eval-json`, `help`) running on `wasm-gc`, `wasm`, `js`, and `native`. |

---

## Quick Start

### 1. Exclusive XML Canonicalization (RFC 3741)

```mbt check
///|
test "exclusive c14n prunes unused namespaces and sorts attributes" {
  let xml = "<n0:pdu xmlns:n0=\"http://a.example\" xmlns:unused=\"http://unused.example\" z=\"1\" a=\"2\"><n0:item/></n0:pdu>"
  let canonical = @moonsaml.canonicalize_xml_exclusive(xml)
  assert_eq(
    canonical, "<n0:pdu xmlns:n0=\"http://a.example\" a=\"2\" z=\"1\"><n0:item></n0:item></n0:pdu>",
  )
}
```

### 2. SAML 2.0 AuthnRequest & HTTP-Redirect Binding (Pure Sans-IO)

```mbt check
///|
test "build AuthnRequest and roundtrip HTTP-Redirect DEFLATE query" {
  let req_xml = @moonsaml.build_authn_request(
    id="_req_readme_1",
    issue_instant_unix=1798027200L,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/sso/redirect",
    acs_url="https://sp.example.com/acs",
  )
  let query = @moonsaml.encode_redirect_query(req_xml, relay_state="/dashboard")
  let decoded = @moonsaml.decode_and_verify_redirect_query(query)
  assert_eq(decoded.relay_state, Some("/dashboard"))
  let parsed = @moonsaml.parse_authn_request(decoded.xml)
  assert_eq(parsed.id, "_req_readme_1")
  assert_eq(parsed.issuer, "https://sp.example.com/metadata")
}
```

### 3. Hardened Anti-XXE & Anti-XSW Audit via JSON API

```mbt check
///|
test "json api blocks XXE DOCTYPE and audits unsigned SAML responses" {
  let xxe = @moonsaml.eval_json_command(
    "{\"op\":\"c14n\",\"xml\":\"<!DOCTYPE x [<!ENTITY a 'boom'>]><r/>\",\"mode\":\"exclusive\"}",
  )
  assert_true(xxe.contains("\"ok\":false"))
  assert_true(xxe.contains("ForbiddenDtd"))

  let unsigned_resp = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_r1\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status><saml:Assertion ID=\"_a1\" Version=\"2.0\" IssueInstant=\"2026-12-23T12:00:00Z\"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>"
  let audit = @moonsaml.audit_saml_response(unsigned_resp, [])
  assert_true(!audit.safe)
  assert_true(audit.findings.length() >= 1)
}
```

### 4. SAML 2.0 Single Logout (SLO) & Bidirectional SP Metadata

```mbt check
///|
test "roundtrip SP Metadata and SAML 2.0 Single Logout messages" {
  let sp : @moonsaml.SpMetadata = {
    entity_id: "https://sp.example.com/metadata",
    authn_requests_signed: true,
    want_assertions_signed: true,
    acs_services: [
      {
        binding: @moonsaml.BINDING_HTTP_POST,
        location: "https://sp.example.com/acs",
        index: Some(0),
        is_default: Some(true),
      },
    ],
    signing_cert_b64: None,
  }
  let parsed_sp = @moonsaml.parse_sp_metadata(@moonsaml.render_sp_metadata(sp))
  assert_eq(parsed_sp.entity_id, "https://sp.example.com/metadata")

  let slo_xml = @moonsaml.build_logout_request(
    id="_slo_doc_1",
    issue_instant_unix=1798027200L,
    issuer="https://sp.example.com/metadata",
    destination="https://idp.example.com/slo",
    name_id="alice@example.com",
    session_indexes=["_sess_1"],
  )
  let parsed_slo = @moonsaml.parse_logout_request(slo_xml)
  assert_eq(parsed_slo.name_id, "alice@example.com")
  assert_eq(parsed_slo.session_indexes, ["_sess_1"])
}
```

---

## CLI Usage (All 4 Targets)

```bash
# Run end-to-end Exc-C14N + HTTP-Redirect + SAML 2.0 + XSW3 demo on any backend:
moon run --target wasm-gc cmd/moonsaml -- demo
moon run --target wasm    cmd/moonsaml -- demo
moon run --target js      cmd/moonsaml -- demo
moon run --target native  cmd/moonsaml -- demo

# Canonicalize XML directly:
moon run cmd/moonsaml -- c14n exclusive '<a z="1" a="2"/>'

# Execute pure Sans-IO JSON API (works identically in native binary or `node moonsaml.js`):
moon run cmd/moonsaml -- eval-json '{"op":"c14n","xml":"<a z=\"1\" a=\"2\"/>","mode":"exclusive"}'
```

---

## Security Scope & Known Limitations

- **Supported (`v0.2.0`)**: SAML 2.0 Web Browser SSO & Single Logout (`AuthnRequest` + signed `AuthnRequest`, `Response`/`Assertion`, `LogoutRequest`/`LogoutResponse`, bidirectional IdP & SP Metadata, HTTP-POST, HTTP-Redirect), W3C Exc-C14N 1.0 & C14N 1.0/1.1, W3C XML-DSig 1.1 enveloped signatures with explicit `InclusiveNamespaces PrefixList` (RSA-SHA256/384/512, ECDSA P-256/P-384; SHA-1 disabled by default), formal Anti-XSW 1–8 & comment-injection defense.
- **Not in v0.2.0 scope**: XML Encryption (`xenc:EncryptedAssertion`), SOAP/Artifact back-channel bindings, X.509 CA chain / CRL / OCSP validation (SAML trusts pinned IdP/SP Metadata certificates directly per OASIS Metadata trust model), and stateful replay cache persistence (callers supply `seen_assertion_ids` and persist returned `assertion_id` per Sans-IO design).

---

## Verification & Third-Party Notices

- Run `moon test --target wasm-gc`, `wasm`, `js`, and `native` for full 4-backend verification.
- Independent external differential tests live in `scripts/oracle_verify.py` (Python `lxml` + `signxml` + `cryptography`) and `scripts/oracle_go/` (Go `goxmldsig`).
- Licensed under **Apache-2.0**. See `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`.
