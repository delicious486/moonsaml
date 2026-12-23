# MoonSAML Acceptance Review

- **Review Date**: 2026-12-23
- **Project**: `MoonSAML` (`delicious486/moonsaml@0.2.0`, prior `v0.1.0` preserved)
- **Repository**: https://github.com/delicious486/moonsaml
- **Mooncakes**: https://mooncakes.io/docs/delicious486/moonsaml
- **Delivery Mode**: Pure Cross-Platform Sans-IO (Plan A — Local 4-Backend, Dual-Runtime Python Oracle, Remote GitHub Actions CI + Go Oracle, and Mooncakes `v0.1.0` Published)

---

## 1. Local Engineering & Verification Checklist (Completed)

| Dimension | Verdict | Notes / Evidence |
| :--- | :---: | :--- |
| **Pure Cross-Platform Sans-IO** | PASS | Zero FFI, zero OS-specific APIs, zero network/socket/clock side effects inside libraries. Identical execution across `wasm-gc`, `wasm`, `js`, and `native`. |
| **Hardened XML & Anti-XXE** | PASS | `xml/` unconditionally blocks `<!DOCTYPE>` and `<!ENTITY>`, duplicate attributes, unbound prefixes, and excessive nesting; preserves exact `Span` diagnostics; global duplicate-ID scanner and comment-injection detector verified. |
| **W3C C14N / Exc-C14N Compliance** | PASS | Explicit Unicode codepoint sorting (`lex_compare_unicode`), Inclusive & Exclusive C14N 1.0/1.1, `InclusiveNamespaces PrefixList` (`#default`), ancestor `xml:*` inheritance. 20/20 `lxml` byte-for-byte matches + 2 W3C normative subset vectors PASS. |
| **W3C XML-DSig 1.1 & Cryptography** | PASS | Bidirectional `signxml` + OpenSSL interop across RSA-2048 SHA-256/384/512, Inc/Exc C14N, ECDSA P-256/P-384; X.509 DER/PEM/Base64 SPKI & SHA-256 fingerprint extraction; constant-time digest compare; SHA-1 disabled by default with explicit opt-in verified. |
| **Formal Anti-XSW (1–8) & Verify-Then-Reparse** | PASS | Opaque `VerifiedSamlTree` prevents callers from reading unverified DOM nodes; 10/10 real `signxml`-signed weaponized payloads (Somorovsky XSW 1–8 + Comment Injection CVE-2017-11427 + XXE) flagged by `audit_saml_response` and rejected by `verify_saml_response`. |
| **OASIS SAML 2.0 Protocol & Bindings** | PASS | `AuthnRequest` + signed `AuthnRequest`, `Response`/`Assertion`, Single Logout (`LogoutRequest`/`LogoutResponse`), `ValidationPolicy` (audience, issuer, recipient, `InResponseTo`, `NotBefore`/`NotOnOrAfter` + clock skew, `StatusCode`, replay guard), bidirectional IdP/SP Metadata, HTTP-POST, and signed HTTP-Redirect (bounded Raw DEFLATE + RSA/ECDSA ASN.1 DER) verified bidirectionally against Python `zlib`/`cryptography`/`signxml`. |
| **Browser / JS Runtime Parity** | PASS | Full `scripts/oracle_verify.py` differential oracle suite passed 100% against the compiled JS bundle (`_build/js/release/build/cmd/moonsaml/moonsaml.js` on Node.js) as well as the native binary. |
| **Packaging & Independent Consumer** | PASS | `moon package` produced a clean 40-file archive (`delicious486-moonsaml-0.1.0.zip`). Extracted archive passed independent consumer `moon check --deny-warn` & `moon test` across all 4 targets importing all 6 public packages. |
| **Compliance & Hygiene** | PASS | `LICENSE` (Apache-2.0), `NOTICE`, `THIRD_PARTY_NOTICES.md` present; 2 pure-MoonBit Apache-2.0 deps audited; 0 sensitive leaks; `README.mbt.md` synced byte-for-byte to `README.md`. |

---

## 2. Remote Publication & CI Verification

- [x] Rename module to `delicious486/moonsaml` and set `repository = "https://github.com/delicious486/moonsaml"` in `moon.mod`.
- [x] Push `main` & tag `v0.1.0` (`3f2e3af`) to https://github.com/delicious486/moonsaml and verify `.github/workflows/ci.yml` (run https://github.com/delicious486/moonsaml/actions/runs/51331128076 ): `ubuntu-latest` PASS, `windows-latest` PASS, `Independent Differential Oracles (Python lxml/signxml + Go goxmldsig)` PASS (`macos-latest` queued in GitHub runner pool at recording time).
- [x] Publish `v0.1.0` to Mooncakes (`moon publish` -> `200 OK`, SHA-256 `104c088a884377e71a2636863ef92b96c5d9abd59791d15f3e7f998ca31a27bb`) and verify live index via `moon view delicious486/moonsaml@0.1.0 --json`, `moon search moonsaml`, and https://mooncakes.io/docs/delicious486/moonsaml (HTTP `200`).
- [x] Verify live Mooncakes registry consumer outside any `moon.work` (`moon update && moon add delicious486/moonsaml@0.1.0` -> imported all 6 public packages, verified `LICENSE`/`NOTICE`/`THIRD_PARTY_NOTICES.md` inside downloaded archive, passed `moon test` `1/1` on `wasm-gc`, `wasm`, `js`, `native`).
- [ ] Optional polish: publish a GitHub Release page for tag `v0.1.0` (`3f2e3af`) and wait for GitHub's shared `macos-latest` runner queue to finish; then complete formal contest registration on the contest portal (official review outcome belongs to the organizer).

---

## 3. Known Limitations & Non-Goals (v0.2.0)

- XML Encryption (`xenc:EncryptedAssertion`) and SOAP/Artifact back-channel bindings are out of scope for v0.2.0.
- X.509 certificate trust follows the standard SAML 2.0 IdP Metadata pinning model rather than PKIX CA chain / CRL / OCSP validation.
- Replay-cache storage is intentionally left to the host application (`ValidationPolicy.seen_assertion_ids` + returned `VerifiedAssertion.assertion_id`) to preserve pure Sans-IO portability across browsers, serverless edge workers, and native servers.
- Go independent oracle (`scripts/oracle_go/`) was verified live on GitHub Actions `ubuntu-latest` (`Independent Differential Oracles` job -> PASS).
