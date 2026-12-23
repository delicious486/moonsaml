# MoonSAML Verification & Test Evidence Summary

- **Verification Date**: 2026-12-23
- **Host Environment**: Windows (PowerShell 5.1, MSVC native toolchain)
- **MoonBit Toolchain**:
  - `moon`: `0.1.20261126`
  - `moonc`: `v1.0.0-rc1+3c0520448`
  - `moonrun`: `0.1.20261126`
- **External Oracle Runtimes**:
  - Node.js: `v22.15.0`
  - Python: `3.13.0` (`lxml 6.2.1` / `libxml2 2.11.9`, `signxml 5.6.1`, `cryptography 51.0.1`)
  - Go (`scripts/oracle_go/`): verified live on GitHub Actions `ubuntu-latest` (`Independent Differential Oracles` job -> PASS, run `51331128076`)

---

## 1. Separated Test Counts (No Conflation)

| Category | Count | Pass / Fail | Scope |
| :--- | ---: | :--- | :--- |
| MoonBit Unit Tests (`*_test.mbt`) | 23 | 23 / 0 | `xml`, `c14n`, `xmldsig` (incl. `InclusiveNamespaces`), `security`, `saml` (incl. SP Metadata, signed `AuthnRequest`, Single Logout), root facade |
| `README.mbt.md` Executable Doc Tests (`mbt check`) | 4 | 4 / 0 | Root package doc examples executed by `moon test` |
| **Total `moon test` per target** | **27** | **27 / 0** | Identical across `wasm-gc`, `wasm`, `js`, `native` |
| Extracted-Archive Independent Consumer Test | 1 | 1 / 0 | Standalone module importing all 6 public packages from unpacked `.zip` (`24/24` with member tests) |
| Live Mooncakes Registry Consumer (`moon add delicious486/moonsaml@0.1.0`) | 1 | 1 / 0 | Clean temp module outside any `moon.work`; verified SHA-256 `104c088a...` + `LICENSE`/`NOTICE`/`THIRD_PARTY_NOTICES.md` + all 6 public packages across `wasm-gc`/`wasm`/`js`/`native` |
| Python Independent Oracle — C14N (`lxml` + W3C vectors) | 22 | 22 / 0 | 20 byte-for-byte `lxml` cases + 2 W3C normative subset vectors (verified on both native `.exe` and JS `node`) |
| Python Independent Oracle — XML-DSig (`signxml` + OpenSSL) | 12 suites + 14 neg/opt-in | 100% PASS | 6 `signxml -> MoonSAML` + 6 `MoonSAML -> signxml` (incl. `InclusiveNamespaces PrefixList`) + tamper/wrong-key/SHA-1 checks (both native and JS) |
| Python Independent Oracle — SAML 2.0 & Weaponized Attacks | 10 attacks + 6 flows | 100% PASS | IdP & SP Metadata + X.509 SHA-256 + bidirectional HTTP-Redirect + signed `AuthnRequest` + Single Logout (`LogoutRequest`/`LogoutResponse`) + `signxml` SAML Response + XSW 1–8, Comment Injection, XXE (both native and JS) |
| Go Independent Oracle (`scripts/oracle_go/`) | 3 suites | 100% PASS (CI) | `goxmldsig` Exc-C14N + bidirectional RSA-SHA256 XML-DSig; passed on GitHub Actions `ubuntu-latest` (run `51331128076`) |

---

## 2. Four-Backend & Build Matrix

| Check | `wasm-gc` | `wasm` | `js` (Node.js) | `native` (MSVC) |
| :--- | :---: | :---: | :---: | :---: |
| `moon fmt --check` | PASS | PASS | PASS | PASS |
| `moon check --deny-warn` (0 warnings) | PASS | PASS | PASS | PASS |
| `moon test` (debug, 27/27) | PASS | PASS | PASS | PASS |
| `moon test --release` (27/27) | PASS | — | — | PASS |
| `moon build --release` (`cmd/moonsaml`) | — | — | PASS (`moonsaml.js`) | PASS (`moonsaml.exe`) |
| `moon run cmd/moonsaml -- demo` | PASS | PASS | PASS | PASS |
| Extracted `.zip` consumer `moon check --deny-warn` + `moon test` | PASS | PASS | PASS | PASS |
| Full Python differential oracle (`scripts/oracle_verify.py`) | — | — | PASS (100%) | PASS (100%) |

All four CLI `demo` executions produced byte-for-byte identical output across `wasm-gc`, `wasm`, `js`, and `native`:
- `[1] Exc-C14N`: `<n0:pdu xmlns:n0="http://a.example" a="2" z="1"><n1:item xmlns:n1="http://b.example"></n1:item></n0:pdu>`
- `[2] HTTP-Redirect AuthnRequest`: `signature_verified=true, relay_state=Some("/app/home")`
- `[3] Verified SAML Assertion`: `name_id=alice@corp.example, assertion_id=_assert_demo_1, response_signed=true, assertion_signed=true`
- `[4] Anti-XSW Audit (XSW3)`: `safe=false, findings=2, first=Xsw3SiblingUnsignedAssertion`

---

## 3. Notable Differential Findings Confirmed Against Specs

During differential testing against `lxml 6.2.1` (`libxml2 2.11.9`), two genuine specification-vs-wrapper divergences were uncovered and verified from first principles:
1. **RFC 3741 §3 `#default` in `InclusiveNamespaces PrefixList`**: `lxml`'s Cython `_convert_ns_prefixes` filters entries via `xmlDictExists(c_doc.dict, prefix)`, which drops `"#default"` because `"#default"` cannot be an XML Name in `c_doc.dict`. MoonSAML adheres strictly to RFC 3741 §3 and emits the in-scope default namespace when `#default` is listed; this is validated via a dedicated normative vector in `scripts/oracle_verify.py`.
2. **W3C C14N 1.0 §2.4 Document-Subset `xml:*` Inheritance**: `lxml`'s `etree.tostring(sub, method="c14n", exclusive=False)` detaches `sub` via `_fakeRootDoc`, omitting ancestor `xml:lang`/`xml:space` attributes. MoonSAML preserves full W3C C14N 1.0 §2.4 ancestor `xml:*` inheritance when `doc` is supplied to `canonicalize_element`, verified via its dedicated W3C normative vector while all 20 `lxml`-comparable cases match `lxml` byte-for-byte.

---

## 4. Codebase Size & Hygiene Scan

Excluded directories: `_build/`, `release-local/`, `.mooncakes/`, `.git/`.

| Category | Files | Physical Lines | Non-blank Non-comment SLOC |
| :--- | ---: | ---: | ---: |
| Library implementation (`.mbt`, 6 packages) | 14 | 6,641 | 5,761 |
| Cross-backend CLI (`cmd/moonsaml/main.mbt`) | 1 | 164 | 144 |
| Unit tests (`*_test.mbt`) | 6 | 1,139 | 982 |
| Generated public interfaces (`*.mbti`) | 7 | 887 | 589 |
| External differential oracles (`scripts/`) | 3 | 836 | 742 |
| **MoonBit Implementation + Tests Subtotal** | **21** | **7,944** | **6,887** |

- **Sensitive-data & Hygiene Scan**: **0 leaks** (0 Windows user paths, 0 personal emails, 0 tokens, 0 real private key blocks, 0 historical account identifiers, 0 relative path overrides).
- **`README.mbt.md` ↔ `README.md` Sync**: SHA-256 byte-for-byte match (`True`).
- **Package Archive (`v0.2.0`)**: `_build/publish/delicious486-moonsaml-0.2.0.zip` (41 distributable files, 86,886 bytes; excludes `docs/`, `scripts/`, `release-local/`, `.github/`, and proposal drafts).
