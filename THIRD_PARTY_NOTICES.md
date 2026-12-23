# Third-Party Dependencies & Standards Attribution

`MoonSAML` is an original clean-room MoonBit implementation licensed under the **Apache License, Version 2.0** (verbatim text in [`LICENSE`](LICENSE)).

## 1. Runtime Ecosystem Dependencies (Declared via `moon.mod`, Not Vendored)

1. **`gaato/deflate` (`@0.4.1`)**
   - Repository: https://github.com/gaato/codecs.mbt
   - License: Apache-2.0
   - Role: Bounded RFC 1951 Raw DEFLATE compression and decompression for OASIS SAML 2.0 HTTP-Redirect binding payloads (protects against decompression bomb DoS via explicit output bounds).
2. **`moonbitstack/mooncrypt` (`@0.5.5`)**
   - Repository: https://github.com/moonbitstack/mooncrypt
   - License: Apache-2.0
   - Role: Pure-MoonBit zero-FFI cryptographic primitives (`hash/sha2`, `hash/sha1` for downgrade auditing, `rsa`, `sign/ecdsa`, `curve`, `asn1`, `key`) so `MoonSAML` does not reinvent low-level cryptographic or compression algorithms.

## 2. Open Technical Specifications Implemented (Clean-Room)

- **W3C Canonical XML Version 1.0 / 1.1**: https://www.w3.org/TR/xml-c14n/ & https://www.w3.org/TR/xml-c14n11/
- **W3C Exclusive XML Canonicalization Version 1.0 (RFC 3741)**: https://www.w3.org/TR/xml-exc-c14n/
- **W3C XML Signature Syntax and Processing Version 1.1 (XML-DSig)**: https://www.w3.org/TR/xmldsig-core1/
- **OASIS SAML 2.0 Core, Bindings, and Metadata**: https://docs.oasis-open.org/security/saml/v2.0/
- **XML Signature Wrapping (XSW 1–8) Security Literature**: Somorovsky et al., "On Breaking SAML: Be Whoever You Want to Be" (USENIX Security 2012).

## 3. Independent External Verification Oracles (Test-Only, Excluded from Package Archive)

- **Python `lxml` + `signxml` + `cryptography`** (executed locally via `scripts/oracle_verify.py` in git-ignored `release-local/py-oracle-venv/`).
- **Go `crewjam/saml` + `russellhaering/goxmldsig`** (executed in public CI `oracle-cross-check` job via `scripts/oracle_go/`).
- Neither Python nor Go oracle code or third-party dependencies are bundled in the Mooncakes package archive.
