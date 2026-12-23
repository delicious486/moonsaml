name = "delicious486/moonsaml"

version = "0.2.0"

readme = "README.mbt.md"

repository = "https://github.com/delicious486/moonsaml"

license = "Apache-2.0"

keywords = [
  "saml",
  "saml2",
  "sso",
  "xmldsig",
  "c14n",
  "exc-c14n",
  "xml-security",
  "xsw",
  "sans-io",
]

preferred_target = "wasm-gc"

description = "Pure cross-platform Sans-IO W3C Exc-C14N / XML-DSig engine, Anti-XSW (1-8) formal verifier, and OASIS SAML 2.0 protocol stack for MoonBit."

import {
  "gaato/deflate@0.4.1",
  "moonbitstack/mooncrypt@0.5.5",
}
