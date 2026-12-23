// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
/// Library semantic version string.
pub fn version() -> String {
  "0.2.0"
}

///|
pub using @xml {
  XML_NAMESPACE_URI,
  XMLNS_NAMESPACE_URI,
  type Span,
  type XmlError,
  type NsDecl,
  type Attr,
  type MiscNode,
  type Node,
  type Element,
  type Document,
}

///|
/// Parses an XML 1.0 document with XXE/DTD hardening.
pub fn parse_xml(
  input : String,
  max_depth~ : Int32 = 256,
) -> @xml.Document raise @xml.XmlError {
  @xml.parse(input, max_depth~)
}

///|
pub using @c14n {
  URI_C14N_10,
  URI_C14N_10_WITH_COMMENTS,
  URI_EXC_C14N_10,
  URI_EXC_C14N_10_WITH_COMMENTS,
  URI_C14N_11,
  URI_C14N_11_WITH_COMMENTS,
  type C14nMode,
  type C14nOptions,
  parse_prefix_list,
  canonicalize_document,
  canonicalize_element,
}

///|
/// Parses a W3C C14N algorithm URI into `C14nOptions`.
pub fn c14n_options_from_uri(
  uri : String,
  inclusive_prefixes~ : Array[String] = [],
  excluded_element_ids~ : Array[Int32] = [],
) -> @c14n.C14nOptions? {
  @c14n.options_from_uri(uri, inclusive_prefixes~, excluded_element_ids~)
}

///|
pub using @xmldsig {
  DSIG_NS,
  EXC_C14N_NS,
  URI_ENVELOPED_SIGNATURE,
  URI_DIGEST_SHA256,
  URI_DIGEST_SHA384,
  URI_DIGEST_SHA512,
  URI_DIGEST_SHA1,
  URI_SIG_RSA_SHA256,
  URI_SIG_RSA_SHA384,
  URI_SIG_RSA_SHA512,
  URI_SIG_RSA_SHA1,
  URI_SIG_ECDSA_SHA256,
  URI_SIG_ECDSA_SHA384,
  type DigestAlgorithm,
  type SignatureAlgorithm,
  type DsigError,
  type VerifyOptions,
  type VerifiedSignature,
  type VerifyingKey,
  type SigningKey,
  type X509CertInfo,
  base64_encode,
  base64_decode,
  parse_x509_certificate_der,
  parse_x509_certificate_pem,
  parse_x509_certificate_base64,
  parse_verifying_key_pem,
  parse_signing_key_pem,
  verify_signature,
  sign_enveloped,
}

///|
pub using @security {
  type FindingKind,
  type SecurityFinding,
  type AuditReport,
  type SecurityError,
  type VerifiedSamlTree,
  verify_saml_response_tree,
  audit_saml_response,
}

///|
pub using @saml {
  SAMLP_NS,
  SAML_NS,
  MD_NS,
  BINDING_HTTP_POST,
  BINDING_HTTP_REDIRECT,
  STATUS_SUCCESS,
  NAMEID_EMAIL,
  NAMEID_PERSISTENT,
  NAMEID_TRANSIENT,
  NAMEID_UNSPECIFIED,
  type SamlError,
  type ServiceEndpoint,
  type CertSummary,
  type IdpMetadata,
  type SpMetadata,
  type RedirectPayload,
  type AuthnRequest,
  type LogoutRequest,
  type LogoutResponse,
  type ValidationPolicy,
  type VerifiedAssertion,
  parse_saml_timestamp,
  format_saml_timestamp,
  parse_idp_metadata,
  parse_sp_metadata,
  render_sp_metadata,
  render_idp_metadata,
  percent_encode,
  percent_decode,
  encode_post_payload,
  decode_post_payload,
  encode_redirect_query,
  decode_and_verify_redirect_query,
  build_authn_request,
  build_signed_authn_request,
  parse_authn_request,
  verify_signed_authn_request,
  build_logout_request,
  build_signed_logout_request,
  parse_logout_request,
  verify_logout_request,
  build_logout_response,
  build_signed_logout_response,
  parse_logout_response,
  verify_logout_response,
  verify_saml_response,
  build_signed_saml_response,
}

///|
/// Convenience helper: parses XML and canonicalizes it with Exclusive C14N 1.0.
pub fn canonicalize_xml_exclusive(
  xml_str : String,
  with_comments~ : Bool = false,
  inclusive_prefixes~ : Array[String] = [],
) -> String raise @xml.XmlError {
  let doc = @xml.parse(xml_str)
  @c14n.canonicalize_document(
    doc,
    opts=@c14n.C14nOptions::exclusive(with_comments~, inclusive_prefixes~),
  )
}
