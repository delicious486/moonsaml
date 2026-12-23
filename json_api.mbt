// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
fn j_get_str(obj : Map[String, Json], key : String) -> String? {
  match obj.get(key) {
    Some(String(s)) => Some(s)
    _ => None
  }
}

///|
fn j_get_bool(obj : Map[String, Json], key : String, default : Bool) -> Bool {
  match obj.get(key) {
    Some(True) => true
    Some(False) => false
    _ => default
  }
}

///|
fn j_get_int64(obj : Map[String, Json], key : String, default : Int64) -> Int64 {
  match obj.get(key) {
    Some(Number(n, ..)) => n.to_int64()
    _ => default
  }
}

///|
fn j_get_str_array(obj : Map[String, Json], key : String) -> Array[String] {
  match obj.get(key) {
    Some(Array(items)) => {
      let out : Array[String] = []
      for it in items {
        match it {
          String(s) => out.push(s)
          _ => ()
        }
      }
      out
    }
    _ => []
  }
}

///|
fn parse_sig_alg_name(name : String) -> @xmldsig.SignatureAlgorithm? {
  match name.to_lower() {
    "rsa-sha256" | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" =>
      Some(RsaSha256)
    "rsa-sha384" | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" =>
      Some(RsaSha384)
    "rsa-sha512" | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" =>
      Some(RsaSha512)
    "rsa-sha1" | "http://www.w3.org/2000/09/xmldsig#rsa-sha1" => Some(RsaSha1)
    "ecdsa-sha256" | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" =>
      Some(EcdsaSha256)
    "ecdsa-sha384" | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" =>
      Some(EcdsaSha384)
    _ => None
  }
}

///|
fn parse_digest_alg_name(name : String) -> @xmldsig.DigestAlgorithm? {
  match name.to_lower() {
    "sha256" | "http://www.w3.org/2001/04/xmlenc#sha256" => Some(Sha256)
    "sha384" | "http://www.w3.org/2001/04/xmldsig-more#sha384" => Some(Sha384)
    "sha512" | "http://www.w3.org/2001/04/xmlenc#sha512" => Some(Sha512)
    "sha1" | "http://www.w3.org/2000/09/xmldsig#sha1" => Some(Sha1)
    _ => None
  }
}

///|
fn extract_trusted_keys_from_json(
  obj : Map[String, Json],
) -> Array[@xmldsig.VerifyingKey] raise @xmldsig.DsigError {
  let keys : Array[@xmldsig.VerifyingKey] = []
  match j_get_str(obj, "cert_pem") {
    Some(pem) if pem != "" =>
      keys.push(@xmldsig.parse_x509_certificate_pem(pem).verifying_key)
    _ => ()
  }
  match j_get_str(obj, "cert_b64") {
    Some(b64) if b64 != "" =>
      keys.push(@xmldsig.parse_x509_certificate_base64(b64).verifying_key)
    _ => ()
  }
  match j_get_str(obj, "pubkey_pem") {
    Some(pem) if pem != "" => keys.push(@xmldsig.parse_verifying_key_pem(pem))
    _ => ()
  }
  for pem in j_get_str_array(obj, "certs_pem") {
    if pem != "" {
      keys.push(@xmldsig.parse_x509_certificate_pem(pem).verifying_key)
    }
  }
  match j_get_str(obj, "idp_metadata_xml") {
    Some(meta_xml) if meta_xml != "" => {
      let meta = @saml.parse_idp_metadata(meta_xml) catch {
        err => raise @xmldsig.DsigError::InvalidCertificate(reason="\{err}")
      }
      for k in meta.verifying_keys() {
        keys.push(k)
      }
    }
    _ => ()
  }
  match j_get_str(obj, "sp_metadata_xml") {
    Some(meta_xml) if meta_xml != "" => {
      let sp_meta = @saml.parse_sp_metadata(meta_xml) catch {
        err => raise @xmldsig.DsigError::InvalidCertificate(reason="\{err}")
      }
      let vk_opt = sp_meta.verifying_key() catch {
        err => raise @xmldsig.DsigError::InvalidCertificate(reason="\{err}")
      }
      match vk_opt {
        Some(k) => keys.push(k)
        None => ()
      }
    }
    _ => ()
  }
  keys
}

///|
fn err_json(code : String, message : String, detail? : Json) -> String {
  let m : Map[String, Json] = Map([])
  m["ok"] = Json(false)
  m["error_code"] = Json(code)
  m["message"] = Json(message)
  match detail {
    Some(d) => m["detail"] = d
    None => ()
  }
  Json::object(m).stringify()
}

///|
/// Pure Sans-IO JSON command evaluator usable identically across native CLI,
/// Node.js/Browser JS, and WASM/WASM-GC runtimes.
///
/// Supported `"op"` values:
/// - `"c14n"`
/// - `"verify_dsig"`
/// - `"sign_enveloped"`
/// - `"audit_xsw"`
/// - `"verify_saml"`
/// - `"parse_metadata"`
/// - `"encode_redirect"`
/// - `"verify_redirect"`
/// - `"build_authn_request"`
pub fn eval_json_command(payload : String) -> String {
  let parsed = @json.parse(payload[:]) catch {
    err => return err_json("invalid_json", "JSON parse failed: \{err}")
  }
  let obj = match parsed {
    Object(m) => m
    _ => return err_json("invalid_json", "root JSON payload must be an object")
  }
  let op = match j_get_str(obj, "op") {
    Some(v) => v
    None => return err_json("missing_op", "missing required string field 'op'")
  }

  match op {
    "c14n" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let mode_str = j_get_str(obj, "mode").unwrap_or("exclusive")
      let with_comments = j_get_bool(obj, "with_comments", false)
      let inc_prefixes = j_get_str_array(obj, "inclusive_prefixes")
      let doc = @xml.parse(xml_str) catch {
        err => return err_json("xml_error", "\{err}", detail=Json(err))
      }
      let excluded_ids : Array[Int32] = []
      match j_get_str(obj, "exclude_id") {
        Some(eid) if eid != "" =>
          for el in doc.find_elements_by_id(eid) {
            excluded_ids.push(el.id)
          }
        _ => ()
      }
      let opts : @c14n.C14nOptions = if mode_str == "inclusive" {
        @c14n.C14nOptions::inclusive(
          with_comments~,
          excluded_element_ids=excluded_ids,
        )
      } else {
        @c14n.C14nOptions::exclusive(
          with_comments~,
          inclusive_prefixes=inc_prefixes,
          excluded_element_ids=excluded_ids,
        )
      }
      let out = match j_get_str(obj, "target_id") {
        Some(tid) if tid != "" => {
          let matches = doc.find_elements_by_id(tid)
          if matches.length() != 1 {
            return err_json(
              "target_id_error",
              "expected exactly 1 element with ID '\{tid}', found \{matches.length()}",
            )
          }
          @c14n.canonicalize_element(matches[0], doc~, opts~)
        }
        _ => @c14n.canonicalize_document(doc, opts~)
      }
      ({ "ok": Json(true), "canonical_xml": Json(out) } : Json).stringify()
    }
    "verify_dsig" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let allow_sha1 = j_get_bool(obj, "allow_sha1", false)
      let allow_embedded = j_get_bool(obj, "allow_embedded_key_info", false)
      let doc = @xml.parse(xml_str) catch {
        err => return err_json("xml_error", "\{err}", detail=Json(err))
      }
      let keys = extract_trusted_keys_from_json(obj) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let sigs = doc.find_elements_named("Signature", @xmldsig.DSIG_NS)
      if sigs.length() == 0 {
        return err_json("no_signature", "no ds:Signature found in document")
      }
      let opts = @xmldsig.VerifyOptions::new(
        keys,
        allow_sha1~,
        allow_embedded_key_info=allow_embedded,
      )
      let vs = @xmldsig.verify_signature(doc, sigs[0], opts) catch {
        err => return err_json("dsig_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "verified": Json(vs) } : Json).stringify()
    }
    "sign_enveloped" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let target_id = j_get_str(obj, "target_id").unwrap_or("")
      let priv_pem = match j_get_str(obj, "private_key_pem") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'private_key_pem'")
      }
      let sig_alg_str = j_get_str(obj, "sig_alg").unwrap_or("rsa-sha256")
      let dig_alg_str = j_get_str(obj, "digest_alg").unwrap_or("sha256")
      let cert_b64 = j_get_str(obj, "cert_b64").unwrap_or("")
      let inc_prefixes = j_get_str_array(obj, "inclusive_prefixes")
      let sig_alg = match parse_sig_alg_name(sig_alg_str) {
        Some(a) => a
        None =>
          return err_json("unsupported_alg", "unknown sig_alg '\{sig_alg_str}'")
      }
      let digest_alg = match parse_digest_alg_name(dig_alg_str) {
        Some(a) => a
        None =>
          return err_json(
            "unsupported_alg",
            "unknown digest_alg '\{dig_alg_str}'",
          )
      }
      let sk = @xmldsig.parse_signing_key_pem(priv_pem) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let signed = @xmldsig.sign_enveloped(
        xml_str,
        target_id,
        sk,
        sig_alg~,
        digest_alg~,
        cert_b64~,
        inclusive_prefixes=inc_prefixes,
      ) catch {
        err => return err_json("dsig_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "signed_xml": Json(signed) } : Json).stringify()
    }
    "audit_xsw" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let allow_sha1 = j_get_bool(obj, "allow_sha1", false)
      let req_resp_sig = j_get_bool(obj, "require_response_signed", false)
      let keys = extract_trusted_keys_from_json(obj) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let report = @security.audit_saml_response(
        xml_str,
        keys,
        allow_sha1~,
        require_response_signed=req_resp_sig,
      )
      ({ "ok": Json(true), "audit": Json(report) } : Json).stringify()
    }
    "verify_saml" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let keys = extract_trusted_keys_from_json(obj) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let policy = @saml.ValidationPolicy::new(
        trusted_keys=keys,
        expected_audience=j_get_str(obj, "expected_audience").unwrap_or(""),
        now_unix=j_get_int64(obj, "now_unix", 0L),
        expected_issuer?=j_get_str(obj, "expected_issuer"),
        expected_recipient?=j_get_str(obj, "expected_recipient"),
        expected_in_response_to?=j_get_str(obj, "expected_in_response_to"),
        clock_skew_secs=j_get_int64(obj, "clock_skew_secs", 60L),
        require_response_signed=j_get_bool(
          obj, "require_response_signed", false,
        ),
        allow_sha1=j_get_bool(obj, "allow_sha1", false),
        seen_assertion_ids=j_get_str_array(obj, "seen_assertion_ids"),
      )
      let assertion = @saml.verify_saml_response(xml_str, policy) catch {
        err => return err_json("saml_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "assertion": Json(assertion) } : Json).stringify()
    }
    "parse_metadata" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let meta = @saml.parse_idp_metadata(xml_str) catch {
        err => return err_json("metadata_error", "\{err}", detail=Json(err))
      }
      (
        {
          "ok": Json(true),
          "entity_id": Json(meta.entity_id),
          "want_authn_requests_signed": Json(meta.want_authn_requests_signed),
          "sso_services": Json(meta.sso_services),
          "cert_summaries": Json(meta.cert_summaries),
        } : Json).stringify()
    }
    "parse_sp_metadata" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let meta = @saml.parse_sp_metadata(xml_str) catch {
        err => return err_json("metadata_error", "\{err}", detail=Json(err))
      }
      let fp : Json = match meta.signing_cert_b64 {
        Some(b64) => {
          let info = @xmldsig.parse_x509_certificate_base64(b64) catch {
            err => return err_json("metadata_error", "\{err}", detail=Json(err))
          }
          Json(info.sha256_fingerprint_hex)
        }
        None => Json::null()
      }
      (
        {
          "ok": Json(true),
          "sp_metadata": Json(meta),
          "signing_cert_sha256_fingerprint_hex": fp,
        } : Json).stringify()
    }
    "encode_redirect" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let param_name = j_get_str(obj, "param_name").unwrap_or("SAMLRequest")
      let relay_state = j_get_str(obj, "relay_state").unwrap_or("")
      let sig_alg_str = j_get_str(obj, "sig_alg").unwrap_or("rsa-sha256")
      let sig_alg = match parse_sig_alg_name(sig_alg_str) {
        Some(a) => a
        None =>
          return err_json("unsupported_alg", "unknown sig_alg '\{sig_alg_str}'")
      }
      let sk_opt : @xmldsig.SigningKey? = match
        j_get_str(obj, "private_key_pem") {
        Some(pem) if pem != "" => {
          let sk = @xmldsig.parse_signing_key_pem(pem) catch {
            err => return err_json("key_error", "\{err}", detail=Json(err))
          }
          Some(sk)
        }
        _ => None
      }
      let query = @saml.encode_redirect_query(
        xml_str,
        param_name~,
        relay_state~,
        signing_key?=sk_opt,
        sig_alg~,
      ) catch {
        err => return err_json("binding_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "query": Json(query) } : Json).stringify()
    }
    "verify_redirect" => {
      let query = match j_get_str(obj, "query") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'query'")
      }
      let keys = extract_trusted_keys_from_json(obj) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let req_sig = j_get_bool(obj, "require_signature", false)
      let allow_sha1 = j_get_bool(obj, "allow_sha1", false)
      let decoded = @saml.decode_and_verify_redirect_query(
        query,
        trusted_keys=keys,
        require_signature=req_sig,
        allow_sha1~,
      ) catch {
        err => return err_json("binding_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "payload": Json(decoded) } : Json).stringify()
    }
    "build_authn_request" => {
      let xml_out = @saml.build_authn_request(
        id=j_get_str(obj, "id").unwrap_or("_req_1"),
        issue_instant_unix=j_get_int64(obj, "issue_instant_unix", 1798027200L),
        issuer=j_get_str(obj, "issuer").unwrap_or("https://sp.example.com"),
        destination=j_get_str(obj, "destination").unwrap_or(
          "https://idp.example.com/sso",
        ),
        acs_url=j_get_str(obj, "acs_url").unwrap_or(
          "https://sp.example.com/acs",
        ),
        force_authn=j_get_bool(obj, "force_authn", false),
      )
      ({ "ok": Json(true), "xml": Json(xml_out) } : Json).stringify()
    }
    "build_signed_authn_request" => {
      let priv_pem = match j_get_str(obj, "private_key_pem") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'private_key_pem'")
      }
      let sig_alg_str = j_get_str(obj, "sig_alg").unwrap_or("rsa-sha256")
      let sig_alg = match parse_sig_alg_name(sig_alg_str) {
        Some(a) => a
        None =>
          return err_json("unsupported_alg", "unknown sig_alg '\{sig_alg_str}'")
      }
      let sk = @xmldsig.parse_signing_key_pem(priv_pem) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let xml_out = @saml.build_signed_authn_request(
        id=j_get_str(obj, "id").unwrap_or("_req_1"),
        issue_instant_unix=j_get_int64(obj, "issue_instant_unix", 1798027200L),
        issuer=j_get_str(obj, "issuer").unwrap_or("https://sp.example.com"),
        destination=j_get_str(obj, "destination").unwrap_or(
          "https://idp.example.com/sso",
        ),
        acs_url=j_get_str(obj, "acs_url").unwrap_or(
          "https://sp.example.com/acs",
        ),
        signing_key=sk,
        force_authn=j_get_bool(obj, "force_authn", false),
        sig_alg~,
        cert_b64=j_get_str(obj, "cert_b64").unwrap_or(""),
      ) catch {
        err => return err_json("saml_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "xml": Json(xml_out) } : Json).stringify()
    }
    "verify_authn_request" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let keys = extract_trusted_keys_from_json(obj) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let req = @saml.verify_signed_authn_request(
        xml_str,
        keys,
        expected_issuer?=j_get_str(obj, "expected_issuer"),
        expected_destination?=j_get_str(obj, "expected_destination"),
        allow_sha1=j_get_bool(obj, "allow_sha1", false),
      ) catch {
        err => return err_json("saml_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "request": Json(req) } : Json).stringify()
    }
    "build_signed_logout_request" => {
      let priv_pem = match j_get_str(obj, "private_key_pem") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'private_key_pem'")
      }
      let sig_alg_str = j_get_str(obj, "sig_alg").unwrap_or("rsa-sha256")
      let sig_alg = match parse_sig_alg_name(sig_alg_str) {
        Some(a) => a
        None =>
          return err_json("unsupported_alg", "unknown sig_alg '\{sig_alg_str}'")
      }
      let sk = @xmldsig.parse_signing_key_pem(priv_pem) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let noa_opt : Int64? = match obj.get("not_on_or_after_unix") {
        Some(Number(n, ..)) => Some(n.to_int64())
        _ => None
      }
      let xml_out = @saml.build_signed_logout_request(
        id=j_get_str(obj, "id").unwrap_or("_slo_req_1"),
        issue_instant_unix=j_get_int64(obj, "issue_instant_unix", 1798027200L),
        issuer=j_get_str(obj, "issuer").unwrap_or("https://sp.example.com"),
        destination=j_get_str(obj, "destination").unwrap_or(
          "https://idp.example.com/slo",
        ),
        name_id=j_get_str(obj, "name_id").unwrap_or("alice@example.com"),
        signing_key=sk,
        session_indexes=j_get_str_array(obj, "session_indexes"),
        not_on_or_after_unix?=noa_opt,
        reason?=j_get_str(obj, "reason"),
        sig_alg~,
        cert_b64=j_get_str(obj, "cert_b64").unwrap_or(""),
      ) catch {
        err => return err_json("saml_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "xml": Json(xml_out) } : Json).stringify()
    }
    "verify_logout_request" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let keys = extract_trusted_keys_from_json(obj) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let req = @saml.verify_logout_request(
        xml_str,
        keys,
        expected_issuer?=j_get_str(obj, "expected_issuer"),
        expected_destination?=j_get_str(obj, "expected_destination"),
        now_unix=j_get_int64(obj, "now_unix", 0L),
        clock_skew_secs=j_get_int64(obj, "clock_skew_secs", 60L),
        allow_sha1=j_get_bool(obj, "allow_sha1", false),
      ) catch {
        err => return err_json("saml_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "logout_request": Json(req) } : Json).stringify()
    }
    "build_signed_logout_response" => {
      let priv_pem = match j_get_str(obj, "private_key_pem") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'private_key_pem'")
      }
      let sig_alg_str = j_get_str(obj, "sig_alg").unwrap_or("rsa-sha256")
      let sig_alg = match parse_sig_alg_name(sig_alg_str) {
        Some(a) => a
        None =>
          return err_json("unsupported_alg", "unknown sig_alg '\{sig_alg_str}'")
      }
      let sk = @xmldsig.parse_signing_key_pem(priv_pem) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let xml_out = @saml.build_signed_logout_response(
        id=j_get_str(obj, "id").unwrap_or("_slo_resp_1"),
        issue_instant_unix=j_get_int64(obj, "issue_instant_unix", 1798027200L),
        in_response_to=j_get_str(obj, "in_response_to").unwrap_or("_slo_req_1"),
        issuer=j_get_str(obj, "issuer").unwrap_or("https://idp.example.com"),
        destination=j_get_str(obj, "destination").unwrap_or(
          "https://sp.example.com/slo",
        ),
        signing_key=sk,
        status_code=j_get_str(obj, "status_code").unwrap_or(
          @saml.STATUS_SUCCESS,
        ),
        sig_alg~,
        cert_b64=j_get_str(obj, "cert_b64").unwrap_or(""),
      ) catch {
        err => return err_json("saml_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "xml": Json(xml_out) } : Json).stringify()
    }
    "verify_logout_response" => {
      let xml_str = match j_get_str(obj, "xml") {
        Some(v) => v
        None => return err_json("missing_field", "missing 'xml'")
      }
      let keys = extract_trusted_keys_from_json(obj) catch {
        err => return err_json("key_error", "\{err}", detail=Json(err))
      }
      let resp = @saml.verify_logout_response(
        xml_str,
        keys,
        expected_issuer?=j_get_str(obj, "expected_issuer"),
        expected_destination?=j_get_str(obj, "expected_destination"),
        expected_in_response_to?=j_get_str(obj, "expected_in_response_to"),
        require_success=j_get_bool(obj, "require_success", true),
        allow_sha1=j_get_bool(obj, "allow_sha1", false),
      ) catch {
        err => return err_json("saml_error", "\{err}", detail=Json(err))
      }
      ({ "ok": Json(true), "logout_response": Json(resp) } : Json).stringify()
    }
    _ => err_json("unknown_op", "unsupported op '\{op}'")
  }
}
