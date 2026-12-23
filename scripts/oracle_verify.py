#!/usr/bin/env python3
"""
Independent External Differential Oracle for MoonSAML.

Cross-verifies MoonSAML (compiled native or JS/WASM CLI via `eval-json`) against:
  1. lxml (libxml2) W3C Inclusive C14N 1.0 & Exclusive C14N 1.0 (RFC 3741) — byte-for-byte
  2. signxml + cryptography (OpenSSL) W3C XML-DSig 1.1 bidirectional signing/verification
     (RSA-2048 SHA-256/384/512, ECDSA P-256 SHA-256, ECDSA P-384 SHA-384, Exc-C14N & Inc-C14N)
  3. OASIS SAML 2.0 IdP Metadata, HTTP-Redirect (RFC 1951 raw DEFLATE + RSA/ECDSA DER query sig),
     and signed SAML 2.0 Response/Assertion verification + policy boundaries
  4. Real signxml-signed payloads weaponized into Somorovsky XSW 1-8, Comment Injection, and XXE

Usage:
  release-local/py-oracle-venv/Scripts/python.exe scripts/oracle_verify.py
"""

import base64
import datetime
import json
import os
import subprocess
import sys
import urllib.parse
import zlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import DigestAlgorithm, SignatureConstructionMethod, SignatureMethod, XMLSigner, XMLVerifier


def resolve_cli_cmd():
    env_bin = os.environ.get("MOONSAML_CLI")
    if env_bin:
        if env_bin.endswith((".js", ".mjs", ".cjs")):
            return ["node", env_bin]
        return [env_bin]
    root = Path(__file__).resolve().parent.parent
    native_rel = root / "_build" / "native" / "release" / "build" / "cmd" / "moonsaml" / "moonsaml.exe"
    if native_rel.exists():
        return [str(native_rel)]
    native_dbg = root / "_build" / "native" / "debug" / "build" / "cmd" / "moonsaml" / "moonsaml.exe"
    if native_dbg.exists():
        return [str(native_dbg)]
    return ["moon", "run", "cmd/moonsaml", "--"]


CLI_CMD = resolve_cli_cmd()


def call_moonsaml(payload: dict) -> dict:
    proc = subprocess.run(
        CLI_CMD + ["eval-json", json.dumps(payload, ensure_ascii=False)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"CLI exited {proc.returncode}: stderr={proc.stderr!r} stdout={proc.stdout!r}")
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(f"Empty CLI output: stderr={proc.stderr!r}")
    return json.loads(lines[-1])


def generate_self_signed_cert(priv_key, cn: str):
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime(2026, 12, 23, 0, 0, 0, tzinfo=datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(priv_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_b64 = base64.b64encode(cert_der).decode("ascii")
    priv_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return priv_pem, cert_pem, cert_b64, cert_der


def run_c14n_oracle():
    cases = [
        ("basic_attr_lex_order", '<doc z="1" a="2" attr="3" aa="4"><empty/></doc>', "exclusive", False, None, []),
        ("basic_inclusive", '<?xml version="1.0"?><doc xmlns:b="http://b" xmlns:a="http://a" xmlns="http://def" z="1" a="2" b:k="3" a:k="4"><empty/></doc>', "inclusive", False, None, []),
        ("exc_unused_ns_prune", '<n0:pdu xmlns:n0="http://a.ex" xmlns:n1="http://b.ex" xmlns:n2="http://c.ex"><n1:elem ID="e1" xmlns:n3="http://d.ex" x="1"><n1:child/></n1:elem></n0:pdu>', "exclusive", False, "e1", []),
        ("exc_prefix_list", '<n0:pdu xmlns:n0="http://a.ex" xmlns:n1="http://b.ex" xmlns:n2="http://c.ex"><n1:elem ID="e1" xmlns:n3="http://d.ex" x="1"><n1:child/></n1:elem></n0:pdu>', "exclusive", False, "e1", ["n2", "n3"]),
        ("exc_multi_prefix_list", '<n0:pdu xmlns:n0="http://a.ex" xmlns:n1="http://b.ex" xmlns:n2="http://c.ex"><n1:elem ID="e1" xmlns:n3="http://d.ex" x="1"><n1:child/></n1:elem></n0:pdu>', "exclusive", False, "e1", ["n0", "n2", "n3"]),
        ("default_ns_unbind", '<root xmlns="http://def.ex"><child xmlns=""><leaf/></child></root>', "exclusive", False, None, []),
        ("default_ns_rebind", '<root xmlns="http://a.ex"><mid xmlns="http://b.ex"><inner xmlns="http://a.ex"/></mid></root>', "exclusive", False, None, []),
        ("escaping_text_and_attrs", '<doc a="x&#x9;y&#xA;z&#xD;w&quot;&lt;&gt;&amp;">a &lt; b &gt; c &amp; d&#xD;e\n\tf</doc>', "exclusive", False, None, []),
        ("cdata_to_text", '<doc><![CDATA[1 < 2 & 3 > 0]]></doc>', "exclusive", False, None, []),
        ("comments_stripped", '<!-- top --><doc><!-- mid -->hello<!-- end --></doc><!-- bot -->', "exclusive", False, None, []),
        ("comments_preserved", '<!-- top --><doc><!-- mid -->hello<!-- end --></doc><!-- bot -->', "exclusive", True, None, []),
        ("pi_prolog_body_epilog", '<?pi1 a="1"?><doc><?pi2?><?pi3 data?></doc><?pi4 tail?>', "inclusive", False, None, []),
        ("attr_ws_normalization", '<doc a="line1\nline2\tline3\r\nline4"/>', "exclusive", False, None, []),
        ("ns_attr_sorting", '<doc xmlns:x="http://z.ex" xmlns:y="http://a.ex" x:b="1" y:b="2" b="3" x:a="4" y:a="5"/>', "exclusive", False, None, []),
        ("inclusive_subtree_inherits_unused_ns", '<outer xmlns:u="http://unused.ex" xmlns:a="http://a.ex"><inner ID="sub" a:k="1">hi</inner></outer>', "inclusive", False, "sub", []),
        ("exclusive_subtree_no_xml_inherit", '<outer xml:lang="en" xmlns:a="http://a.ex"><inner ID="sub" a:k="1">hi</inner></outer>', "exclusive", False, "sub", []),
        ("unicode_text_and_attrs", '<doc 乙="2" 甲="1">中文 &amp; 日本語 &lt;✓&gt;</doc>', "exclusive", False, None, []),
        ("saml_like_nested_ns", '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1"><saml:Assertion ID="_a1" Version="2.0"><saml:Issuer>https://idp.ex</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">u@ex.com</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>', "exclusive", False, "_a1", []),
        ("nested_same_prefix_rebind", '<p:a xmlns:p="http://1.ex"><p:b xmlns:p="http://2.ex"><p:c xmlns:p="http://1.ex"/></p:b></p:a>', "exclusive", False, None, []),
        ("inclusive_with_comments_subtree", '<r xmlns:u="http://unused.ex"><s ID="t1"><!-- keep -->ok</s></r>', "inclusive", True, "t1", []),
    ]

    for name, xml_str, mode, with_comments, target_id, inc_prefixes in cases:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, remove_comments=False)
        root = etree.fromstring(xml_str.encode("utf-8"), parser=parser)
        doc_tree = root.getroottree()
        if target_id:
            target_el = root.xpath(f"//*[@ID='{target_id}']")[0]
            ref_bytes = etree.tostring(
                target_el,
                method="c14n",
                exclusive=(mode == "exclusive"),
                with_comments=with_comments,
                inclusive_ns_prefixes=(inc_prefixes if (mode == "exclusive" and inc_prefixes) else None),
            )
        else:
            ref_bytes = etree.tostring(
                doc_tree,
                method="c14n",
                exclusive=(mode == "exclusive"),
                with_comments=with_comments,
                inclusive_ns_prefixes=(inc_prefixes if (mode == "exclusive" and inc_prefixes) else None),
            )
        ref_str = ref_bytes.decode("utf-8")

        res = call_moonsaml({
            "op": "c14n",
            "xml": xml_str,
            "mode": mode,
            "with_comments": with_comments,
            "target_id": target_id or "",
            "inclusive_prefixes": inc_prefixes,
        })
        if not res.get("ok"):
            raise AssertionError(f"C14N case {name} failed in MoonSAML: {res}")
        got_str = res["canonical_xml"]
        if got_str != ref_str:
            raise AssertionError(
                f"C14N mismatch on {name}:\n  lxml    : {ref_str!r}\n  moonsaml: {got_str!r}"
            )
    # RFC 3741 §3 normative `#default` InclusiveNamespaces PrefixList vector.
    # Note: lxml's Cython `_convert_ns_prefixes` filters prefixes through `xmlDictExists(c_doc.dict, p)`,
    # which drops `#default` because `#default` is not an XML Name in the document dictionary;
    # we verify RFC 3741's exact normative output directly here.
    def_res = call_moonsaml({
        "op": "c14n",
        "xml": '<root xmlns="http://def.ex" xmlns:a="http://a.ex"><a:sub ID="s1"><inner/></a:sub></root>',
        "mode": "exclusive",
        "with_comments": False,
        "target_id": "s1",
        "inclusive_prefixes": ["#default"],
    })
    expected_def = '<a:sub xmlns="http://def.ex" xmlns:a="http://a.ex" ID="s1"><inner></inner></a:sub>'
    if not def_res.get("ok") or def_res["canonical_xml"] != expected_def:
        raise AssertionError(f"RFC 3741 #default PrefixList mismatch: got={def_res!r}, expected={expected_def!r}")
    # W3C C14N 1.0 §2.4 normative document-subset `xml:*` ancestor inheritance vector.
    # Note: lxml's `etree.tostring(sub, method="c14n")` wraps `sub` in `_fakeRootDoc`, detaching its parent
    # before invoking libxml2; MoonSAML implements full W3C C14N 1.0 §2.4 ancestor `xml:*` inheritance.
    xml_attr_res = call_moonsaml({
        "op": "c14n",
        "xml": '<outer xml:lang="en" xml:space="preserve" xmlns:a="http://a.ex"><inner ID="sub" a:k="1">hi</inner></outer>',
        "mode": "inclusive",
        "with_comments": False,
        "target_id": "sub",
        "inclusive_prefixes": [],
    })
    expected_xml_attr = '<inner xmlns:a="http://a.ex" ID="sub" a:k="1" xml:lang="en" xml:space="preserve">hi</inner>'
    if not xml_attr_res.get("ok") or xml_attr_res["canonical_xml"] != expected_xml_attr:
        raise AssertionError(f"W3C C14N 1.0 §2.4 xml:* inheritance mismatch: got={xml_attr_res!r}")
    print(f"C14N ORACLE PASS: {len(cases)}/{len(cases)} cases matched lxml byte-for-byte + 2 W3C normative subset vectors PASS (0 mismatches)")


def run_xmldsig_oracle(rsa_bundle, ec256_bundle, ec384_bundle):
    rsa_priv_key, rsa_priv_pem, rsa_cert_pem, rsa_cert_b64, _ = rsa_bundle
    ec256_priv_key, ec256_priv_pem, ec256_cert_pem, ec256_cert_b64, _ = ec256_bundle
    ec384_priv_key, ec384_priv_pem, ec384_cert_pem, ec384_cert_b64, _ = ec384_bundle

    # Direction A: signxml signs -> MoonSAML verifies
    dir_a_configs = [
        ("rsa_sha256_exc", rsa_priv_pem, rsa_cert_pem, SignatureMethod.RSA_SHA256, DigestAlgorithm.SHA256, "http://www.w3.org/2001/10/xml-exc-c14n#"),
        ("rsa_sha384_exc", rsa_priv_pem, rsa_cert_pem, SignatureMethod.RSA_SHA384, DigestAlgorithm.SHA384, "http://www.w3.org/2001/10/xml-exc-c14n#"),
        ("rsa_sha512_exc", rsa_priv_pem, rsa_cert_pem, SignatureMethod.RSA_SHA512, DigestAlgorithm.SHA512, "http://www.w3.org/2001/10/xml-exc-c14n#"),
        ("rsa_sha256_inc", rsa_priv_pem, rsa_cert_pem, SignatureMethod.RSA_SHA256, DigestAlgorithm.SHA256, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"),
        ("ecdsa_p256_exc", ec256_priv_pem, ec256_cert_pem, SignatureMethod.ECDSA_SHA256, DigestAlgorithm.SHA256, "http://www.w3.org/2001/10/xml-exc-c14n#"),
        ("ecdsa_p384_exc", ec384_priv_pem, ec384_cert_pem, SignatureMethod.ECDSA_SHA384, DigestAlgorithm.SHA384, "http://www.w3.org/2001/10/xml-exc-c14n#"),
    ]
    sample_xml = (
        '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_dsig_a1" Version="2.0">'
        '<saml:Issuer>https://idp.example.com</saml:Issuer>'
        '<saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>'
        '</saml:Assertion>'
    )
    for label, priv_pem, cert_pem, sig_m, dig_m, c14n_alg in dir_a_configs:
        root = etree.fromstring(sample_xml.encode("utf-8"))
        signed_el = XMLSigner(
            method=SignatureConstructionMethod.enveloped,
            signature_algorithm=sig_m,
            digest_algorithm=dig_m,
            c14n_algorithm=c14n_alg,
        ).sign(root, key=priv_pem.encode("ascii"), cert=cert_pem.encode("ascii"), reference_uri="#_dsig_a1")
        signed_xml = etree.tostring(signed_el, encoding="unicode")
        res = call_moonsaml({"op": "verify_dsig", "xml": signed_xml, "cert_pem": cert_pem})
        if not res.get("ok"):
            raise AssertionError(f"Direction A ({label}) failed in MoonSAML: {res}")

        # Negative: wrong cert must fail
        other_cert = ec256_cert_pem if cert_pem == rsa_cert_pem else rsa_cert_pem
        bad_key = call_moonsaml({"op": "verify_dsig", "xml": signed_xml, "cert_pem": other_cert})
        if bad_key.get("ok"):
            raise AssertionError(f"Direction A ({label}) accepted wrong cert!")

        # Negative: tampered text must fail DigestMismatch
        tampered = signed_xml.replace("alice@example.com", "mallory@example.com")
        bad_dig = call_moonsaml({"op": "verify_dsig", "xml": tampered, "cert_pem": cert_pem})
        if bad_dig.get("ok") or "DigestMismatch" not in bad_dig.get("message", ""):
            raise AssertionError(f"Direction A ({label}) failed to reject tampered digest: {bad_dig}")

    # Negative + opt-in check: build a cryptographically valid RSA-SHA1 signature with OpenSSL/cryptography
    # (signxml >=5 refuses to sign SHA-1). MoonSAML must reject it by default with InsecureAlgorithm,
    # and accept it only when allow_sha1=True is explicitly requested.
    import hashlib
    sha1_target_c14n = etree.tostring(etree.fromstring(sample_xml.encode("utf-8")), method="c14n", exclusive=True)
    sha1_digest_b64 = base64.b64encode(hashlib.sha1(sha1_target_c14n).digest()).decode("ascii")
    signed_info_xml = (
        '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"></ds:SignatureMethod>'
        '<ds:Reference URI="#_dsig_a1">'
        '<ds:Transforms>'
        '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>'
        '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>'
        '</ds:Transforms>'
        '<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></ds:DigestMethod>'
        f'<ds:DigestValue>{sha1_digest_b64}</ds:DigestValue>'
        '</ds:Reference>'
        '</ds:SignedInfo>'
    )
    sha1_sig_b64 = base64.b64encode(
        rsa_priv_key.sign(signed_info_xml.encode("utf-8"), padding.PKCS1v15(), hashes.SHA1())
    ).decode("ascii")
    sha1_sig_block = (
        f'<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info_xml}'
        f'<ds:SignatureValue>{sha1_sig_b64}</ds:SignatureValue></ds:Signature>'
    )
    sha1_signed_xml = sample_xml.replace("</saml:Issuer>", f"</saml:Issuer>{sha1_sig_block}", 1)
    sha1_res = call_moonsaml({"op": "verify_dsig", "xml": sha1_signed_xml, "cert_pem": rsa_cert_pem})
    if sha1_res.get("ok") or "InsecureAlgorithm" not in sha1_res.get("message", ""):
        raise AssertionError(f"Expected InsecureAlgorithm on SHA-1, got: {sha1_res}")
    sha1_opt_in = call_moonsaml({"op": "verify_dsig", "xml": sha1_signed_xml, "cert_pem": rsa_cert_pem, "allow_sha1": True})
    if not sha1_opt_in.get("ok"):
        raise AssertionError(f"Expected explicit allow_sha1=True to verify valid OpenSSL RSA-SHA1 signature, got: {sha1_opt_in}")

    # Direction B: MoonSAML signs -> signxml verifies
    dir_b_configs = [
        ("moonsaml_rsa_sha256", rsa_priv_pem, rsa_cert_pem, rsa_cert_b64, "rsa-sha256", "sha256"),
        ("moonsaml_rsa_sha384", rsa_priv_pem, rsa_cert_pem, rsa_cert_b64, "rsa-sha384", "sha384"),
        ("moonsaml_rsa_sha512", rsa_priv_pem, rsa_cert_pem, rsa_cert_b64, "rsa-sha512", "sha512"),
        ("moonsaml_ecdsa_p256", ec256_priv_pem, ec256_cert_pem, ec256_cert_b64, "ecdsa-sha256", "sha256"),
        ("moonsaml_ecdsa_p384", ec384_priv_pem, ec384_cert_pem, ec384_cert_b64, "ecdsa-sha384", "sha384"),
    ]
    for label, priv_pem, cert_pem, cert_b64, sig_alg, dig_alg in dir_b_configs:
        sres = call_moonsaml({
            "op": "sign_enveloped",
            "xml": sample_xml,
            "target_id": "_dsig_a1",
            "private_key_pem": priv_pem,
            "sig_alg": sig_alg,
            "digest_alg": dig_alg,
            "cert_b64": cert_b64,
        })
        if not sres.get("ok"):
            raise AssertionError(f"Direction B ({label}) MoonSAML sign failed: {sres}")
        signed_xml = sres["signed_xml"]
        verified = XMLVerifier().verify(
            signed_xml.encode("utf-8"),
            x509_cert=cert_pem.encode("ascii"),
            expect_references=1,
            id_attribute="ID",
        )
        if verified.signed_xml.get("ID") != "_dsig_a1":
            raise AssertionError(f"Direction B ({label}) signxml returned wrong signed element")

    # Direction B with explicit InclusiveNamespaces PrefixList (SAML xsi:type="xs:string") -> signxml verifies
    typed_xml = (
        '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
        'xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'ID="_dsig_pfx1" Version="2.0"><saml:Issuer>https://idp.example.com</saml:Issuer>'
        '<saml:AttributeStatement><saml:Attribute Name="role">'
        '<saml:AttributeValue xsi:type="xs:string">engineer</saml:AttributeValue>'
        '</saml:Attribute></saml:AttributeStatement></saml:Assertion>'
    )
    pfx_res = call_moonsaml({
        "op": "sign_enveloped",
        "xml": typed_xml,
        "target_id": "_dsig_pfx1",
        "private_key_pem": rsa_priv_pem,
        "sig_alg": "rsa-sha256",
        "digest_alg": "sha256",
        "cert_b64": rsa_cert_b64,
        "inclusive_prefixes": ["xs", "xsi"],
    })
    if not pfx_res.get("ok") or 'PrefixList="xs xsi"' not in pfx_res["signed_xml"]:
        raise AssertionError(f"InclusiveNamespaces sign_enveloped failed: {pfx_res}")
    pfx_verified = XMLVerifier().verify(
        pfx_res["signed_xml"].encode("utf-8"),
        x509_cert=rsa_cert_pem.encode("ascii"),
        expect_references=1,
        id_attribute="ID",
    )
    if pfx_verified.signed_xml.get("ID") != "_dsig_pfx1":
        raise AssertionError("signxml failed on MoonSAML InclusiveNamespaces signed XML")
    # Also confirm MoonSAML verifies its own InclusiveNamespaces signature back
    pfx_self = call_moonsaml({"op": "verify_dsig", "xml": pfx_res["signed_xml"], "cert_pem": rsa_cert_pem})
    if not pfx_self.get("ok") or pfx_self["verified"]["inclusive_prefixes"] != ["xs", "xsi"]:
        raise AssertionError(f"MoonSAML verify_dsig lost inclusive_prefixes: {pfx_self}")

    print(
        f"XML-DSIG ORACLE PASS: {len(dir_a_configs)} signxml->MoonSAML + "
        f"{len(dir_b_configs) + 1} MoonSAML->signxml bidirectional suites (incl. InclusiveNamespaces PrefixList) + SHA-1/tamper/wrong-key checks PASS"
    )


def run_saml_and_xsw_oracle(rsa_bundle, ec256_bundle):
    rsa_priv_key, rsa_priv_pem, rsa_cert_pem, rsa_cert_b64, rsa_cert_der = rsa_bundle
    ec256_priv_key, ec256_priv_pem, ec256_cert_pem, ec256_cert_b64, _ = ec256_bundle
    now = 1798027200  # 2026-12-23T12:00:00Z

    # 1. IdP Metadata parsing
    idp_meta_xml = (
        '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.com">'
        '<md:IDPSSODescriptor WantAuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{rsa_cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
        '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso/post"/>'
        '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso/redirect"/>'
        '</md:IDPSSODescriptor></md:EntityDescriptor>'
    )
    mres = call_moonsaml({"op": "parse_metadata", "xml": idp_meta_xml})
    if not mres.get("ok") or mres["entity_id"] != "https://idp.example.com" or len(mres["cert_summaries"]) != 1:
        raise AssertionError(f"Metadata parse failed: {mres}")
    import hashlib
    expected_fp = hashlib.sha256(rsa_cert_der).hexdigest()
    if mres["cert_summaries"][0]["sha256_fingerprint_hex"] != expected_fp:
        raise AssertionError("X.509 SHA-256 fingerprint mismatch")

    # 1b. SP Metadata parsing with signing cert + encryption cert ignored
    sp_meta_xml = (
        '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://sp.example.com/metadata">'
        '<md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{rsa_cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
        f'<md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{ec256_cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
        '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="0" isDefault="true"/>'
        '</md:SPSSODescriptor></md:EntityDescriptor>'
    )
    sp_mres = call_moonsaml({"op": "parse_sp_metadata", "xml": sp_meta_xml})
    if (
        not sp_mres.get("ok")
        or sp_mres["sp_metadata"]["entity_id"] != "https://sp.example.com/metadata"
        or sp_mres["sp_metadata"]["authn_requests_signed"] is not True
        or sp_mres["signing_cert_sha256_fingerprint_hex"] != expected_fp
        or len(sp_mres["sp_metadata"]["acs_services"]) != 1
    ):
        raise AssertionError(f"SP Metadata parse failed: {sp_mres}")

    # 1c. Enveloped-signed AuthnRequest bidirectional (MoonSAML <-> signxml via SP Metadata)
    sreq_res = call_moonsaml({
        "op": "build_signed_authn_request",
        "id": "_req_signed_post_1",
        "issue_instant_unix": now,
        "issuer": "https://sp.example.com/metadata",
        "destination": "https://idp.example.com/sso/post",
        "acs_url": "https://sp.example.com/acs",
        "private_key_pem": rsa_priv_pem,
        "sig_alg": "rsa-sha256",
        "cert_b64": rsa_cert_b64,
    })
    if not sreq_res.get("ok"):
        raise AssertionError(f"build_signed_authn_request failed: {sreq_res}")
    # Verify MoonSAML's signed AuthnRequest with independent signxml
    sreq_sx = XMLVerifier().verify(
        sreq_res["xml"].encode("utf-8"),
        x509_cert=rsa_cert_pem.encode("ascii"),
        expect_references=1,
        id_attribute="ID",
    )
    if sreq_sx.signed_xml.get("ID") != "_req_signed_post_1":
        raise AssertionError("signxml returned wrong ID for MoonSAML signed AuthnRequest")
    # Verify MoonSAML verifies it using sp_metadata_xml
    vreq_res = call_moonsaml({
        "op": "verify_authn_request",
        "xml": sreq_res["xml"],
        "sp_metadata_xml": sp_meta_xml,
        "expected_issuer": "https://sp.example.com/metadata",
        "expected_destination": "https://idp.example.com/sso/post",
    })
    if not vreq_res.get("ok") or vreq_res["request"]["id"] != "_req_signed_post_1":
        raise AssertionError(f"verify_authn_request via SP metadata failed: {vreq_res}")
    # Negative: tampered signed AuthnRequest must fail
    vreq_bad = call_moonsaml({
        "op": "verify_authn_request",
        "xml": sreq_res["xml"].replace("https://sp.example.com/acs", "https://attacker.example/acs"),
        "sp_metadata_xml": sp_meta_xml,
    })
    if vreq_bad.get("ok"):
        raise AssertionError("verify_authn_request accepted tampered ACS URL!")

    # 1d. SAML 2.0 Single Logout (SLO) bidirectional (MoonSAML <-> signxml)
    slo_req_res = call_moonsaml({
        "op": "build_signed_logout_request",
        "id": "_slo_oracle_req_1",
        "issue_instant_unix": now,
        "issuer": "https://sp.example.com/metadata",
        "destination": "https://idp.example.com/slo",
        "name_id": "alice@corp.example",
        "session_indexes": ["_sess_oracle_1"],
        "not_on_or_after_unix": now + 300,
        "private_key_pem": rsa_priv_pem,
        "sig_alg": "rsa-sha256",
        "cert_b64": rsa_cert_b64,
    })
    if not slo_req_res.get("ok"):
        raise AssertionError(f"build_signed_logout_request failed: {slo_req_res}")
    XMLVerifier().verify(
        slo_req_res["xml"].encode("utf-8"),
        x509_cert=rsa_cert_pem.encode("ascii"),
        expect_references=1,
        id_attribute="ID",
    )
    vslo_req = call_moonsaml({
        "op": "verify_logout_request",
        "xml": slo_req_res["xml"],
        "sp_metadata_xml": sp_meta_xml,
        "expected_issuer": "https://sp.example.com/metadata",
        "expected_destination": "https://idp.example.com/slo",
        "now_unix": now,
    })
    if not vslo_req.get("ok") or vslo_req["logout_request"]["name_id"] != "alice@corp.example":
        raise AssertionError(f"verify_logout_request failed: {vslo_req}")

    slo_resp_res = call_moonsaml({
        "op": "build_signed_logout_response",
        "id": "_slo_oracle_resp_1",
        "issue_instant_unix": now,
        "in_response_to": "_slo_oracle_req_1",
        "issuer": "https://idp.example.com",
        "destination": "https://sp.example.com/slo",
        "private_key_pem": rsa_priv_pem,
        "sig_alg": "rsa-sha256",
        "cert_b64": rsa_cert_b64,
    })
    if not slo_resp_res.get("ok"):
        raise AssertionError(f"build_signed_logout_response failed: {slo_resp_res}")
    XMLVerifier().verify(
        slo_resp_res["xml"].encode("utf-8"),
        x509_cert=rsa_cert_pem.encode("ascii"),
        expect_references=1,
        id_attribute="ID",
    )
    vslo_resp = call_moonsaml({
        "op": "verify_logout_response",
        "xml": slo_resp_res["xml"],
        "idp_metadata_xml": idp_meta_xml,
        "expected_issuer": "https://idp.example.com",
        "expected_destination": "https://sp.example.com/slo",
        "expected_in_response_to": "_slo_oracle_req_1",
    })
    if not vslo_resp.get("ok") or vslo_resp["logout_response"]["id"] != "_slo_oracle_resp_1":
        raise AssertionError(f"verify_logout_response failed: {vslo_resp}")

    # 2. HTTP-Redirect bidirectional (Python raw DEFLATE + RSA/ECDSA DER <-> MoonSAML)
    req_res = call_moonsaml({
        "op": "build_authn_request",
        "id": "_req_oracle_1",
        "issue_instant_unix": now,
        "issuer": "https://sp.example.com/metadata",
        "destination": "https://idp.example.com/sso/redirect",
        "acs_url": "https://sp.example.com/acs",
    })
    req_xml = req_res["xml"]
    # Python -> MoonSAML (RSA-SHA256)
    co = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    deflated = co.compress(req_xml.encode("utf-8")) + co.flush()
    sig_alg_uri = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    q_base = (
        "SAMLRequest=" + urllib.parse.quote(base64.b64encode(deflated).decode("ascii"), safe="")
        + "&RelayState=" + urllib.parse.quote("/settings?x=1&y=2", safe="")
        + "&SigAlg=" + urllib.parse.quote(sig_alg_uri, safe="")
    )
    py_sig = rsa_priv_key.sign(q_base.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    full_q = q_base + "&Signature=" + urllib.parse.quote(base64.b64encode(py_sig).decode("ascii"), safe="")
    vres = call_moonsaml({
        "op": "verify_redirect",
        "query": "https://idp.example.com/sso/redirect?" + full_q,
        "cert_pem": rsa_cert_pem,
        "require_signature": True,
    })
    if not vres.get("ok") or not vres["payload"]["signature_verified"] or vres["payload"]["xml"] != req_xml:
        raise AssertionError(f"Python->MoonSAML HTTP-Redirect failed: {vres}")

    # MoonSAML -> Python (ECDSA P-256 DER + raw DEFLATE)
    eres = call_moonsaml({
        "op": "encode_redirect",
        "xml": req_xml,
        "relay_state": "/home",
        "private_key_pem": ec256_priv_pem,
        "sig_alg": "ecdsa-sha256",
    })
    if not eres.get("ok"):
        raise AssertionError(f"MoonSAML encode_redirect failed: {eres}")
    mq = eres["query"]
    parts = dict(kv.split("=", 1) for kv in mq.split("&"))
    signed_str = f"SAMLRequest={parts['SAMLRequest']}&RelayState={parts['RelayState']}&SigAlg={parts['SigAlg']}"
    sig_der = base64.b64decode(urllib.parse.unquote(parts["Signature"]))
    ec256_priv_key.public_key().verify(sig_der, signed_str.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    inflated_xml = zlib.decompress(base64.b64decode(urllib.parse.unquote(parts["SAMLRequest"])), -15).decode("utf-8")
    if inflated_xml != req_xml:
        raise AssertionError("MoonSAML->Python HTTP-Redirect inflated XML mismatch")

    # 3. Real signxml-signed SAML 2.0 Response verified via IdP Metadata
    def make_assertion_xml(aid: str, name_id: str) -> str:
        return (
            f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="2026-12-23T12:00:00Z">'
            '<saml:Issuer>https://idp.example.com</saml:Issuer>'
            f'<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</saml:NameID>'
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            '<saml:SubjectConfirmationData InResponseTo="_req_oracle_1" NotOnOrAfter="2026-12-23T12:05:00Z" Recipient="https://sp.example.com/acs"/>'
            '</saml:SubjectConfirmation></saml:Subject>'
            '<saml:Conditions NotBefore="2026-12-23T11:59:00Z" NotOnOrAfter="2026-12-23T12:05:00Z">'
            '<saml:AudienceRestriction><saml:Audience>https://sp.example.com/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
            f'<saml:AuthnStatement AuthnInstant="2026-12-23T12:00:00Z" SessionIndex="{aid}"><saml:AuthnContext>'
            '<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>'
            '</saml:AuthnContext></saml:AuthnStatement>'
            '<saml:AttributeStatement><saml:Attribute Name="roles"><saml:AttributeValue>staff</saml:AttributeValue><saml:AttributeValue>reviewer</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>'
            '</saml:Assertion>'
        )

    def make_resp_xml(rid: str, inner: str) -> str:
        return (
            f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
            f'ID="{rid}" Version="2.0" IssueInstant="2026-12-23T12:00:00Z" Destination="https://sp.example.com/acs" InResponseTo="_req_oracle_1">'
            '<saml:Issuer>https://idp.example.com</saml:Issuer>'
            '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
            f'{inner}</samlp:Response>'
        )

    legit_assert_el = XMLSigner(
        method=SignatureConstructionMethod.enveloped,
        signature_algorithm=SignatureMethod.RSA_SHA256,
        digest_algorithm=DigestAlgorithm.SHA256,
        c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    ).sign(
        etree.fromstring(make_assertion_xml("_a_legit", "alice@corp.example").encode("utf-8")),
        key=rsa_priv_pem.encode("ascii"),
        cert=rsa_cert_pem.encode("ascii"),
        reference_uri="#_a_legit",
    )
    legit_assert_signed = etree.tostring(legit_assert_el, encoding="unicode")
    legit_resp_signed_assert = make_resp_xml("_r_legit", legit_assert_signed)

    legit_resp_root_el = XMLSigner(
        method=SignatureConstructionMethod.enveloped,
        signature_algorithm=SignatureMethod.RSA_SHA256,
        digest_algorithm=DigestAlgorithm.SHA256,
        c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
    ).sign(
        etree.fromstring(make_resp_xml("_r_root_signed", make_assertion_xml("_a_inside_r", "alice@corp.example")).encode("utf-8")),
        key=rsa_priv_pem.encode("ascii"),
        cert=rsa_cert_pem.encode("ascii"),
        reference_uri="#_r_root_signed",
    )
    legit_resp_root_signed = etree.tostring(legit_resp_root_el, encoding="unicode")

    s_ok = call_moonsaml({
        "op": "verify_saml",
        "xml": legit_resp_signed_assert,
        "idp_metadata_xml": idp_meta_xml,
        "expected_audience": "https://sp.example.com/metadata",
        "expected_issuer": "https://idp.example.com",
        "expected_recipient": "https://sp.example.com/acs",
        "expected_in_response_to": "_req_oracle_1",
        "now_unix": now,
    })
    if not s_ok.get("ok") or s_ok["assertion"]["name_id"] != "alice@corp.example":
        raise AssertionError(f"SAML verify via IdP Metadata failed: {s_ok}")
    if s_ok["assertion"]["attributes"].get("roles") != ["staff", "reviewer"]:
        raise AssertionError(f"Multi-valued attributes mismatch: {s_ok}")

    # 4. Weaponize real signxml-signed payloads into XSW 1-8 + Comment Injection + XXE
    evil_assert = make_assertion_xml("_a_evil", "admin@corp.example")
    evil_dup_id = make_assertion_xml("_a_legit", "admin@corp.example")
    comment_signed = etree.tostring(
        XMLSigner(
            method=SignatureConstructionMethod.enveloped,
            signature_algorithm=SignatureMethod.RSA_SHA256,
            digest_algorithm=DigestAlgorithm.SHA256,
            c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
        ).sign(
            etree.fromstring(make_assertion_xml("_a_cmt", "admin@corp.example<!--.evil.com-->").encode("utf-8")),
            key=rsa_priv_pem.encode("ascii"),
            cert=rsa_cert_pem.encode("ascii"),
            reference_uri="#_a_cmt",
        ),
        encoding="unicode",
    )

    attacks = [
        ("XSW1", make_resp_xml("_xsw1", f"<samlp:Extensions>{legit_resp_root_signed}</samlp:Extensions>{evil_assert}")),
        ("XSW2", make_resp_xml("_xsw2", f"{legit_resp_root_signed}{evil_assert}")),
        ("XSW3", make_resp_xml("_xsw3", f"{evil_assert}{legit_assert_signed}")),
        ("XSW4", make_resp_xml("_xsw4", evil_assert.replace("</saml:Assertion>", f"{legit_assert_signed}</saml:Assertion>"))),
        ("XSW5_DupID", make_resp_xml("_xsw5", f"{evil_dup_id}{legit_assert_signed}")),
        ("XSW6", make_resp_xml("_xsw6", evil_assert.replace("<saml:Issuer>", f"{legit_assert_signed}<saml:Issuer>"))),
        ("XSW7_Extensions", make_resp_xml("_xsw7", f"<samlp:Extensions>{legit_assert_signed}</samlp:Extensions>{evil_assert}")),
        ("XSW8_Object", make_resp_xml("_xsw8", f'<ds:Object xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{legit_assert_signed}</ds:Object>{evil_assert}')),
        ("CommentInjection", make_resp_xml("_cmt", comment_signed)),
        ("XXE_DOCTYPE", '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' + legit_resp_signed_assert),
    ]
    for name, payload in attacks:
        aud = call_moonsaml({"op": "audit_xsw", "xml": payload, "cert_pem": rsa_cert_pem})
        if not aud.get("ok") or aud["audit"]["safe"] is not False or len(aud["audit"]["findings"]) == 0:
            raise AssertionError(f"Attack {name} was NOT flagged by audit_xsw: {aud}")
        ver = call_moonsaml({
            "op": "verify_saml",
            "xml": payload,
            "idp_metadata_xml": idp_meta_xml,
            "expected_audience": "https://sp.example.com/metadata",
            "now_unix": now,
        })
        if ver.get("ok"):
            raise AssertionError(f"Attack {name} bypassed verify_saml: {ver}")

    print(
        f"SAML & ANTI-XSW ORACLE PASS: IdP Metadata + bidirectional HTTP-Redirect (RSA/ECDSA DER + DEFLATE) "
        f"+ signxml SAML Response + {len(attacks)}/{len(attacks)} weaponized XSW 1-8/Comment/XXE attacks blocked"
    )


def main():
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec256_priv = ec.generate_private_key(ec.SECP256R1())
    ec384_priv = ec.generate_private_key(ec.SECP384R1())

    rsa_bundle = (rsa_priv, *generate_self_signed_cert(rsa_priv, "idp-rsa.example.com"))
    ec256_bundle = (ec256_priv, *generate_self_signed_cert(ec256_priv, "idp-ec256.example.com"))
    ec384_bundle = (ec384_priv, *generate_self_signed_cert(ec384_priv, "idp-ec384.example.com"))

    run_c14n_oracle()
    run_xmldsig_oracle(rsa_bundle, ec256_bundle, ec384_bundle)
    run_saml_and_xsw_oracle(rsa_bundle, ec256_bundle)
    print("ALL INDEPENDENT PYTHON ORACLES PASSED (100%)")


if __name__ == "__main__":
    main()
