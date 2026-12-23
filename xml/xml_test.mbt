// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
test "xml parses namespaces, attributes, comments, CDATA, and spans" {
  let src =
    #|<?xml version="1.0" encoding="UTF-8"?>
    #|<!-- top comment -->
    #|<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns="urn:default" ID="_resp1" Version="2.0">
    #|  <Issuer>https://idp.example.com</Issuer>
    #|  <Note><![CDATA[a < b & c > d]]></Note>
    #|</samlp:Response>
  let doc = @xml.parse(src)
  assert_eq(doc.prolog.length(), 1)
  assert_eq(doc.root.prefix, "samlp")
  assert_eq(doc.root.local_name, "Response")
  assert_eq(doc.root.namespace_uri, "urn:oasis:names:tc:SAML:2.0:protocol")
  assert_eq(doc.root.get_attr("ID"), Some("_resp1"))
  let issuers = doc.root.children_named("Issuer", "urn:default")
  assert_eq(issuers.length(), 1)
  assert_eq(issuers[0].text_content(), "https://idp.example.com")
  let notes = doc.root.children_named("Note", "urn:default")
  assert_eq(notes.length(), 1)
  assert_eq(notes[0].text_content(), "a < b & c > d")
  // Verify span slices the exact element in input XML
  assert_true(
    src[issuers[0].span.start:issuers[0].span.end] ==
    "<Issuer>https://idp.example.com</Issuer>",
  )
}

///|
test "xml rejects XXE DOCTYPE, unknown entities, unbound prefixes, and duplicate attrs" {
  let xxe =
    #|<?xml version="1.0"?>
    #|<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    #|<root>&xxe;</root>
  try @xml.parse(xxe) catch {
    @xml.XmlError::ForbiddenDtd(_, ..) => ()
    other => fail("expected ForbiddenDtd, got \{other}")
  } noraise {
    _ => fail("expected XXE DOCTYPE to fail")
  }

  try @xml.parse("<root>&custom;</root>") catch {
    @xml.XmlError::ForbiddenEntity(entity~, ..) => assert_eq(entity, "custom")
    other => fail("expected ForbiddenEntity, got \{other}")
  } noraise {
    _ => fail("expected custom entity to fail")
  }

  try @xml.parse("<foo:root/>") catch {
    @xml.XmlError::UnboundPrefix(prefix~, ..) => assert_eq(prefix, "foo")
    other => fail("expected UnboundPrefix, got \{other}")
  } noraise {
    _ => fail("expected unbound prefix to fail")
  }

  try
    @xml.parse("<root xmlns:a='urn:x' xmlns:b='urn:x' a:k='1' b:k='2'/>")
  catch {
    @xml.XmlError::DuplicateAttribute(_, ..) => ()
    other => fail("expected DuplicateAttribute, got \{other}")
  } noraise {
    _ => fail("expected duplicate expanded attribute to fail")
  }

  try @xml.parse("<a><b><c/></b></a>", max_depth=2) catch {
    @xml.XmlError::NestingDepthExceeded(max_depth~, ..) =>
      assert_eq(max_depth, 2)
    other => fail("expected NestingDepthExceeded, got \{other}")
  } noraise {
    _ => fail("expected depth limit error")
  }
}

///|
test "xml detects duplicate IDs and direct comments in NameID" {
  let dup_src = "<root><a ID=\"_1\"/><b ID=\"_1\"/><NameID>admin<!-- injected -->@corp.example</NameID></root>"
  let doc = @xml.parse(dup_src)
  let matches = doc.find_elements_by_id("_1")
  assert_eq(matches.length(), 2)
  let dups = doc.find_duplicate_ids()
  assert_eq(dups.length(), 1)
  assert_eq(dups[0].0, "_1")
  let nameids = doc.find_elements_named("NameID", "")
  assert_eq(nameids.length(), 1)
  assert_true(nameids[0].has_direct_comment())
  assert_eq(nameids[0].text_content(), "admin@corp.example")
}
