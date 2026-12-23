// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
test "c14n W3C 1.0 attribute sorting, namespace ordering, escaping, and empty tags" {
  let src =
    #|<?xml version="1.0"?>
    #|<doc xmlns:b="http://b" xmlns:a="http://a" xmlns="http://default" z="1" a="2" b:k="3" a:k="4" attr="x&#x9;y&#xA;z&#xD;w&quot;&lt;&gt;&amp;">
    #|  <empty/>
    #|  <text>a &lt; b &gt; c &amp; d&#xD;e</text>
    #|  <!-- omitted by default -->
    #|</doc>
  let doc = @xml.parse(src)
  let inc = @c14n.canonicalize_document(
    doc,
    opts=@c14n.C14nOptions::inclusive(),
  )
  let expected = "<doc xmlns=\"http://default\" xmlns:a=\"http://a\" xmlns:b=\"http://b\" a=\"2\" attr=\"x&#x9;y&#xA;z&#xD;w&quot;&lt;>&amp;\" z=\"1\" a:k=\"4\" b:k=\"3\">\n  <empty></empty>\n  <text>a &lt; b &gt; c &amp; d&#xD;e</text>\n  \n</doc>"
  assert_eq(inc, expected)
}

///|
test "c14n RFC 3741 Exclusive C14N prunes unused namespaces and honors InclusiveNamespaces PrefixList" {
  // Classic RFC 3741 §2.2 example: outer declares ns0, ns1, ns2; inner uses only ns1, plus xsi in PrefixList
  let src =
    #|<n0:pdu xmlns:n0="http://a.example" xmlns:n1="http://b.example" xmlns:n2="http://c.example">
    #|  <n1:elem1 xmlns:n3="http://d.example" attr="val">
    #|    <n1:child/>
    #|  </n1:elem1>
    #|</n0:pdu>
  let doc = @xml.parse(src)
  let elem1 = doc.find_elements_named("elem1", "http://b.example")[0]
  // Exclusive without PrefixList: only visibly-utilized n1 is emitted on elem1
  let exc = @c14n.canonicalize_element(
    elem1,
    doc~,
    opts=@c14n.C14nOptions::exclusive(),
  )
  assert_eq(
    exc, "<n1:elem1 xmlns:n1=\"http://b.example\" attr=\"val\">\n    <n1:child></n1:child>\n  </n1:elem1>",
  )
  // Exclusive with PrefixList ["n2", "n3"]: forces in-scope n2 and n3 onto elem1
  let exc_pl = @c14n.canonicalize_element(
    elem1,
    doc~,
    opts=@c14n.C14nOptions::exclusive(inclusive_prefixes=["n2", "n3"]),
  )
  assert_eq(
    exc_pl, "<n1:elem1 xmlns:n1=\"http://b.example\" xmlns:n2=\"http://c.example\" xmlns:n3=\"http://d.example\" attr=\"val\">\n    <n1:child></n1:child>\n  </n1:elem1>",
  )
}

///|
test "c14n Exclusive default namespace unbinding and enveloped element exclusion" {
  let src =
    #|<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_a1">
    #|  <ds:Signature><ds:SignatureValue>FAKE</ds:SignatureValue></ds:Signature>
    #|  <Custom xmlns="">plain</Custom>
    #|</Assertion>
  let doc = @xml.parse(src)
  let sig = doc.find_elements_named(
      "Signature", "http://www.w3.org/2000/09/xmldsig#",
    )[0]
  let out = @c14n.canonicalize_element(
    doc.root,
    doc~,
    opts=@c14n.C14nOptions::exclusive(excluded_element_ids=[sig.id]),
  )
  assert_eq(
    out, "<Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\">\n  \n  <Custom xmlns=\"\">plain</Custom>\n</Assertion>",
  )
}
