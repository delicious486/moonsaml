// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
/// Reserved XML namespace URI bound implicitly to prefix `xml`.
pub const XML_NAMESPACE_URI : String = "http://www.w3.org/XML/1998/namespace"

///|
/// Reserved XMLNS namespace URI bound implicitly to prefix `xmlns`.
pub const XMLNS_NAMESPACE_URI : String = "http://www.w3.org/2000/xmlns/"

///|
/// Source span `[start, end)` as code-unit offsets into the original input XML.
#derive(Eq, Debug, ToJson)
pub(all) struct Span {
  start : Int32
  end : Int32
}

///|
/// Structured errors raised by the hardened XML 1.0 parser.
#derive(Eq, Debug, ToJson)
pub(all) suberror XmlError {
  UnexpectedEof(pos~ : Int32, expected~ : String)
  SyntaxError(span~ : Span, message~ : String)
  ForbiddenDtd(span~ : Span, construct~ : String)
  ForbiddenEntity(span~ : Span, entity~ : String)
  InvalidCharRef(span~ : Span, raw~ : String)
  UnboundPrefix(span~ : Span, prefix~ : String)
  DuplicateAttribute(span~ : Span, name~ : String)
  MismatchedEndTag(span~ : Span, expected~ : String, got~ : String)
  NestingDepthExceeded(span~ : Span, max_depth~ : Int32)
  MissingRootElement
  MultipleRootElements(span~ : Span)
}

///|
pub impl Show for XmlError with fn output(self, logger) {
  match self {
    UnexpectedEof(pos~, expected~) =>
      logger.write_string(
        "XmlError::UnexpectedEof(pos=\{pos}, expected=\{expected})",
      )
    SyntaxError(span~, message~) =>
      logger.write_string(
        "XmlError::SyntaxError(\{span.start}..\{span.end}: \{message})",
      )
    ForbiddenDtd(span~, construct~) =>
      logger.write_string(
        "XmlError::ForbiddenDtd(\{span.start}..\{span.end}: \{construct})",
      )
    ForbiddenEntity(span~, entity~) =>
      logger.write_string(
        "XmlError::ForbiddenEntity(\{span.start}..\{span.end}: &\{entity};)",
      )
    InvalidCharRef(span~, raw~) =>
      logger.write_string(
        "XmlError::InvalidCharRef(\{span.start}..\{span.end}: \{raw})",
      )
    UnboundPrefix(span~, prefix~) =>
      logger.write_string(
        "XmlError::UnboundPrefix(\{span.start}..\{span.end}: \{prefix})",
      )
    DuplicateAttribute(span~, name~) =>
      logger.write_string(
        "XmlError::DuplicateAttribute(\{span.start}..\{span.end}: \{name})",
      )
    MismatchedEndTag(span~, expected~, got~) =>
      logger.write_string(
        "XmlError::MismatchedEndTag(\{span.start}..\{span.end}: expected </\{expected}>, got </\{got}>)",
      )
    NestingDepthExceeded(span~, max_depth~) =>
      logger.write_string(
        "XmlError::NestingDepthExceeded(\{span.start}..\{span.end}: max=\{max_depth})",
      )
    MissingRootElement => logger.write_string("XmlError::MissingRootElement")
    MultipleRootElements(span~) =>
      logger.write_string(
        "XmlError::MultipleRootElements(\{span.start}..\{span.end})",
      )
  }
}

///|
/// A namespace declaration (`xmlns="..."` has `prefix == ""`).
#derive(Eq, Debug, ToJson)
pub(all) struct NsDecl {
  prefix : String
  uri : String
}

///|
/// A non-namespace XML attribute with resolved namespace URI.
#derive(Eq, Debug, ToJson)
pub(all) struct Attr {
  prefix : String
  local_name : String
  namespace_uri : String
  value : String
  span : Span
}

///|
/// Returns the qualified name (`prefix:local_name` or `local_name`).
pub fn Attr::qname(self : Attr) -> String {
  if self.prefix == "" {
    self.local_name
  } else {
    "\{self.prefix}:\{self.local_name}"
  }
}

///|
/// Top-level miscellaneous node (Comment or Processing Instruction).
#derive(Eq, Debug, ToJson)
pub(all) enum MiscNode {
  Comment(String, Span)
  ProcessingInstruction(String, String, Span)
}

///|
/// Child node inside an XML element.
#derive(Eq, Debug, ToJson)
pub(all) enum Node {
  Element(Element)
  Text(String, Span)
  Comment(String, Span)
  ProcessingInstruction(String, String, Span)
}

///|
/// Namespace-aware XML element with deterministic document-order `id`,
/// explicit local namespace declarations, resolved in-scope namespace map,
/// attributes, children, and source span.
#derive(Eq, Debug, ToJson)
pub(all) struct Element {
  id : Int32
  prefix : String
  local_name : String
  namespace_uri : String
  ns_decls : Array[NsDecl]
  in_scope_ns : Array[NsDecl]
  attrs : Array[Attr]
  children : Array[Node]
  span : Span
}

///|
/// Returns the element's qualified name (`prefix:local_name` or `local_name`).
pub fn Element::qname(self : Element) -> String {
  if self.prefix == "" {
    self.local_name
  } else {
    "\{self.prefix}:\{self.local_name}"
  }
}

///|
/// Looks up the in-scope namespace URI for `prefix` (`""` for default namespace).
pub fn Element::lookup_ns(self : Element, prefix : String) -> String? {
  if prefix == "xml" {
    return Some(XML_NAMESPACE_URI)
  }
  for ns in self.in_scope_ns {
    if ns.prefix == prefix {
      return Some(ns.uri)
    }
  }
  None
}

///|
/// Looks up an attribute by `local_name` and optional `namespace_uri` (default `""`).
pub fn Element::get_attr(
  self : Element,
  local_name : String,
  namespace_uri~ : String = "",
) -> String? {
  for a in self.attrs {
    if a.local_name == local_name && a.namespace_uri == namespace_uri {
      return Some(a.value)
    }
  }
  None
}

///|
/// Returns all direct child elements.
pub fn Element::child_elements(self : Element) -> Array[Element] {
  let out : Array[Element] = []
  for ch in self.children {
    match ch {
      Element(el) => out.push(el)
      _ => ()
    }
  }
  out
}

///|
/// Returns all direct child elements matching `(local_name, namespace_uri)`.
pub fn Element::children_named(
  self : Element,
  local_name : String,
  namespace_uri : String,
) -> Array[Element] {
  let out : Array[Element] = []
  for ch in self.children {
    match ch {
      Element(el) =>
        if el.local_name == local_name && el.namespace_uri == namespace_uri {
          out.push(el)
        }
      _ => ()
    }
  }
  out
}

///|
/// Returns the concatenated text of all descendant text nodes in document order.
pub fn Element::text_content(self : Element) -> String {
  let sb = StringBuilder()
  fn collect(el : Element, buf : StringBuilder) -> Unit {
    for ch in el.children {
      match ch {
        Text(t, _) => buf.write_string(t)
        Element(sub) => collect(sub, buf)
        _ => ()
      }
    }
  }
  collect(self, sb)
  sb.to_string()
}

///|
/// Returns true if this element directly contains any XML Comment node
/// (used to detect SAML NameID comment-injection truncation attacks).
pub fn Element::has_direct_comment(self : Element) -> Bool {
  for ch in self.children {
    match ch {
      Comment(_, _) => return true
      _ => ()
    }
  }
  false
}

///|
/// Returns true if this element has a known XML ID attribute matching `id_val`
/// (`ID`, `Id`, `id`, or `xml:id`).
pub fn Element::matches_id_attr(self : Element, id_val : String) -> Bool {
  for a in self.attrs {
    if a.namespace_uri == "" &&
      (a.local_name == "ID" || a.local_name == "Id" || a.local_name == "id") &&
      a.value == id_val {
      return true
    }
    if a.namespace_uri == XML_NAMESPACE_URI &&
      a.local_name == "id" &&
      a.value == id_val {
      return true
    }
  }
  false
}

///|
/// Returns the value of an element's ID attribute (`ID`, `Id`, `id`, or `xml:id`) if present.
pub fn Element::id_attr_value(self : Element) -> String? {
  for a in self.attrs {
    if a.namespace_uri == "" &&
      (a.local_name == "ID" || a.local_name == "Id" || a.local_name == "id") {
      return Some(a.value)
    }
    if a.namespace_uri == XML_NAMESPACE_URI && a.local_name == "id" {
      return Some(a.value)
    }
  }
  None
}

///|
/// A parsed, security-hardened XML document.
#derive(Eq, Debug, ToJson)
pub(all) struct Document {
  prolog : Array[MiscNode]
  root : Element
  epilog : Array[MiscNode]
}

///|
/// Finds all elements in document order whose ID attribute equals `id_val`.
/// Returning all matches enables strict duplicate-ID rejection against XSW attacks.
pub fn Document::find_elements_by_id(
  self : Document,
  id_val : String,
) -> Array[Element] {
  let out : Array[Element] = []
  fn walk(el : Element, target : String, acc : Array[Element]) -> Unit {
    if el.matches_id_attr(target) {
      acc.push(el)
    }
    for ch in el.children {
      match ch {
        Element(sub) => walk(sub, target, acc)
        _ => ()
      }
    }
  }
  walk(self.root, id_val, out)
  out
}

///|
/// Finds all elements anywhere in the document matching `(local_name, namespace_uri)`.
pub fn Document::find_elements_named(
  self : Document,
  local_name : String,
  namespace_uri : String,
) -> Array[Element] {
  let out : Array[Element] = []
  fn walk(
    el : Element,
    lname : String,
    ns : String,
    acc : Array[Element],
  ) -> Unit {
    if el.local_name == lname && el.namespace_uri == ns {
      acc.push(el)
    }
    for ch in el.children {
      match ch {
        Element(sub) => walk(sub, lname, ns, acc)
        _ => ()
      }
    }
  }
  walk(self.root, local_name, namespace_uri, out)
  out
}

///|
/// Collects all duplicate ID attribute values across the entire document.
/// Returns pairs `(id_value, elements_sharing_id)`.
pub fn Document::find_duplicate_ids(
  self : Document,
) -> Array[(String, Array[Element])] {
  let by_id : Map[String, Array[Element]] = Map([])
  fn walk(el : Element, m : Map[String, Array[Element]]) -> Unit {
    for a in el.attrs {
      let is_id = (
          a.namespace_uri == "" &&
          (a.local_name == "ID" || a.local_name == "Id" || a.local_name == "id")
        ) ||
        (a.namespace_uri == XML_NAMESPACE_URI && a.local_name == "id")
      if is_id {
        match m.get(a.value) {
          Some(arr) => arr.push(el)
          None => m[a.value] = [el]
        }
      }
    }
    for ch in el.children {
      match ch {
        Element(sub) => walk(sub, m)
        _ => ()
      }
    }
  }
  walk(self.root, by_id)
  let dups : Array[(String, Array[Element])] = []
  for k, arr in by_id {
    if arr.length() > 1 {
      dups.push((k, arr))
    }
  }
  dups
}

///|
/// Finds the ancestor chain `[root, ..., parent, target]` for an element with internal `elem_id`.
pub fn Document::ancestor_path(
  self : Document,
  elem_id : Int32,
) -> Array[Element]? {
  let path : Array[Element] = []
  fn dfs(el : Element, target : Int32, acc : Array[Element]) -> Bool {
    acc.push(el)
    if el.id == target {
      return true
    }
    for ch in el.children {
      match ch {
        Element(sub) => if dfs(sub, target, acc) { return true }
        _ => ()
      }
    }
    ignore(acc.pop())
    false
  }
  if dfs(self.root, elem_id, path) {
    Some(path)
  } else {
    None
  }
}

///|
/// Checks whether `target_id` is a descendant of (or equal to) `ancestor`.
pub fn Element::contains_element_id(self : Element, target_id : Int32) -> Bool {
  if self.id == target_id {
    return true
  }
  for ch in self.children {
    match ch {
      Element(sub) => if sub.contains_element_id(target_id) { return true }
      _ => ()
    }
  }
  false
}

///|
/// Converts an `XmlError` into a structured JSON object.
pub fn XmlError::to_json_value(self : XmlError) -> Json {
  Json(self)
}
