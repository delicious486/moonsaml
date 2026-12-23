// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
const DEFAULT_MAX_DEPTH : Int32 = 256

///|
priv struct Parser {
  src : String
  len : Int32
  mut pos : Int32
  mut next_id : Int32
  max_depth : Int32
}

///|
fn Parser::new(src : String, max_depth : Int32) -> Parser {
  let start = if src.length() > 0 && src[0] == '\u{FEFF}' { 1 } else { 0 }
  { src, len: src.length(), pos: start, next_id: 1, max_depth, }
}

///|
fn Parser::eof(self : Parser) -> Bool {
  self.pos >= self.len
}

///|
fn Parser::peek(self : Parser) -> UInt16 {
  self.src[self.pos]
}

///|
fn Parser::starts_with(self : Parser, pat : String) -> Bool {
  let plen = pat.length()
  if self.pos + plen > self.len {
    return false
  }
  for i in 0..<plen {
    if self.src[self.pos + i] != pat[i] {
      return false
    }
  }
  true
}

///|
fn is_xml_ws(c : UInt16) -> Bool {
  c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

///|
fn is_name_start_char(c : UInt16) -> Bool {
  (c >= 'A' && c <= 'Z') ||
  (c >= 'a' && c <= 'z') ||
  c == '_' ||
  c == ':' ||
  (c >= 0xC0 && c <= 0xD6) ||
  (c >= 0xD8 && c <= 0xF6) ||
  (c >= 0xF8 && c <= 0x2FF) ||
  (c >= 0x370 && c <= 0x37D) ||
  (c >= 0x37F && c <= 0x1FFF) ||
  (c >= 0x200C && c <= 0x200D) ||
  (c >= 0x2070 && c <= 0x218F) ||
  (c >= 0x2C00 && c <= 0x2FEF) ||
  (c >= 0x3001 && c <= 0xD7FF) ||
  (c >= 0xF900 && c <= 0xFDCF) ||
  (c >= 0xFDF0 && c <= 0xFFFD)
}

///|
fn is_name_char(c : UInt16) -> Bool {
  is_name_start_char(c) ||
  (c >= '0' && c <= '9') ||
  c == '-' ||
  c == '.' ||
  c == 0xB7 ||
  (c >= 0x0300 && c <= 0x036F) ||
  (c >= 0x203F && c <= 0x2040)
}

///|
fn is_valid_xml_char(cp : Int32) -> Bool {
  cp == 0x09 ||
  cp == 0x0A ||
  cp == 0x0D ||
  (cp >= 0x20 && cp <= 0xD7FF) ||
  (cp >= 0xE000 && cp <= 0xFFFD) ||
  (cp >= 0x10000 && cp <= 0x10FFFF)
}

///|
fn Parser::skip_ws(self : Parser) -> Unit {
  while !self.eof() && is_xml_ws(self.peek()) {
    self.pos += 1
  }
}

///|
fn Parser::read_name(self : Parser) -> String raise XmlError {
  let start = self.pos
  if self.eof() {
    raise XmlError::UnexpectedEof(pos=start, expected="XML Name")
  }
  if !is_name_start_char(self.peek()) {
    raise XmlError::SyntaxError(
      span={ start, end: start + 1, },
      message="invalid XML name start character",
    )
  }
  self.pos += 1
  while !self.eof() && is_name_char(self.peek()) {
    self.pos += 1
  }
  self.src[start:self.pos].to_owned()
}

///|
fn split_qname(qname : String, span : Span) -> (String, String) raise XmlError {
  let mut colon_idx = -1
  let n = qname.length()
  for i in 0..<n {
    if qname[i] == ':' {
      if colon_idx >= 0 {
        raise XmlError::SyntaxError(
          span~,
          message="multiple colons in qualified name '\{qname}'",
        )
      }
      colon_idx = i
    }
  }
  if colon_idx < 0 {
    ("", qname)
  } else if colon_idx == 0 || colon_idx == n - 1 {
    raise XmlError::SyntaxError(
      span~,
      message="invalid colon position in qualified name '\{qname}'",
    )
  } else {
    (qname[:colon_idx].to_owned(), qname[colon_idx + 1:].to_owned())
  }
}

///|
fn Parser::parse_char_ref(self : Parser, start : Int32) -> Char raise XmlError {
  // Assumes `&#` already consumed, `self.pos` points after `&#`
  let is_hex = !self.eof() && self.peek() == 'x'
  if is_hex {
    self.pos += 1
  }
  let digits_start = self.pos
  let mut val = 0
  let mut count = 0
  while !self.eof() && self.peek() != ';' {
    let ch = self.peek()
    let d = if is_hex {
      if ch >= '0' && ch <= '9' {
        ch.to_int() - '0'.to_int()
      } else if ch >= 'a' && ch <= 'f' {
        ch.to_int() - 'a'.to_int() + 10
      } else if ch >= 'A' && ch <= 'F' {
        ch.to_int() - 'A'.to_int() + 10
      } else {
        raise XmlError::InvalidCharRef(
          span={ start, end: self.pos + 1, },
          raw=self.src[start:self.pos + 1].to_owned(),
        )
      }
    } else if ch >= '0' && ch <= '9' {
      ch.to_int() - '0'.to_int()
    } else {
      raise XmlError::InvalidCharRef(
        span={ start, end: self.pos + 1, },
        raw=self.src[start:self.pos + 1].to_owned(),
      )
    }
    if val <= 0x10FFFF {
      val = val * (if is_hex { 16 } else { 10 }) + d
    }
    count += 1
    self.pos += 1
  }
  if self.eof() || self.peek() != ';' {
    raise XmlError::UnexpectedEof(pos=self.pos, expected="';' closing char ref")
  }
  self.pos += 1
  if count == 0 || !is_valid_xml_char(val) {
    raise XmlError::InvalidCharRef(
      span={ start, end: self.pos, },
      raw=self.src[digits_start:self.pos - 1].to_owned(),
    )
  }
  Int32::unsafe_to_char(val)
}

///|
fn Parser::parse_reference(self : Parser) -> String raise XmlError {
  let start = self.pos
  // consume '&'
  self.pos += 1
  if self.eof() {
    raise XmlError::UnexpectedEof(
      pos=start,
      expected="entity or character reference",
    )
  }
  if self.peek() == '#' {
    self.pos += 1
    let ch = self.parse_char_ref(start)
    let sb = StringBuilder()
    sb.write_char(ch)
    return sb.to_string()
  }
  let name_start = self.pos
  while !self.eof() && self.peek() != ';' {
    if !is_name_char(self.peek()) {
      raise XmlError::SyntaxError(
        span={ start, end: self.pos + 1, },
        message="invalid character in entity reference",
      )
    }
    self.pos += 1
  }
  if self.eof() || self.peek() != ';' {
    raise XmlError::UnexpectedEof(pos=self.pos, expected="';' closing entity")
  }
  let ent = self.src[name_start:self.pos].to_owned()
  self.pos += 1
  match ent {
    "amp" => "&"
    "lt" => "<"
    "gt" => ">"
    "quot" => "\""
    "apos" => "'"
    _ =>
      raise XmlError::ForbiddenEntity(
        span={ start, end: self.pos, },
        entity=ent,
      )
  }
}

///|
fn Parser::parse_comment(self : Parser) -> (String, Span) raise XmlError {
  let start = self.pos
  // consume "<!--"
  self.pos += 4
  let sb = StringBuilder()
  while !self.eof() {
    if self.starts_with("-->") {
      self.pos += 3
      return (sb.to_string(), { start, end: self.pos, })
    }
    if self.starts_with("--") {
      raise XmlError::SyntaxError(
        span={ start: self.pos, end: self.pos + 2, },
        message="'--' is forbidden inside XML comments",
      )
    }
    let ch = self.peek()
    if ch == '\r' {
      self.pos += 1
      if !self.eof() && self.peek() == '\n' {
        self.pos += 1
      }
      sb.write_char('\n')
    } else {
      match self.src.get_char(self.pos) {
        Some(c) => {
          sb.write_char(c)
          self.pos += if c.to_int() > 0xFFFF { 2 } else { 1 }
        }
        None =>
          raise XmlError::SyntaxError(
            span={ start: self.pos, end: self.pos + 1, },
            message="invalid UTF-16 surrogate in comment",
          )
      }
    }
  }
  raise XmlError::UnexpectedEof(pos=start, expected="'-->' closing XML comment")
}

///|
fn Parser::parse_pi(self : Parser) -> (String, String, Span) raise XmlError {
  let start = self.pos
  // consume "<?"
  self.pos += 2
  let target = self.read_name()
  let has_ws = !self.eof() && is_xml_ws(self.peek())
  if !has_ws && !self.starts_with("?>") {
    raise XmlError::SyntaxError(
      span={ start, end: self.pos, },
      message="expected whitespace or '?>' after processing instruction target",
    )
  }
  self.skip_ws()
  let sb = StringBuilder()
  while !self.eof() {
    if self.starts_with("?>") {
      self.pos += 2
      return (target, sb.to_string(), { start, end: self.pos, })
    }
    let ch = self.peek()
    if ch == '\r' {
      self.pos += 1
      if !self.eof() && self.peek() == '\n' {
        self.pos += 1
      }
      sb.write_char('\n')
    } else {
      match self.src.get_char(self.pos) {
        Some(c) => {
          sb.write_char(c)
          self.pos += if c.to_int() > 0xFFFF { 2 } else { 1 }
        }
        None =>
          raise XmlError::SyntaxError(
            span={ start: self.pos, end: self.pos + 1, },
            message="invalid UTF-16 surrogate in processing instruction",
          )
      }
    }
  }
  raise XmlError::UnexpectedEof(
    pos=start,
    expected="'?>' closing processing instruction",
  )
}

///|
fn Parser::parse_cdata(self : Parser) -> (String, Span) raise XmlError {
  let start = self.pos
  // consume "<![CDATA["
  self.pos += 9
  let sb = StringBuilder()
  while !self.eof() {
    if self.starts_with("]]>") {
      self.pos += 3
      return (sb.to_string(), { start, end: self.pos, })
    }
    let ch = self.peek()
    if ch == '\r' {
      self.pos += 1
      if !self.eof() && self.peek() == '\n' {
        self.pos += 1
      }
      sb.write_char('\n')
    } else {
      match self.src.get_char(self.pos) {
        Some(c) => {
          sb.write_char(c)
          self.pos += if c.to_int() > 0xFFFF { 2 } else { 1 }
        }
        None =>
          raise XmlError::SyntaxError(
            span={ start: self.pos, end: self.pos + 1, },
            message="invalid UTF-16 surrogate in CDATA section",
          )
      }
    }
  }
  raise XmlError::UnexpectedEof(pos=start, expected="']]>' closing CDATA")
}

///|
fn Parser::parse_attr_value(self : Parser) -> String raise XmlError {
  if self.eof() {
    raise XmlError::UnexpectedEof(pos=self.pos, expected="attribute quote")
  }
  let quote = self.peek()
  if quote != '"' && quote != '\'' {
    raise XmlError::SyntaxError(
      span={ start: self.pos, end: self.pos + 1, },
      message="expected '\"' or '\\'' for attribute value",
    )
  }
  let start = self.pos
  self.pos += 1
  let sb = StringBuilder()
  while !self.eof() {
    let ch = self.peek()
    if ch == quote {
      self.pos += 1
      return sb.to_string()
    }
    if ch == '<' {
      raise XmlError::SyntaxError(
        span={ start: self.pos, end: self.pos + 1, },
        message="'<' is forbidden in attribute values",
      )
    }
    if ch == '&' {
      // Character references preserve literal control chars (\r, \n, \t) per XML 1.0 §3.3.3
      sb.write_string(self.parse_reference())
    } else if ch == '\r' {
      self.pos += 1
      if !self.eof() && self.peek() == '\n' {
        self.pos += 1
      }
      // XML 1.0 §3.3.3: literal line breaks & tabs in attribute values normalize to space
      sb.write_char(' ')
    } else if ch == '\n' || ch == '\t' {
      self.pos += 1
      sb.write_char(' ')
    } else {
      match self.src.get_char(self.pos) {
        Some(c) => {
          sb.write_char(c)
          self.pos += if c.to_int() > 0xFFFF { 2 } else { 1 }
        }
        None =>
          raise XmlError::SyntaxError(
            span={ start: self.pos, end: self.pos + 1, },
            message="invalid UTF-16 surrogate in attribute value",
          )
      }
    }
  }
  raise XmlError::UnexpectedEof(pos=start, expected="closing attribute quote")
}

///|
fn is_xml_decl_target(target : String) -> Bool {
  target.length() == 3 &&
  (target[0] == 'x' || target[0] == 'X') &&
  (target[1] == 'm' || target[1] == 'M') &&
  (target[2] == 'l' || target[2] == 'L')
}

///|
fn lex_compare_str(a : String, b : String) -> Int32 {
  let na = a.length()
  let nb = b.length()
  let n = if na < nb { na } else { nb }
  for i in 0..<n {
    let ca = a[i]
    let cb = b[i]
    if ca != cb {
      return if ca < cb { -1 } else { 1 }
    }
  }
  if na < nb {
    -1
  } else if na > nb {
    1
  } else {
    0
  }
}

///|
fn merge_in_scope_ns(
  parent_ns : Array[NsDecl],
  local_decls : Array[NsDecl],
) -> Array[NsDecl] {
  let map : Map[String, String] = Map([])
  for ns in parent_ns {
    map[ns.prefix] = ns.uri
  }
  for ns in local_decls {
    if ns.prefix == "" && ns.uri == "" {
      // xmlns="" unbinds the default namespace
      map.remove("")
    } else {
      map[ns.prefix] = ns.uri
    }
  }
  let out : Array[NsDecl] = []
  for k, v in map {
    out.push({ prefix: k, uri: v, })
  }
  out.sort_by((a, b) => lex_compare_str(a.prefix, b.prefix))
  out
}

///|
fn lookup_ns_in_list(list : Array[NsDecl], prefix : String) -> String? {
  if prefix == "xml" {
    return Some(XML_NAMESPACE_URI)
  }
  for ns in list {
    if ns.prefix == prefix {
      return Some(ns.uri)
    }
  }
  None
}

///|
fn Parser::parse_element(
  self : Parser,
  parent_ns : Array[NsDecl],
  depth : Int32,
) -> Element raise XmlError {
  let elem_start = self.pos
  if depth > self.max_depth {
    raise XmlError::NestingDepthExceeded(
      span={ start: elem_start, end: elem_start + 1, },
      max_depth=self.max_depth,
    )
  }
  // consume '<'
  self.pos += 1
  let qname_start = self.pos
  let qname = self.read_name()
  let qname_span : Span = { start: qname_start, end: self.pos, }
  let (elem_prefix, elem_local) = split_qname(qname, qname_span)

  let raw_attrs : Array[(String, String, Span)] = []
  let ns_decls : Array[NsDecl] = []
  let seen_raw_names : Map[String, Bool] = Map([])

  let mut self_closing = false
  for ;; {
    let had_ws = !self.eof() && is_xml_ws(self.peek())
    self.skip_ws()
    if self.eof() {
      raise XmlError::UnexpectedEof(
        pos=self.pos,
        expected="'>' or '/>' closing start tag",
      )
    }
    if self.starts_with("/>") {
      self.pos += 2
      self_closing = true
      break
    }
    if self.peek() == '>' {
      self.pos += 1
      break
    }
    if !had_ws {
      raise XmlError::SyntaxError(
        span={ start: self.pos, end: self.pos + 1, },
        message="expected whitespace before attribute name",
      )
    }
    let attr_start = self.pos
    let attr_qname = self.read_name()
    self.skip_ws()
    if self.eof() || self.peek() != '=' {
      raise XmlError::SyntaxError(
        span={ start: attr_start, end: self.pos, },
        message="expected '=' after attribute name '\{attr_qname}'",
      )
    }
    self.pos += 1
    self.skip_ws()
    let attr_val = self.parse_attr_value()
    let attr_span : Span = { start: attr_start, end: self.pos, }
    if seen_raw_names.contains(attr_qname) {
      raise XmlError::DuplicateAttribute(span=attr_span, name=attr_qname)
    }
    seen_raw_names[attr_qname] = true

    if attr_qname == "xmlns" {
      ns_decls.push({ prefix: "", uri: attr_val, })
    } else if attr_qname.has_prefix("xmlns:") {
      let decl_prefix = attr_qname[6:].to_owned()
      if decl_prefix == "" || decl_prefix == "xmlns" {
        raise XmlError::SyntaxError(
          span=attr_span,
          message="invalid namespace declaration prefix '\{decl_prefix}'",
        )
      }
      if decl_prefix == "xml" && attr_val != XML_NAMESPACE_URI {
        raise XmlError::SyntaxError(
          span=attr_span,
          message="prefix 'xml' may only be bound to '\{XML_NAMESPACE_URI}'",
        )
      }
      if attr_val == "" {
        raise XmlError::SyntaxError(
          span=attr_span,
          message="XML 1.0 forbids unbinding non-default prefix '\{decl_prefix}'",
        )
      }
      ns_decls.push({ prefix: decl_prefix, uri: attr_val, })
    } else {
      raw_attrs.push((attr_qname, attr_val, attr_span))
    }
  }

  let in_scope_ns = merge_in_scope_ns(parent_ns, ns_decls)

  // Resolve element namespace URI
  let elem_ns = if elem_prefix == "" {
    lookup_ns_in_list(in_scope_ns, "").unwrap_or("")
  } else {
    match lookup_ns_in_list(in_scope_ns, elem_prefix) {
      Some(uri) => uri
      None => raise XmlError::UnboundPrefix(span=qname_span, prefix=elem_prefix)
    }
  }

  // Resolve non-namespace attributes and reject expanded-name duplicates
  let attrs : Array[Attr] = []
  let seen_expanded : Map[String, Bool] = Map([])
  for item in raw_attrs {
    let (aqname, aval, aspan) = item
    let (aprefix, alocal) = split_qname(aqname, aspan)
    // Per Namespaces in XML 1.0 §6.2: unprefixed attributes do NOT inherit default namespace
    let ans = if aprefix == "" {
      ""
    } else {
      match lookup_ns_in_list(in_scope_ns, aprefix) {
        Some(uri) => uri
        None => raise XmlError::UnboundPrefix(span=aspan, prefix=aprefix)
      }
    }
    let exp_key = "\{ans}\u{0000}\{alocal}"
    if seen_expanded.contains(exp_key) {
      raise XmlError::DuplicateAttribute(span=aspan, name=aqname)
    }
    seen_expanded[exp_key] = true
    attrs.push({
      prefix: aprefix,
      local_name: alocal,
      namespace_uri: ans,
      value: aval,
      span: aspan,
    })
  }

  let elem_id = self.next_id
  self.next_id += 1
  let children : Array[Node] = []

  if !self_closing {
    for ;; {
      if self.eof() {
        raise XmlError::UnexpectedEof(pos=self.pos, expected="'</\{qname}>'")
      }
      if self.starts_with("</") {
        let end_start = self.pos
        self.pos += 2
        let end_name = self.read_name()
        self.skip_ws()
        if self.eof() || self.peek() != '>' {
          raise XmlError::SyntaxError(
            span={ start: end_start, end: self.pos, },
            message="expected '>' closing end tag '</\{end_name}'",
          )
        }
        self.pos += 1
        if end_name != qname {
          raise XmlError::MismatchedEndTag(
            span={ start: end_start, end: self.pos, },
            expected=qname,
            got=end_name,
          )
        }
        break
      } else if self.starts_with("<!--") {
        let (txt, sp) = self.parse_comment()
        children.push(Comment(txt, sp))
      } else if self.starts_with("<![CDATA[") {
        let (txt, sp) = self.parse_cdata()
        children.push(Text(txt, sp))
      } else if self.starts_with("<!") {
        let dtd_start = self.pos
        raise XmlError::ForbiddenDtd(
          span={
            start: dtd_start,
            end: if dtd_start + 9 <= self.len {
              dtd_start + 9
            } else {
              self.len
            },
          },
          construct="DTD/declaration inside element",
        )
      } else if self.starts_with("<?") {
        let (target, data, sp) = self.parse_pi()
        if is_xml_decl_target(target) {
          raise XmlError::SyntaxError(
            span=sp,
            message="XML declaration is not permitted inside an element",
          )
        }
        children.push(ProcessingInstruction(target, data, sp))
      } else if self.peek() == '<' {
        let sub = self.parse_element(in_scope_ns, depth + 1)
        children.push(Element(sub))
      } else {
        // Text content
        let tstart = self.pos
        let sb = StringBuilder()
        while !self.eof() && self.peek() != '<' {
          let ch = self.peek()
          if ch == '&' {
            sb.write_string(self.parse_reference())
          } else if ch == '\r' {
            self.pos += 1
            if !self.eof() && self.peek() == '\n' {
              self.pos += 1
            }
            sb.write_char('\n')
          } else {
            if ch == ']' && self.starts_with("]]>") {
              raise XmlError::SyntaxError(
                span={ start: self.pos, end: self.pos + 3, },
                message="']]>' is forbidden in character data",
              )
            }
            match self.src.get_char(self.pos) {
              Some(c) => {
                sb.write_char(c)
                self.pos += if c.to_int() > 0xFFFF { 2 } else { 1 }
              }
              None =>
                raise XmlError::SyntaxError(
                  span={ start: self.pos, end: self.pos + 1, },
                  message="invalid UTF-16 surrogate in character data",
                )
            }
          }
        }
        children.push(Text(sb.to_string(), { start: tstart, end: self.pos, }))
      }
    }
  }

  {
    id: elem_id,
    prefix: elem_prefix,
    local_name: elem_local,
    namespace_uri: elem_ns,
    ns_decls,
    in_scope_ns,
    attrs,
    children,
    span: { start: elem_start, end: self.pos, },
  }
}

///|
/// Parses an XML 1.0 string into a security-hardened, namespace-aware `Document`.
///
/// Rejects `<!DOCTYPE>`, `<!ENTITY>`, unknown entity references, XXE vectors,
/// duplicate attributes, unbound namespace prefixes, and excessive nesting depth.
pub fn parse(
  input : String,
  max_depth~ : Int32 = DEFAULT_MAX_DEPTH,
) -> Document raise XmlError {
  let p = Parser::new(input, max_depth)
  let prolog : Array[MiscNode] = []
  let mut saw_xml_decl = false
  let mut root_opt : Element? = None
  let epilog : Array[MiscNode] = []

  // Parse prolog and root element
  for ;; {
    p.skip_ws()
    if p.eof() {
      break
    }
    if p.starts_with("<!--") {
      let (txt, sp) = p.parse_comment()
      match root_opt {
        None => prolog.push(Comment(txt, sp))
        Some(_) => epilog.push(Comment(txt, sp))
      }
    } else if p.starts_with("<?") {
      let pi_start = p.pos
      let (target, data, sp) = p.parse_pi()
      if target == "xml" &&
        root_opt is None &&
        prolog.length() == 0 &&
        !saw_xml_decl &&
        pi_start <= 1 {
        saw_xml_decl = true
      } else if is_xml_decl_target(target) {
        raise XmlError::SyntaxError(
          span=sp,
          message="misplaced or invalid XML declaration",
        )
      } else {
        match root_opt {
          None => prolog.push(ProcessingInstruction(target, data, sp))
          Some(_) => epilog.push(ProcessingInstruction(target, data, sp))
        }
      }
    } else if p.starts_with("<!DOCTYPE") ||
      p.starts_with("<!ENTITY") ||
      p.starts_with("<!") {
      let end = if p.pos + 9 <= p.len { p.pos + 9 } else { p.len }
      raise XmlError::ForbiddenDtd(
        span={ start: p.pos, end, },
        construct=p.src[p.pos:end].to_owned(),
      )
    } else if p.peek() == '<' {
      match root_opt {
        None => root_opt = Some(p.parse_element([], 1))
        Some(_) =>
          raise XmlError::MultipleRootElements(span={
            start: p.pos,
            end: p.pos + 1,
          })
      }
    } else {
      raise XmlError::SyntaxError(
        span={ start: p.pos, end: p.pos + 1, },
        message="unexpected character outside root element",
      )
    }
  }

  match root_opt {
    Some(root) => { prolog, root, epilog, }
    None => raise XmlError::MissingRootElement
  }
}
