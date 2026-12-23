// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
/// Canonicalization algorithm URI constants from W3C C14N 1.0 and Exclusive C14N 1.0.
pub const URI_C14N_10 : String = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"

///|
pub const URI_C14N_10_WITH_COMMENTS : String = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"

///|
pub const URI_EXC_C14N_10 : String = "http://www.w3.org/2001/10/xml-exc-c14n#"

///|
pub const URI_EXC_C14N_10_WITH_COMMENTS : String = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"

///|
pub const URI_C14N_11 : String = "http://www.w3.org/2006/12/xml-c14n11"

///|
pub const URI_C14N_11_WITH_COMMENTS : String = "http://www.w3.org/2006/12/xml-c14n11#WithComments"

///|
/// Canonicalization mode.
#derive(Eq, Debug, ToJson)
pub(all) enum C14nMode {
  Inclusive
  Exclusive
}

///|
/// Configuration for W3C XML Canonicalization.
#derive(Eq, Debug, ToJson)
pub(all) struct C14nOptions {
  mode : C14nMode
  with_comments : Bool
  inclusive_prefixes : Array[String]
  excluded_element_ids : Array[Int32]
}

///|
/// Default Exclusive C14N 1.0 options (standard for SAML 2.0 & XML-DSig).
pub fn C14nOptions::exclusive(
  with_comments~ : Bool = false,
  inclusive_prefixes~ : Array[String] = [],
  excluded_element_ids~ : Array[Int32] = [],
) -> C14nOptions {
  { mode: Exclusive, with_comments, inclusive_prefixes, excluded_element_ids, }
}

///|
/// Default Inclusive C14N 1.0 options.
pub fn C14nOptions::inclusive(
  with_comments~ : Bool = false,
  excluded_element_ids~ : Array[Int32] = [],
) -> C14nOptions {
  {
    mode: Inclusive,
    with_comments,
    inclusive_prefixes: [],
    excluded_element_ids,
  }
}

///|
/// Parses a W3C C14N algorithm URI into `C14nOptions`.
pub fn options_from_uri(
  uri : String,
  inclusive_prefixes~ : Array[String] = [],
  excluded_element_ids~ : Array[Int32] = [],
) -> C14nOptions? {
  match uri {
    "http://www.w3.org/2001/10/xml-exc-c14n#" =>
      Some(
        C14nOptions::exclusive(
          with_comments=false,
          inclusive_prefixes~,
          excluded_element_ids~,
        ),
      )
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments" =>
      Some(
        C14nOptions::exclusive(
          with_comments=true,
          inclusive_prefixes~,
          excluded_element_ids~,
        ),
      )
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
    | "http://www.w3.org/2006/12/xml-c14n11" =>
      Some(C14nOptions::inclusive(with_comments=false, excluded_element_ids~))
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
    | "http://www.w3.org/2006/12/xml-c14n11#WithComments" =>
      Some(C14nOptions::inclusive(with_comments=true, excluded_element_ids~))
    _ => None
  }
}

///|
/// Splits a whitespace-separated `InclusiveNamespaces PrefixList` string.
pub fn parse_prefix_list(raw : String) -> Array[String] {
  let out : Array[String] = []
  let mut start = -1
  let n = raw.length()
  for i in 0..<n {
    let c = raw[i]
    let ws = c == ' ' || c == '\t' || c == '\n' || c == '\r'
    if ws {
      if start >= 0 {
        out.push(raw[start:i].to_owned())
        start = -1
      }
    } else if start < 0 {
      start = i
    }
  }
  if start >= 0 {
    out.push(raw[start:n].to_owned())
  }
  out
}

///|
fn write_escaped_text(sb : StringBuilder, text : String) -> Unit {
  let n = text.length()
  let mut i = 0
  while i < n {
    let cu = text[i]
    if cu == '&' {
      sb.write_string("&amp;")
      i += 1
    } else if cu == '<' {
      sb.write_string("&lt;")
      i += 1
    } else if cu == '>' {
      sb.write_string("&gt;")
      i += 1
    } else if cu == '\r' {
      sb.write_string("&#xD;")
      i += 1
    } else {
      match text.get_char(i) {
        Some(c) => {
          sb.write_char(c)
          i += if c.to_int() > 0xFFFF { 2 } else { 1 }
        }
        None => i += 1
      }
    }
  }
}

///|
fn write_escaped_attr(sb : StringBuilder, val : String) -> Unit {
  let n = val.length()
  let mut i = 0
  while i < n {
    let cu = val[i]
    if cu == '&' {
      sb.write_string("&amp;")
      i += 1
    } else if cu == '<' {
      sb.write_string("&lt;")
      i += 1
    } else if cu == '"' {
      sb.write_string("&quot;")
      i += 1
    } else if cu == '\t' {
      sb.write_string("&#x9;")
      i += 1
    } else if cu == '\n' {
      sb.write_string("&#xA;")
      i += 1
    } else if cu == '\r' {
      sb.write_string("&#xD;")
      i += 1
    } else {
      match val.get_char(i) {
        Some(c) => {
          sb.write_char(c)
          i += if c.to_int() > 0xFFFF { 2 } else { 1 }
        }
        None => i += 1
      }
    }
  }
}

///|
fn is_excluded(id : Int32, excluded : Array[Int32]) -> Bool {
  for x in excluded {
    if x == id {
      return true
    }
  }
  false
}

///|

///|
/// Lexicographical Unicode code-point comparison required by W3C C14N 1.0 §2.2-2.3
/// (MoonBit's `String::compare` is shortlex/length-first, which does not match XML C14N order).
fn lex_compare_unicode(a : String, b : String) -> Int32 {
  let na = a.length()
  let nb = b.length()
  let mut ia = 0
  let mut ib = 0
  while ia < na && ib < nb {
    let ca = match a.get_char(ia) {
      Some(c) => {
        ia += if c.to_int() > 0xFFFF { 2 } else { 1 }
        c.to_int()
      }
      None => {
        ia += 1
        a[ia - 1].to_int()
      }
    }
    let cb = match b.get_char(ib) {
      Some(c) => {
        ib += if c.to_int() > 0xFFFF { 2 } else { 1 }
        c.to_int()
      }
      None => {
        ib += 1
        b[ib - 1].to_int()
      }
    }
    if ca != cb {
      return if ca < cb { -1 } else { 1 }
    }
  }
  if ia < na {
    1
  } else if ib < nb {
    -1
  } else {
    0
  }
}

///|
fn copy_ns_map(m : Map[String, String]) -> Map[String, String] {
  let out : Map[String, String] = Map([])
  for k, v in m {
    out[k] = v
  }
  out
}

///|
fn normalize_prefix_list(prefixes : Array[String]) -> Map[String, Bool] {
  let out : Map[String, Bool] = Map([])
  for p in prefixes {
    if p == "#default" {
      out[""] = true
    } else if p != "" {
      out[p] = true
    }
  }
  out
}

///|
fn collect_inherited_xml_attrs(
  ancestors : Array[@xml.Element],
  subtree_root : @xml.Element,
) -> Array[@xml.Attr] {
  // Per W3C C14N 1.0 §2.4, for Inclusive C14N on a document subset,
  // xml:* attributes (excluding xml:id per C14N 1.1; C14N 1.0 copies all xml:*)
  // from omitted ancestors are inherited onto the subtree root unless overridden.
  let present : Map[String, Bool] = Map([])
  for a in subtree_root.attrs {
    if a.namespace_uri == @xml.XML_NAMESPACE_URI {
      present[a.local_name] = true
    }
  }
  let inherited : Map[String, @xml.Attr] = Map([])
  for anc in ancestors {
    if anc.id == subtree_root.id {
      break
    }
    for a in anc.attrs {
      if a.namespace_uri == @xml.XML_NAMESPACE_URI &&
        a.local_name != "id" &&
        !present.contains(a.local_name) {
        inherited[a.local_name] = a
      }
    }
  }
  let out : Array[@xml.Attr] = []
  for _, a in inherited {
    out.push(a)
  }
  out
}

///|
fn render_element(
  sb : StringBuilder,
  el : @xml.Element,
  rendered_ns : Map[String, String],
  opts : C14nOptions,
  inc_prefixes : Map[String, Bool],
  extra_attrs : Array[@xml.Attr],
) -> Unit {
  if is_excluded(el.id, opts.excluded_element_ids) {
    return
  }

  let qname = el.qname()
  sb.write_char('<')
  sb.write_string(qname)

  // Compute namespace declarations to emit on this element
  let next_rendered = copy_ns_map(rendered_ns)
  let to_emit_ns : Array[(String, String)] = []

  // Build lookup of el's in-scope namespaces
  let scope_map : Map[String, String] = Map([])
  for ns in el.in_scope_ns {
    scope_map[ns.prefix] = ns.uri
  }

  match opts.mode {
    Exclusive => {
      // RFC 3741 §3: visibly utilized prefixes + InclusiveNamespaces PrefixList
      let candidate_prefixes : Map[String, Bool] = Map([])
      candidate_prefixes[el.prefix] = true
      for a in el.attrs {
        if a.prefix != "" && a.prefix != "xml" {
          candidate_prefixes[a.prefix] = true
        }
      }
      for p, _ in inc_prefixes {
        if p == "" || scope_map.contains(p) {
          candidate_prefixes[p] = true
        }
      }
      for p, _ in candidate_prefixes {
        if p == "xml" {
          continue
        }
        let cur_uri = scope_map.get(p).unwrap_or("")
        let prev_uri = rendered_ns.get(p).unwrap_or("")
        if p == "" {
          if cur_uri != prev_uri {
            to_emit_ns.push(("", cur_uri))
            if cur_uri == "" {
              next_rendered.remove("")
            } else {
              next_rendered[""] = cur_uri
            }
          }
        } else if cur_uri != "" && cur_uri != prev_uri {
          to_emit_ns.push((p, cur_uri))
          next_rendered[p] = cur_uri
        }
      }
    }
    Inclusive => {
      // W3C C14N 1.0 §2.3: all in-scope namespaces not yet rendered with same URI
      // Default namespace
      let cur_def = scope_map.get("").unwrap_or("")
      let prev_def = rendered_ns.get("").unwrap_or("")
      if cur_def != prev_def {
        to_emit_ns.push(("", cur_def))
        if cur_def == "" {
          next_rendered.remove("")
        } else {
          next_rendered[""] = cur_def
        }
      }
      // Prefixed namespaces
      for p, cur_uri in scope_map {
        if p == "" || p == "xml" {
          continue
        }
        if cur_uri == "" {
          continue
        }
        let prev_uri = rendered_ns.get(p).unwrap_or("")
        if cur_uri != prev_uri {
          to_emit_ns.push((p, cur_uri))
          next_rendered[p] = cur_uri
        }
      }
    }
  }

  // Sort namespace declarations: default ("") first, then lexicographically by Unicode code point
  to_emit_ns.sort_by((a, b) => lex_compare_unicode(a.0, b.0))
  for item in to_emit_ns {
    let (p, uri) = item
    if p == "" {
      sb.write_string(" xmlns=\"")
    } else {
      sb.write_string(" xmlns:")
      sb.write_string(p)
      sb.write_string("=\"")
    }
    write_escaped_attr(sb, uri)
    sb.write_char('"')
  }

  // Merge and sort regular attributes by (namespace_uri, local_name) in Unicode lexicographical order
  let all_attrs : Array[@xml.Attr] = []
  for a in el.attrs {
    all_attrs.push(a)
  }
  for a in extra_attrs {
    all_attrs.push(a)
  }
  all_attrs.sort_by((a, b) => {
    let c = lex_compare_unicode(a.namespace_uri, b.namespace_uri)
    if c != 0 {
      c
    } else {
      lex_compare_unicode(a.local_name, b.local_name)
    }
  })
  for a in all_attrs {
    sb.write_char(' ')
    sb.write_string(a.qname())
    sb.write_string("=\"")
    write_escaped_attr(sb, a.value)
    sb.write_char('"')
  }
  sb.write_char('>')

  // Render children
  for ch in el.children {
    match ch {
      Element(sub) =>
        render_element(sb, sub, next_rendered, opts, inc_prefixes, [])
      Text(t, _) => write_escaped_text(sb, t)
      Comment(c, _) =>
        if opts.with_comments {
          sb.write_string("<!--")
          sb.write_string(c)
          sb.write_string("-->")
        }
      ProcessingInstruction(target, data, _) => {
        sb.write_string("<?")
        sb.write_string(target)
        if data != "" {
          sb.write_char(' ')
          sb.write_string(data)
        }
        sb.write_string("?>")
      }
    }
  }

  sb.write_string("</")
  sb.write_string(qname)
  sb.write_char('>')
}

///|
/// Canonicalizes an entire XML `Document` according to `opts`.
pub fn canonicalize_document(
  doc : @xml.Document,
  opts~ : C14nOptions = C14nOptions::exclusive(),
) -> String {
  let sb = StringBuilder()
  let inc_prefixes = normalize_prefix_list(opts.inclusive_prefixes)

  // Prolog misc nodes (each followed by '\n')
  for m in doc.prolog {
    match m {
      Comment(c, _) =>
        if opts.with_comments {
          sb.write_string("<!--")
          sb.write_string(c)
          sb.write_string("-->\n")
        }
      ProcessingInstruction(target, data, _) => {
        sb.write_string("<?")
        sb.write_string(target)
        if data != "" {
          sb.write_char(' ')
          sb.write_string(data)
        }
        sb.write_string("?>\n")
      }
    }
  }

  let init_ns : Map[String, String] = Map([])
  render_element(sb, doc.root, init_ns, opts, inc_prefixes, [])

  // Epilog misc nodes (each preceded by '\n')
  for m in doc.epilog {
    match m {
      Comment(c, _) =>
        if opts.with_comments {
          sb.write_string("\n<!--")
          sb.write_string(c)
          sb.write_string("-->")
        }
      ProcessingInstruction(target, data, _) => {
        sb.write_string("\n<?")
        sb.write_string(target)
        if data != "" {
          sb.write_char(' ')
          sb.write_string(data)
        }
        sb.write_string("?>")
      }
    }
  }
  sb.to_string()
}

///|
/// Canonicalizes a specific subtree rooted at `target` (optionally within `doc`
/// so Inclusive C14N can inherit ancestor `xml:*` attributes).
pub fn canonicalize_element(
  target : @xml.Element,
  doc? : @xml.Document,
  opts~ : C14nOptions = C14nOptions::exclusive(),
) -> String {
  let sb = StringBuilder()
  let inc_prefixes = normalize_prefix_list(opts.inclusive_prefixes)
  let init_ns : Map[String, String] = Map([])
  let extra_attrs : Array[@xml.Attr] = match (opts.mode, doc) {
    (Inclusive, Some(d)) =>
      match d.ancestor_path(target.id) {
        Some(path) => collect_inherited_xml_attrs(path, target)
        None => []
      }
    _ => []
  }
  render_element(sb, target, init_ns, opts, inc_prefixes, extra_attrs)
  sb.to_string()
}
