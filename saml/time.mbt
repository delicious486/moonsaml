// Copyright 2026 MoonSAML Contributors
// SPDX-License-Identifier: Apache-2.0

///|
fn is_leap_year(year : Int32) -> Bool {
  (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

///|
fn days_in_month(year : Int32, month : Int32) -> Int32 {
  match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31
    4 | 6 | 9 | 11 => 30
    2 => if is_leap_year(year) { 29 } else { 28 }
    _ => 0
  }
}

///|
/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year : Int32, month : Int32, day : Int32) -> Int64 {
  let y = (if month <= 2 { year - 1 } else { year }).to_int64()
  let era = (if y >= 0L { y } else { y - 399L }) / 400L
  let yoe = y - era * 400L
  let m = month.to_int64()
  let doy = (153L * (m + (if m > 2L { -3L } else { 9L })) + 2L) / 5L +
    day.to_int64() -
    1L
  let doe = yoe * 365L + yoe / 4L - yoe / 100L + doy
  era * 146097L + doe - 719468L
}

///|
/// Howard Hinnant's days-to-civil inverse algorithm.
fn civil_from_days(z_in : Int64) -> (Int32, Int32, Int32) {
  let z = z_in + 719468L
  let era = (if z >= 0L { z } else { z - 146096L }) / 146097L
  let doe = z - era * 146097L
  let yoe = (doe - doe / 1460L + doe / 36524L - doe / 146096L) / 365L
  let y = yoe + era * 400L
  let doy = doe - (365L * yoe + yoe / 4L - yoe / 100L)
  let mp = (5L * doy + 2L) / 153L
  let d = (doy - (153L * mp + 2L) / 5L + 1L).to_int()
  let m = (mp + (if mp < 10L { 3L } else { -9L })).to_int()
  let year = (y + (if m <= 2 { 1L } else { 0L })).to_int()
  (year, m, d)
}

///|
fn parse_digits(s : String, start : Int32, len : Int32) -> Int32? {
  if start < 0 || start + len > s.length() {
    return None
  }
  let mut acc = 0
  for i in 0..<len {
    let c = s[start + i]
    if c < '0' || c > '9' {
      return None
    }
    acc = acc * 10 + (c.to_int() - '0'.to_int())
  }
  Some(acc)
}

///|
/// Parses an OASIS SAML 2.0 `xs:dateTime` UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`)
/// into exact Unix epoch seconds.
pub fn parse_saml_timestamp(raw : String) -> Int64 raise SamlError {
  let s = raw.trim().to_owned()
  let n = s.length()
  if n < 20 {
    raise SamlError::InvalidTimestamp(raw~)
  }
  if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
    raise SamlError::InvalidTimestamp(raw~)
  }
  let year = match parse_digits(s, 0, 4) {
    Some(v) => v
    None => raise SamlError::InvalidTimestamp(raw~)
  }
  let month = match parse_digits(s, 5, 2) {
    Some(v) => v
    None => raise SamlError::InvalidTimestamp(raw~)
  }
  let day = match parse_digits(s, 8, 2) {
    Some(v) => v
    None => raise SamlError::InvalidTimestamp(raw~)
  }
  let hour = match parse_digits(s, 11, 2) {
    Some(v) => v
    None => raise SamlError::InvalidTimestamp(raw~)
  }
  let minute = match parse_digits(s, 14, 2) {
    Some(v) => v
    None => raise SamlError::InvalidTimestamp(raw~)
  }
  let second = match parse_digits(s, 17, 2) {
    Some(v) => v
    None => raise SamlError::InvalidTimestamp(raw~)
  }
  if month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) {
    raise SamlError::InvalidTimestamp(raw~)
  }
  if hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59 {
    raise SamlError::InvalidTimestamp(raw~)
  }

  let mut pos = 19
  // Optional fractional seconds (.123456)
  if pos < n && s[pos] == '.' {
    pos += 1
    let frac_start = pos
    while pos < n && s[pos] >= '0' && s[pos] <= '9' {
      pos += 1
    }
    if pos == frac_start {
      raise SamlError::InvalidTimestamp(raw~)
    }
  }

  // Mandatory timezone designator ('Z' or '+HH:MM' / '-HH:MM')
  let tz_offset_secs : Int64 = if pos + 1 == n &&
    (s[pos] == 'Z' || s[pos] == 'z') {
    0L
  } else if pos + 6 == n &&
    (s[pos] == '+' || s[pos] == '-') &&
    s[pos + 3] == ':' {
    let sign = if s[pos] == '+' { 1L } else { -1L }
    let tzh = match parse_digits(s, pos + 1, 2) {
      Some(v) => v
      None => raise SamlError::InvalidTimestamp(raw~)
    }
    let tzm = match parse_digits(s, pos + 4, 2) {
      Some(v) => v
      None => raise SamlError::InvalidTimestamp(raw~)
    }
    if tzh > 23 || tzm > 59 {
      raise SamlError::InvalidTimestamp(raw~)
    }
    sign * (tzh.to_int64() * 3600L + tzm.to_int64() * 60L)
  } else {
    raise SamlError::InvalidTimestamp(raw~)
  }

  let days = days_from_civil(year, month, day)
  days * 86400L +
  hour.to_int64() * 3600L +
  minute.to_int64() * 60L +
  second.to_int64() -
  tz_offset_secs
}

///|
fn pad2(v : Int32) -> String {
  if v < 10 {
    "0\{v}"
  } else {
    "\{v}"
  }
}

///|
fn pad4(v : Int32) -> String {
  if v < 10 {
    "000\{v}"
  } else if v < 100 {
    "00\{v}"
  } else if v < 1000 {
    "0\{v}"
  } else {
    "\{v}"
  }
}

///|
/// Formats Unix epoch seconds into canonical SAML 2.0 UTC `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_saml_timestamp(unix_secs : Int64) -> String {
  let mut days = unix_secs / 86400L
  let mut rem = unix_secs % 86400L
  if rem < 0L {
    rem += 86400L
    days -= 1L
  }
  let (year, month, day) = civil_from_days(days)
  let hour = (rem / 3600L).to_int()
  let minute = (rem % 3600L / 60L).to_int()
  let second = (rem % 60L).to_int()
  "\{pad4(year)}-\{pad2(month)}-\{pad2(day)}T\{pad2(hour)}:\{pad2(minute)}:\{pad2(second)}Z"
}
