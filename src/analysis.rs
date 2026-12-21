//! Dataflow-lite analyses: file-level constant propagation, hybrid
//! combiner verification, and PQC buffer/MTU overflow prediction.
//!
//! All three are honest heuristics over one file's text/identifiers —
//! not inter-procedural dataflow, not proofs. See docs/DESIGN.md.

use std::collections::{BTreeMap, HashSet};

use crate::rules;
use crate::scanner::{make_finding, Finding};

#[derive(Debug, Clone, PartialEq)]
pub enum ConstVal {
    Num(u64),
    Str(String),
}

/// Track simple literal bindings: `#define N v`, `const/let/var/val/final
/// NAME [: type] = v`, Go `const NAME = v`, Python/JS `NAME = v` where
/// NAME looks constant-ish or the value is a quoted algorithm string.
/// Later bindings win (no scope analysis — documented limit).
pub fn collect_constants(source: &str) -> BTreeMap<String, ConstVal> {
    let helpers = collect_string_helpers(source);
    let mut map = BTreeMap::new();
    let mut current_def: Option<String> = None;
    for raw in source.lines() {
        let line = raw.trim().trim_end_matches([';', ',']);
        // Track the enclosing Python function so `return <constructed>`
        // binds the function name to the folded string: a wrapper that
        // returns "sha1" makes `hashlib.new(wrapper(), ...)` resolvable.
        if let Some(rest) = line.strip_prefix("def ") {
            if let Some(name) = rest.split('(').next() {
                let name = name.trim();
                if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    current_def = Some(name.to_owned());
                }
            }
            continue;
        }
        if !raw.starts_with([' ', '\t']) && !line.is_empty() {
            current_def = None;
        }
        if let Some(expr) = line.strip_prefix("return ") {
            if let (Some(def), Some(folded)) = (&current_def, fold_string_expr(expr, &helpers)) {
                map.insert(def.clone(), ConstVal::Str(folded));
            }
            continue;
        }
        let rest = if let Some(r) = line.strip_prefix("#define ") {
            Some(r.trim())
        } else {
            let mut r = line;
            for kw in [
                "pub const ",
                "const ",
                "static final ",
                "final ",
                "let mut ",
                "let ",
                "var ",
                "val ",
                "static const ",
                "constexpr ",
                "public static final ",
                "private static final ",
            ] {
                if let Some(x) = r.strip_prefix(kw) {
                    r = x.trim();
                    break;
                }
            }
            Some(r)
        };
        let Some(rest) = rest else { continue };
        // NAME [: type] = value   |   #define NAME value
        let (name, value) = if line.starts_with("#define ") {
            match rest.split_once(char::is_whitespace) {
                Some((n, v)) => (n, v.trim()),
                None => continue,
            }
        } else if let Some((lhs, v)) = rest.split_once('=') {
            if v.starts_with('=') {
                continue;
            }
            let name = lhs.split(':').next().unwrap_or("").trim();
            // `int KEY_SIZE` / `String ALGO` (Java/C#/C style)
            let name = name.rsplit(char::is_whitespace).next().unwrap_or(name);
            (name, v.trim())
        } else {
            continue;
        };
        if name.is_empty()
            || !name.chars().all(|c| c.is_alphanumeric() || c == '_')
            || name.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            continue;
        }
        let value = value.trim().trim_end_matches([';', ',']).trim();
        // Constructed strings first: `ALGO = bytes([115,104,97,49]).decode()`,
        // `ALGO = "sha" + "1"`, `algo = _name([109, 100, 53])` all fold to
        // the algorithm name they build at runtime.
        if let Some(folded) = fold_string_expr(value, &helpers) {
            map.insert(name.to_owned(), ConstVal::Str(folded));
        } else if let Some(n) = eval_arith(value) {
            // Only keep numeric bindings that look like constants or were
            // declared with a keyword/#define, to limit noise. Simple
            // arithmetic folds too: `KEY_BITS = 512 * 2` is 1024.
            if line.starts_with('#')
                || line.contains("const")
                || line.contains("final")
                || line.contains("let")
                || line.contains("val")
                || name.chars().any(|c| c.is_uppercase())
            {
                map.insert(name.to_owned(), ConstVal::Num(n));
            }
        }
    }
    map
}

/// Numbers bound to identifiers appearing on a line (for parameter
/// extraction, e.g. `generate_key(KEY_SIZE)` with `KEY_SIZE = 1024`).
pub fn resolved_numbers(line: &str, consts: &BTreeMap<String, ConstVal>) -> Vec<u64> {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter_map(|tok| match consts.get(tok) {
            Some(ConstVal::Num(n)) => Some(*n),
            _ => None,
        })
        .collect()
}

/// Names of local helper functions that decode a byte-code list into a
/// string, e.g. `def _name(codes): return bytes(codes).decode()`.
/// Calls like `_name([115, 104, 97, 49])` then fold to `"sha1"`.
pub fn collect_string_helpers(source: &str) -> HashSet<String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut helpers = HashSet::new();
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("def ") else {
            continue;
        };
        let Some((name, params)) = rest.split_once('(') else {
            continue;
        };
        let name = name.trim();
        let param = params
            .split([')', ',', ':'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('*');
        if name.is_empty() || param.is_empty() {
            continue;
        }
        // Body: the def line itself (one-liner) plus following indented
        // lines, capped so a later function cannot leak in.
        let mut body = String::new();
        if let Some((_, after)) = line.split_once(':') {
            body.push_str(after);
        }
        for next in lines.iter().skip(i + 1).take(4) {
            if next.trim().is_empty() {
                continue;
            }
            if !next.starts_with([' ', '\t']) {
                break;
            }
            body.push('\n');
            body.push_str(next.trim());
        }
        let decodes_param = (body.contains(&format!("bytes({param})"))
            || body.contains(&format!("bytearray({param})"))
            || (body.contains("chr(") && body.contains(param)))
            && body.contains("return");
        if decodes_param {
            helpers.insert(name.to_owned());
        }
    }
    helpers
}

/// Split on top-level `+` (outside quotes/brackets) for concatenation.
fn split_top_level_plus(expr: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut current = String::new();
    for c in expr.chars() {
        match quote {
            Some(q) => {
                current.push(c);
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    current.push(c);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    current.push(c);
                }
                ')' | ']' | '}' => {
                    depth -= 1;
                    current.push(c);
                }
                '+' if depth == 0 => {
                    parts.push(current.trim().to_owned());
                    current = String::new();
                }
                _ => current.push(c),
            },
        }
    }
    parts.push(current.trim().to_owned());
    parts
}

fn unquote(expr: &str) -> Option<String> {
    let expr = expr.trim();
    let expr = expr
        .strip_prefix('b')
        .or_else(|| expr.strip_prefix('r'))
        .unwrap_or(expr);
    let bytes = expr.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0]
        && !expr[1..expr.len() - 1].contains(bytes[0] as char)
    {
        Some(expr[1..expr.len() - 1].to_owned())
    } else {
        None
    }
}

fn parse_int(token: &str) -> Option<u64> {
    let token = token.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    let token = token.replace('_', "");
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        token.parse().ok()
    }
}

fn parse_int_list(inner: &str) -> Option<Vec<u64>> {
    let inner = inner.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        if part.trim().is_empty() {
            continue;
        }
        out.push(parse_int(part)?);
        if out.len() > 64 {
            return None;
        }
    }
    Some(out)
}

fn codes_to_string(codes: &[u64]) -> Option<String> {
    if codes.len() > 64 {
        return None;
    }
    let bytes: Option<Vec<u8>> = codes.iter().map(|c| u8::try_from(*c).ok()).collect();
    String::from_utf8(bytes?).ok()
}

/// Strip a trailing `.decode(...)` / `.decode()` suffix, if present.
fn strip_decode_suffix(expr: &str) -> &str {
    let expr = expr.trim();
    if let Some(pos) = expr.rfind(".decode(") {
        if expr.ends_with(')') {
            return expr[..pos].trim();
        }
    }
    expr
}

/// Minimal base64 decoder (standard alphabet, padding optional).
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() > 256 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        if pad > 2 || chunk.len() < 2 {
            return None;
        }
        let mut acc = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            let v = if *b == b'=' { 0 } else { val(*b)? };
            acc |= v << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if pad < 2 && chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 && chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Constant-fold a string-construction expression to the string it
/// builds at runtime. Handles quoted literals, `+` concatenation,
/// `bytes([codes]).decode()`, `bytes.fromhex(..)`, `base64.b64decode(..)`,
/// `chr(n)` chains, `"".join(chr(n) for n in [..])` / `map(chr, [..])`,
/// `String.fromCharCode(..)`, and calls to local byte-decoder helpers
/// (see [`collect_string_helpers`]). Returns `None` for anything with a
/// runtime-dependent part — folding never guesses.
pub fn fold_string_expr(expr: &str, helpers: &HashSet<String>) -> Option<String> {
    let expr = expr.trim().trim_end_matches([';', ',']).trim();
    if expr.is_empty() || expr.len() > 512 {
        return None;
    }
    // Concatenation of foldable parts: "sha" + "1", chr(115) + chr(104)...
    let parts = split_top_level_plus(expr);
    if parts.len() > 1 {
        let mut out = String::new();
        for part in &parts {
            out.push_str(&fold_string_expr(part, helpers)?);
        }
        return Some(out);
    }
    if let Some(s) = unquote(expr) {
        return Some(s);
    }
    let core = strip_decode_suffix(expr);
    // bytes([115, 104, 97, 49]) / bytearray([...])
    for prefix in ["bytes([", "bytearray(["] {
        if let Some(rest) = core.strip_prefix(prefix) {
            let inner = rest.strip_suffix("])")?;
            return codes_to_string(&parse_int_list(inner)?);
        }
    }
    // bytes.fromhex("73686131")
    if let Some(rest) = core.strip_prefix("bytes.fromhex(") {
        let hex = unquote(rest.strip_suffix(')')?)?;
        if hex.len() % 2 != 0 || hex.len() > 128 {
            return None;
        }
        let bytes: Option<Vec<u8>> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect();
        return String::from_utf8(bytes?).ok();
    }
    // base64.b64decode("c2hhMQ==") / b64decode("...")
    for prefix in ["base64.b64decode(", "b64decode("] {
        if let Some(rest) = core.strip_prefix(prefix) {
            let encoded = unquote(rest.strip_suffix(')')?)?;
            return String::from_utf8(base64_decode(&encoded)?).ok();
        }
    }
    // chr(115)
    if let Some(rest) = core.strip_prefix("chr(") {
        let n = parse_int(rest.strip_suffix(')')?)?;
        return char::from_u32(u32::try_from(n).ok()?).map(|c| c.to_string());
    }
    // String.fromCharCode(115, 104, 97, 49)
    if let Some(rest) = core.strip_prefix("String.fromCharCode(") {
        let codes = parse_int_list(rest.strip_suffix(')')?)?;
        return codes_to_string(&codes);
    }
    // "".join(chr(n) for n in [..]) / "".join(map(chr, [..])) /
    // "".join([chr(115), chr(104)])
    if let Some(pos) = core.find(".join(") {
        let sep = unquote(&core[..pos])?;
        let inner = core[pos + ".join(".len()..].strip_suffix(')')?.trim();
        if let Some(list) = inner
            .strip_prefix("map(chr,")
            .and_then(|r| r.trim().strip_prefix('['))
            .and_then(|r| r.strip_suffix("])"))
        {
            let codes = parse_int_list(list)?;
            let chars: Option<Vec<String>> = codes
                .iter()
                .map(|c| char::from_u32(u32::try_from(*c).ok()?).map(|ch| ch.to_string()))
                .collect();
            return Some(chars?.join(&sep));
        }
        if inner.contains("chr(") && inner.contains(" for ") {
            let list = inner
                .rsplit_once('[')
                .and_then(|(_, r)| r.strip_suffix(']'))?;
            let codes = parse_int_list(list)?;
            let chars: Option<Vec<String>> = codes
                .iter()
                .map(|c| char::from_u32(u32::try_from(*c).ok()?).map(|ch| ch.to_string()))
                .collect();
            return Some(chars?.join(&sep));
        }
        if let Some(list) = inner.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let mut pieces = Vec::new();
            for part in list.split(',') {
                if part.trim().is_empty() {
                    continue;
                }
                pieces.push(fold_string_expr(part, helpers)?);
            }
            return Some(pieces.join(&sep));
        }
        return None;
    }
    // Local byte-decoder helper: _name([115, 104, 97, 49])
    if let Some((name, rest)) = core.split_once("([") {
        let name = name.trim().rsplit('.').next().unwrap_or(name).trim();
        if helpers.contains(name) {
            let inner = rest.strip_suffix("])")?;
            return codes_to_string(&parse_int_list(inner)?);
        }
    }
    None
}

/// Evaluate a simple integer arithmetic expression (`512 * 2`,
/// `(1024 + 1024) // 2`) with checked arithmetic. `None` for anything
/// containing identifiers, calls, or division by zero.
pub fn eval_arith(expr: &str) -> Option<u64> {
    let expr = expr.trim().trim_end_matches([';', ',']).trim();
    if expr.is_empty()
        || expr.len() > 128
        || !expr
            .chars()
            .all(|c| c.is_ascii_digit() || "xXabcdefABCDEF_+-*/%() ".contains(c))
        || !expr.chars().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    // Reject hex-letter soup that is really an identifier (e.g. `dead`):
    // a bare word with no digit-leading token is not arithmetic.
    if expr.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let chars: Vec<char> = expr.chars().collect();
    let mut pos = 0usize;
    fn parse_expr(chars: &[char], pos: &mut usize) -> Option<i64> {
        let mut value = parse_term(chars, pos)?;
        loop {
            skip_ws(chars, pos);
            match chars.get(*pos) {
                Some('+') => {
                    *pos += 1;
                    value = value.checked_add(parse_term(chars, pos)?)?;
                }
                Some('-') => {
                    *pos += 1;
                    value = value.checked_sub(parse_term(chars, pos)?)?;
                }
                _ => return Some(value),
            }
        }
    }
    fn parse_term(chars: &[char], pos: &mut usize) -> Option<i64> {
        let mut value = parse_factor(chars, pos)?;
        loop {
            skip_ws(chars, pos);
            match chars.get(*pos) {
                Some('*') => {
                    *pos += 1;
                    value = value.checked_mul(parse_factor(chars, pos)?)?;
                }
                Some('/') => {
                    *pos += 1;
                    if chars.get(*pos) == Some(&'/') {
                        *pos += 1;
                    }
                    let divisor = parse_factor(chars, pos)?;
                    if divisor == 0 {
                        return None;
                    }
                    value /= divisor;
                }
                Some('%') => {
                    *pos += 1;
                    let divisor = parse_factor(chars, pos)?;
                    if divisor == 0 {
                        return None;
                    }
                    value %= divisor;
                }
                _ => return Some(value),
            }
        }
    }
    fn parse_factor(chars: &[char], pos: &mut usize) -> Option<i64> {
        skip_ws(chars, pos);
        match chars.get(*pos)? {
            '(' => {
                *pos += 1;
                let value = parse_expr(chars, pos)?;
                skip_ws(chars, pos);
                if chars.get(*pos) != Some(&')') {
                    return None;
                }
                *pos += 1;
                Some(value)
            }
            '-' => {
                *pos += 1;
                parse_factor(chars, pos)?.checked_neg()
            }
            '+' => {
                *pos += 1;
                parse_factor(chars, pos)
            }
            c if c.is_ascii_digit() => {
                let start = *pos;
                while chars
                    .get(*pos)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    *pos += 1;
                }
                let token: String = chars[start..*pos].iter().collect();
                i64::try_from(parse_int(&token)?).ok()
            }
            _ => None,
        }
    }
    fn skip_ws(chars: &[char], pos: &mut usize) {
        while chars.get(*pos).is_some_and(|c| c.is_whitespace()) {
            *pos += 1;
        }
    }
    let value = parse_expr(&chars, &mut pos)?;
    skip_ws(&chars, &mut pos);
    if pos != chars.len() || value < 0 {
        return None;
    }
    u64::try_from(value).ok()
}

/// Extract a balanced `(...)` call starting at byte offset `start`
/// (which points at the callee name), including a trailing
/// `.decode(...)` and, for `chr(...)`, a following `+ chr(...)` chain.
fn extract_call(line: &str, start: usize) -> Option<String> {
    let bytes = line.as_bytes();
    let open = line[start..].find('(')? + start;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = open;
    while i < bytes.len() {
        match quote {
            Some(q) => {
                if bytes[i] == q {
                    quote = None;
                }
            }
            None => match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'(' | b'[' => depth += 1,
                b')' | b']' => {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    // Trailing .decode(...) and chr-chain continuations.
    loop {
        let rest = &line[i..];
        let trimmed = rest.trim_start();
        let skipped = rest.len() - trimmed.len();
        if trimmed.starts_with(".decode(") {
            let sub = extract_call(line, i + skipped + 1)?;
            i += skipped + 1 + sub.len();
        } else if let Some(after_plus) = trimmed.strip_prefix('+') {
            let after_plus = after_plus.trim_start();
            if after_plus.starts_with("chr(") {
                let offset = line.len() - after_plus.len();
                let sub = extract_call(line, offset)?;
                i = offset + sub.len();
            } else {
                break;
            }
        } else {
            break;
        }
    }
    Some(line[start..i].to_owned())
}

/// Findings for algorithm names built inline by string construction
/// where constant propagation cannot see a binding: `getattr(hashlib,
/// _name([109, 100, 53]))`, `importlib.import_module("..." +
/// _name([114, 115, 97]))`, `hashlib.new(bytes([115,104,97,49]).decode())`.
/// Simple assignments/returns of a constructed string are left to
/// constant propagation (the usage site gets the finding instead).
pub fn constructed_findings(source: &str, file: &str, language: &'static str) -> Vec<Finding> {
    let helpers = collect_string_helpers(source);
    let lines: Vec<&str> = source.lines().collect();
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
    for (idx, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        if line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        // Candidate construction expressions on this line.
        let mut candidates: Vec<(usize, String)> = Vec::new();
        let mut markers: Vec<String> = [
            "bytes([",
            "bytearray([",
            "bytes.fromhex(",
            "b64decode(",
            "String.fromCharCode(",
            "chr(",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for helper in &helpers {
            markers.push(format!("{helper}(["));
        }
        for marker in &markers {
            let mut search_from = 0usize;
            while let Some(pos) = line[search_from..].find(marker.as_str()) {
                let start = search_from + pos;
                if let Some(expr) = extract_call(line, start) {
                    candidates.push((start, expr));
                }
                search_from = start + marker.len();
            }
        }
        // Quoted concatenation: "sha" + "1".
        if line.contains('+') && (line.contains('"') || line.contains('\'')) {
            for part in split_top_level_plus(line) {
                let part = part.trim().trim_end_matches([')', ']', ',', ';']);
                let part = part
                    .rsplit(['(', '[', '=', ':'])
                    .next()
                    .unwrap_or(part)
                    .trim();
                if unquote(part).is_some() {
                    // Rebuild the full concat run around this literal is
                    // overkill; fold the whole RHS-ish segment instead.
                    if let Some(eq) = line.find('=') {
                        candidates.push((eq + 1, line[eq + 1..].trim().to_owned()));
                    }
                    break;
                }
            }
        }
        for (start, expr) in candidates {
            let Some(folded) = fold_string_expr(&expr, &helpers) else {
                continue;
            };
            let Some(rule) = rules::match_token(&folded) else {
                continue;
            };
            // Assignment/return of exactly this expression: constant
            // propagation flags the usage site; don't double-report.
            let rhs = line
                .split_once('=')
                .filter(|(_, v)| !v.starts_with('='))
                .map(|(_, v)| v.trim());
            if rhs == Some(expr.trim())
                || line.strip_prefix("return ").map(str::trim) == Some(expr.trim())
            {
                continue;
            }
            if !seen.insert((idx + 1, rule.id)) {
                continue;
            }
            let mut finding = make_finding(
                rule,
                file,
                idx + 1,
                start + 1,
                language,
                &folded,
                line.to_owned(),
                None,
            );
            finding.guidance = format!(
                "{} (Detected via constant-folded string construction: the algorithm \
                 name is built at runtime, e.g. from byte codes.)",
                finding.guidance
            );
            // RSA parameter: look for key_size in this line or the next
            // few (the generate call usually follows the module load).
            if rule.algorithm == "RSA" {
                for window_line in lines.iter().skip(idx).take(9) {
                    if let Some(pos) = window_line.find("key_size") {
                        let rest = &window_line[pos + "key_size".len()..];
                        if let Some(eq) = rest.find('=') {
                            let mut expr_text: String = rest[eq + 1..]
                                .chars()
                                .take_while(|c| c.is_ascii_digit() || "xX_+-*/%() ".contains(*c))
                                .collect();
                            // Drop closing parens belonging to the call.
                            while expr_text.trim_end().ends_with(')')
                                && expr_text.matches(')').count() > expr_text.matches('(').count()
                            {
                                let trimmed = expr_text.trim_end().len();
                                expr_text.truncate(trimmed - 1);
                            }
                            if let Some(size) = eval_arith(expr_text.trim()) {
                                if [512, 1024, 2048, 3072, 4096].contains(&size) {
                                    finding.parameter = Some(format!("RSA-{size}"));
                                    if size < 2048 {
                                        finding.guidance = format!(
                                            "{} RSA-{size} is also classically undersized \
                                             (<2048 bits): treat as urgent.",
                                            finding.guidance
                                        );
                                    }
                                }
                            }
                        }
                        break;
                    }
                }
            }
            findings.push(finding);
        }
    }
    findings
}

const CLASSICAL: &[&str] = &["x25519", "ecdh", "curve25519", "scalarmult"];
const PQ: &[&str] = &["mlkem", "ml_kem", "kyber"];
const COMBINERS: &[&str] = &[
    "hkdf",
    "xwing",
    "x_wing",
    "combiner",
    "concatkdf",
    "shake256",
    "sha512",
    "sha256",
    "blake3",
    "kdf",
];

fn contains_any(lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| lower.contains(n))
}

/// Hybrid combiner verification (intra-file, heuristic):
/// both classical + ML-KEM present → look for a combiner/KDF call whose
/// line (or ±2 lines) references both secret-ish names or both
/// algorithm families. Emits hybrid-ok (info) or hybrid-uncombined
/// (warning). Classical-only files get a downgrade-risk note appended
/// by the caller via `classical_only`.
pub fn hybrid_findings(source: &str, file: &str, language: &'static str) -> (Vec<Finding>, bool) {
    let lower = source.to_ascii_lowercase();
    let has_classical = contains_any(&lower, CLASSICAL);
    let has_pq = contains_any(&lower, PQ);
    if has_classical && !has_pq {
        return (Vec::new(), true);
    }
    if !(has_classical && has_pq) {
        return (Vec::new(), false);
    }
    let lines: Vec<&str> = source.lines().collect();
    let mut combined_at: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let l = line.to_ascii_lowercase();
        if !contains_any(&l, COMBINERS) {
            continue;
        }
        let window: String = lines[i.saturating_sub(2)..=(i + 2).min(lines.len() - 1)]
            .join("\n")
            .to_ascii_lowercase();
        let refs_classical = contains_any(&window, CLASSICAL)
            || window.contains("classical")
            || window.contains("x25519_secret")
            || window.contains("ecdh_secret");
        let refs_pq = contains_any(&window, PQ)
            || window.contains("kem_secret")
            || window.contains("pq_secret")
            || window.contains("mlkem_secret");
        // A combiner line naming two secret variables also counts.
        let secret_refs = window.matches("secret").count();
        if (refs_classical && refs_pq) || secret_refs >= 2 {
            combined_at = Some(i);
            break;
        }
    }
    let pq_line = lines
        .iter()
        .position(|l| contains_any(&l.to_ascii_lowercase(), PQ))
        .unwrap_or(0);
    let (rule_id, line_idx, matched) = match combined_at {
        Some(i) => ("PQC205", i, "hybrid-ok"),
        None => ("PQC113", pq_line, "hybrid-uncombined"),
    };
    let snippet = lines
        .get(line_idx)
        .map(|l| l.trim().to_owned())
        .unwrap_or_default();
    (
        vec![make_finding(
            rules::rule_by_id(rule_id),
            file,
            line_idx + 1,
            1,
            language,
            matched,
            snippet,
            None,
        )],
        false,
    )
}

/// (label, bytes) of PQC artifacts a fixed buffer may need to hold.
pub const PQC_SIZES: &[(&str, u64)] = &[
    ("ML-KEM-768 public key", 1184),
    ("ML-KEM-768 ciphertext", 1088),
    ("ML-DSA-65 signature", 3309),
    ("ML-DSA-65 public key", 1952),
];

const CRYPTO_CONTEXT: &[&str] = &[
    "key",
    "sig",
    "cert",
    "crypto",
    "handshake",
    "packet",
    "udp",
    "token",
    "public",
    "private",
    "kem",
    "dsa",
    "rsa",
    "cipher",
    "nonce",
    "jwt",
    "header",
    "mtu",
];

/// Extract (size, kind) fixed-buffer declarations from one line:
/// Rust `[u8; N]`, C `char x[N]`/`uint8_t x[N]`, Go `[N]byte`,
/// Java `new byte[N]`, SQL `VARCHAR(N)`/`VARBINARY(N)`.
fn buffer_sizes(line: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let upper = line.to_ascii_uppercase();
    for kw in ["VARCHAR(", "VARBINARY(", "BINARY("] {
        if let Some(pos) = upper.find(kw) {
            let rest = &upper[pos + kw.len()..];
            let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = num.parse() {
                out.push(n);
            }
        }
    }
    // [u8; N] and [N]byte and byte[N] / char x[N]
    let bytes: Vec<char> = line.chars().collect();
    for i in 0..bytes.len() {
        if bytes[i] == '[' {
            let inner: String = bytes[i + 1..].iter().take_while(|c| **c != ']').collect();
            let inner = inner.trim();
            if let Ok(n) = inner.parse::<u64>() {
                out.push(n);
            } else if let Some((_, n)) = inner.rsplit_once(';') {
                if let Ok(n) = n.trim().parse::<u64>() {
                    out.push(n);
                }
            }
        }
    }
    out
}

/// Warn where a fixed buffer/column in crypto context is smaller than
/// PQC artifacts. Honest heuristic: context = crypto words on the line
/// or within ±2 lines.
pub fn buffer_findings(source: &str, file: &str, language: &'static str) -> Vec<Finding> {
    let lines: Vec<&str> = source.lines().collect();
    let mut findings = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let mut sizes = buffer_sizes(line);
        sizes.sort_unstable();
        sizes.dedup();
        for size in sizes {
            if size == 0 || size >= 3309 {
                continue;
            }
            // Context is the declaration line itself: a ±line window
            // false-positives on neighbouring unrelated buffers.
            let window = line.to_ascii_lowercase();
            if !contains_any(&window, CRYPTO_CONTEXT) {
                continue;
            }
            let overflowing: Vec<String> = PQC_SIZES
                .iter()
                .filter(|(_, need)| size < *need)
                .map(|(label, need)| format!("{label} ({need} B)"))
                .collect();
            if overflowing.is_empty() {
                continue;
            }
            let mut guidance = format!(
                "Fixed size {size} B in crypto context overflows: {}. Enlarge or use dynamic length-prefixed storage before PQC migration.",
                overflowing.join(", ")
            );
            if size < 1500
                && (window.contains("udp")
                    || window.contains("packet")
                    || window.contains("handshake")
                    || window.contains("mtu"))
            {
                guidance.push_str(
                    " Also below the 1500-byte Ethernet MTU: ML-KEM/ML-DSA handshake flights will fragment — test PMTU/UDP fragmentation behaviour.",
                );
            }
            let mut f = make_finding(
                rules::rule_by_id("PQC112"),
                file,
                i + 1,
                1,
                language,
                &format!("buffer[{size}]"),
                line.trim().to_owned(),
                Some(format!("{size} B")),
            );
            f.guidance = guidance;
            findings.push(f);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_numeric_and_string() {
        let src = "const KEY_SIZE: usize = 1024;\n#define ALGO \"RSA\"\nALGO2 = \"SHA1\"\nlet x = compute();\n";
        let c = collect_constants(src);
        assert_eq!(c.get("KEY_SIZE"), Some(&ConstVal::Num(1024)));
        assert_eq!(c.get("ALGO"), Some(&ConstVal::Str("RSA".into())));
        assert_eq!(c.get("ALGO2"), Some(&ConstVal::Str("SHA1".into())));
        assert!(!c.contains_key("x"));
        assert_eq!(resolved_numbers("gen(KEY_SIZE)", &c), vec![1024]);
        assert!(resolved_numbers("gen(OTHER)", &c).is_empty());
    }

    #[test]
    fn fold_string_constructions() {
        let helpers: HashSet<String> = ["_name".to_string()].into_iter().collect();
        let cases = [
            ("bytes([115, 104, 97, 49]).decode()", "sha1"),
            ("bytearray([109, 100, 53]).decode('utf-8')", "md5"),
            ("\"sha\" + \"1\"", "sha1"),
            ("chr(115) + chr(104) + chr(97) + chr(49)", "sha1"),
            ("\"\".join(chr(n) for n in [109, 100, 53])", "md5"),
            ("\"\".join(map(chr, [109, 100, 53]))", "md5"),
            ("bytes.fromhex(\"73686131\").decode()", "sha1"),
            ("base64.b64decode(\"c2hhMQ==\").decode()", "sha1"),
            ("String.fromCharCode(109, 100, 53)", "md5"),
            ("_name([114, 115, 97])", "rsa"),
            ("\"prefix.\" + _name([114, 115, 97])", "prefix.rsa"),
        ];
        for (expr, expected) in cases {
            assert_eq!(
                fold_string_expr(expr, &helpers).as_deref(),
                Some(expected),
                "{expr}"
            );
        }
        // Runtime-dependent expressions never fold.
        assert_eq!(fold_string_expr("bytes(codes).decode()", &helpers), None);
        assert_eq!(fold_string_expr("_name(codes)", &helpers), None);
        assert_eq!(fold_string_expr("os.environ['ALGO']", &helpers), None);
        assert_eq!(fold_string_expr("unknown_helper([109])", &helpers), None);
    }

    #[test]
    fn constants_fold_construction_and_arithmetic() {
        let src = "def _name(codes):\n    return bytes(codes).decode()\n\
                   algo = _name([115, 104, 97, 49])\n\
                   KEY_BITS = 512 * 2\n\
                   def wrapped():\n    return bytes([109, 100, 53]).decode()\n";
        let c = collect_constants(src);
        assert_eq!(c.get("algo"), Some(&ConstVal::Str("sha1".into())));
        assert_eq!(c.get("KEY_BITS"), Some(&ConstVal::Num(1024)));
        assert_eq!(c.get("wrapped"), Some(&ConstVal::Str("md5".into())));
        assert_eq!(eval_arith("(512 + 512) // 2"), Some(512));
        assert_eq!(eval_arith("512 * KEY"), None);
        assert_eq!(eval_arith("1 / 0"), None);
    }

    #[test]
    fn constructed_findings_inline_only() {
        let src = "def _name(codes):\n    return bytes(codes).decode()\n\
                   algo = _name([115, 104, 97, 49])\n\
                   fn = getattr(hashlib, _name([109, 100, 53]))\n\
                   clean = getattr(hashlib, _name([115, 104, 97, 50, 53, 54]))\n";
        let f = constructed_findings(src, "a.py", "python");
        // Assignment folds via constant propagation (usage site), the
        // getattr MD5 is inline; SHA-256 strong is also reported inline.
        let algos: Vec<&str> = f.iter().map(|x| x.algorithm).collect();
        assert_eq!(algos, vec!["MD5", "SHA-256"], "{f:?}");
        assert_eq!(f[0].matched_text, "md5");
    }

    #[test]
    fn hybrid_combined_vs_uncombined() {
        let combined = "let a = x25519_secret();\nlet b = mlkem_secret();\nlet k = hkdf(a_secret, b_secret, ctx);\n";
        let (f, _) = hybrid_findings(combined, "a.rs", "rust");
        assert_eq!(f[0].rule_id, "PQC205");
        let uncombined = "let a = x25519_dh();\nlet b = ml_kem_encap();\nuse_separately(a, b);\n";
        let (f, _) = hybrid_findings(uncombined, "a.rs", "rust");
        assert_eq!(f[0].rule_id, "PQC113");
        let (f, classical_only) = hybrid_findings("x25519_dh();", "a.rs", "rust");
        assert!(f.is_empty() && classical_only);
    }

    #[test]
    fn buffer_overflow_and_clean() {
        let src = "let sig: [u8; 512] = [0; 512]; // signature buffer\nlet data: [u8; 64] = [0; 64];\nCREATE TABLE t (public_key VARCHAR(512));\nlet big_key: [u8; 4096] = [0; 4096];\n";
        let f = buffer_findings(src, "a.rs", "rust");
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f[0].guidance.contains("ML-DSA-65 signature (3309 B)"));
        let mtu = buffer_findings("char handshake_packet[1200]; // udp\n", "a.c", "c");
        assert!(mtu[0].guidance.contains("MTU"));
    }
}
