//! LLVM IR secret-taint analysis (KyberSlash class).
//!
//! A deliberately small, inter-procedural taint tracker over textual
//! LLVM IR (`.ll`). Secret sources are name-based: function arguments
//! and SSA values whose names contain a secret pattern (default:
//! `secret`, `sk`, `private`, `decaps`, `nonce`, `key_material`), plus
//! results of calls to known decapsulation/KEM functions. Taint
//! propagates through arithmetic, bitwise ops, `phi`, `select`, casts,
//! `icmp`, and loads through tainted pointers. Sinks:
//!
//! * `sdiv`/`udiv`/`srem`/`urem` with a tainted operand — variable-time
//!   division on secret data (the KyberSlash bug class);
//! * `br i1` on a tainted condition — secret-dependent control flow;
//! * `getelementptr`/`load`/`store` with a tainted index —
//!   secret-indexed memory access (cache-timing leak);
//! * `select` on a tainted condition — reported at info level, since
//!   `select` usually lowers to a conditional move but is not
//!   guaranteed constant-time on every target.
//!
//! Inter-procedural: per-function summaries (which parameters reach
//! a sink, which parameters taint the return value) are computed to
//! a fixpoint, so a secret passed from a caller into a helper that
//! divides by it is flagged with a cross-function taint path.
//!
//! Limits (see docs/DESIGN.md): name-based sources, no alias
//! analysis, no points-to/heap taint, direct calls only. This is a
//! lint with a taint path, not a constant-time proof.

use std::collections::{HashMap, HashSet};

use crate::rules;
use crate::scanner::{make_finding, Finding};

pub const DEFAULT_SECRET_PATTERNS: &[&str] = &[
    "secret",
    "sk",
    "private",
    "decaps",
    "nonce",
    "key_material",
    "keymaterial",
];

const DECAPS_CALLS: &[&str] = &[
    "decaps",
    "decapsulate",
    "kem_dec",
    "crypto_kem_dec",
    "mlkem_dec",
    "kyber_dec",
];

fn is_secret_name(name: &str, patterns: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    patterns.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        if p.len() <= 2 {
            // Short patterns ("sk") must appear as a whole segment so
            // `%mask` or `%task` are not secret sources.
            lower
                .split(|c: char| !c.is_alphanumeric())
                .any(|seg| seg == p)
        } else {
            lower.contains(&p)
        }
    })
}

/// Extract `%name` SSA references from an IR fragment.
fn ssa_refs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let start = i + 1;
            let mut end = start;
            if end < bytes.len() && bytes[end] == b'"' {
                end += 1;
                while end < bytes.len() && bytes[end] != b'"' {
                    end += 1;
                }
                if end > start + 1 {
                    out.push(text[start + 1..end].to_owned());
                }
                i = end + 1;
                continue;
            }
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'.' | b'-'))
            {
                end += 1;
            }
            if end > start {
                out.push(text[start..end].to_owned());
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone)]
struct IrFunction {
    name: String,
    params: Vec<String>,
    /// (line_no, raw_line) body lines excluding define/closing brace.
    body: Vec<(usize, String)>,
}

fn parse_functions(source: &str) -> Vec<IrFunction> {
    let mut functions = Vec::new();
    let mut current: Option<IrFunction> = None;
    for (idx, raw) in source.lines().enumerate() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("define ") {
            let name = rest
                .split('@')
                .nth(1)
                .and_then(|s| s.split('(').next())
                .unwrap_or("?")
                .trim()
                .trim_matches('"')
                .to_owned();
            // Parameter list: first '(' after the name to its match.
            let params = match rest.find('(') {
                Some(open) => {
                    let mut depth = 0i32;
                    let mut close = rest.len();
                    for (i, c) in rest[open..].char_indices() {
                        match c {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    close = open + i;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    ssa_refs(&rest[open..close])
                }
                None => Vec::new(),
            };
            current = Some(IrFunction {
                name,
                params,
                body: Vec::new(),
            });
            continue;
        }
        if line == "}" {
            if let Some(f) = current.take() {
                functions.push(f);
            }
            continue;
        }
        if let Some(f) = &mut current {
            if !line.is_empty() && !line.starts_with(';') {
                f.body.push((idx + 1, raw.to_owned()));
            }
        }
    }
    functions
}

/// Summary of one function: for each parameter index, the sink
/// findings (rule_id, line, snippet) reached when only that
/// parameter is tainted, and whether the return value is tainted.
#[derive(Debug, Clone, Default)]
struct Summary {
    sinks_by_param: HashMap<usize, Vec<(String, usize, String)>>,
    return_tainted_by_param: HashSet<usize>,
}

struct BodyResult {
    findings: Vec<Finding>,
    return_tainted: bool,
}

/// Parse a call instruction: callee name and argument SSA refs in
/// order. Returns None for indirect calls.
fn parse_call(instr: &str) -> Option<(String, Vec<String>)> {
    let at = instr.find('@')?;
    let rest = &instr[at + 1..];
    let name_end = rest.find('(')?;
    let name = rest[..name_end].trim().trim_matches('"').to_owned();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    // Argument refs: SSA refs inside the outermost parentheses,
    // split at top-level commas so each argument contributes its
    // first SSA ref (if any).
    let args_text = &rest[name_end + 1..];
    let mut args = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    let mut parts = Vec::new();
    for c in args_text.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    for part in parts {
        args.push(ssa_refs(&part).into_iter().next().unwrap_or_default());
    }
    Some((name, args))
}

#[allow(clippy::too_many_arguments)]
fn analyze_body(
    func: &IrFunction,
    file: &str,
    patterns: &[String],
    initial_taint: &HashMap<String, String>,
    name_sources: bool,
    summaries: &HashMap<String, Summary>,
    emit_call_sinks: bool,
) -> BodyResult {
    let mut findings = Vec::new();
    let mut tainted: HashSet<String> = initial_taint.keys().cloned().collect();
    let mut origin: HashMap<String, String> = initial_taint.clone();
    let mut return_tainted = false;
    let function_name = &func.name;

    for (line_no, raw) in &func.body {
        let line_no = *line_no;
        let line = raw.trim();
        let (def, instr) = match line.split_once('=') {
            Some((lhs, rhs)) if lhs.trim().starts_with('%') => (
                Some(
                    lhs.trim()
                        .trim_start_matches('%')
                        .trim_matches('"')
                        .to_owned(),
                ),
                rhs.trim(),
            ),
            _ => (None, line),
        };
        // `tail call`, `musttail call`, `call fastcc` etc.
        let opcode_owned;
        let instr_norm: &str = {
            let mut s = instr;
            for prefix in ["tail ", "musttail ", "notail "] {
                if let Some(r) = s.strip_prefix(prefix) {
                    s = r;
                }
            }
            if s.starts_with("call ") || s == "call" {
                opcode_owned = "call".to_string();
                s
            } else {
                opcode_owned = s.split_whitespace().next().unwrap_or("").to_string();
                s
            }
        };
        let opcode = opcode_owned.as_str();
        let operands = ssa_refs(instr_norm);
        let tainted_operands: Vec<&String> =
            operands.iter().filter(|o| tainted.contains(*o)).collect();

        let report = |rule_id: &str,
                      what: &str,
                      at_line: usize,
                      snippet: &str,
                      extra_path: &str,
                      findings: &mut Vec<Finding>| {
            let rule = rules::rule_by_id(rule_id);
            let path = tainted_operands
                .iter()
                .filter_map(|o| origin.get(*o))
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let mut finding = make_finding(
                rule,
                file,
                at_line,
                raw.len() - raw.trim_start().len() + 1,
                "llvm-ir",
                opcode,
                snippet.chars().take(160).collect(),
                None,
            );
            finding.guidance = format!(
                "{} Taint path: {}{} -> {what} in @{function_name}.",
                rule.guidance, path, extra_path
            );
            findings.push(finding);
        };

        match opcode {
            "sdiv" | "udiv" | "srem" | "urem" if !tainted_operands.is_empty() => {
                report(
                    "PQC401",
                    &format!("{opcode} on secret operand"),
                    line_no,
                    line,
                    "",
                    &mut findings,
                );
            }
            "br" if instr_norm.starts_with("br i1") && !tainted_operands.is_empty() => {
                report(
                    "PQC402",
                    "conditional branch on secret",
                    line_no,
                    line,
                    "",
                    &mut findings,
                );
            }
            "getelementptr"
                if tainted_operands
                    .iter()
                    .any(|o| operands.iter().position(|x| x == *o).is_some_and(|p| p > 0)) =>
            {
                report(
                    "PQC403",
                    "secret-indexed getelementptr",
                    line_no,
                    line,
                    "",
                    &mut findings,
                );
            }
            "store" if operands.len() > 1 => {
                if let Some(last) = operands.last() {
                    if tainted.contains(last) {
                        report(
                            "PQC403",
                            "store through secret-derived pointer",
                            line_no,
                            line,
                            "",
                            &mut findings,
                        );
                    }
                }
            }
            "select" if operands.first().is_some_and(|c| tainted.contains(c)) => {
                report(
                    "PQC404",
                    "select on secret condition",
                    line_no,
                    line,
                    "",
                    &mut findings,
                );
            }
            "ret" if !tainted_operands.is_empty() => {
                return_tainted = true;
            }
            _ => {}
        }

        // Inter-procedural call handling.
        let mut call_return_tainted = false;
        let mut call_origin = String::new();
        if opcode == "call" {
            if let Some((callee, args)) = parse_call(instr_norm) {
                if let Some(summary) = summaries.get(&callee) {
                    for (i, arg) in args.iter().enumerate() {
                        if arg.is_empty() || !tainted.contains(arg) {
                            continue;
                        }
                        if emit_call_sinks {
                            if let Some(sinks) = summary.sinks_by_param.get(&i) {
                                for (rule_id, sink_line, snippet) in sinks {
                                    let extra = format!(
                                        " -> passed as argument {} to @{callee} (line {line_no})",
                                        i + 1
                                    );
                                    report(
                                        rule_id,
                                        &format!("sink in @{callee}"),
                                        *sink_line,
                                        snippet,
                                        &extra,
                                        &mut findings,
                                    );
                                }
                            }
                        }
                        if summary.return_tainted_by_param.contains(&i) {
                            call_return_tainted = true;
                            call_origin =
                                format!("returned from @{callee} tainted by argument %{}", arg);
                        }
                    }
                }
            }
        }

        if let Some(def_name) = def {
            let call_is_decaps = opcode == "call"
                && DECAPS_CALLS
                    .iter()
                    .any(|c| instr_norm.to_ascii_lowercase().contains(c));
            let name_is_secret = name_sources && is_secret_name(&def_name, patterns);
            if call_is_decaps
                || name_is_secret
                || call_return_tainted
                || !tainted_operands.is_empty()
            {
                let why = if call_is_decaps {
                    format!("%{def_name} (result of decapsulation call)")
                } else if name_is_secret {
                    format!("%{def_name} (secret-named value)")
                } else if call_return_tainted {
                    format!("%{def_name} ({call_origin})")
                } else {
                    format!(
                        "%{def_name} (derived via {opcode} from {})",
                        tainted_operands
                            .iter()
                            .map(|o| format!("%{o}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                origin.entry(def_name.clone()).or_insert(why);
                tainted.insert(def_name);
            }
        }
    }
    BodyResult {
        findings,
        return_tainted,
    }
}

/// Analyze one `.ll` source text. `extra_patterns` extend the defaults.
pub fn analyze_ir(source: &str, file: &str, extra_patterns: &[String]) -> Vec<Finding> {
    let mut patterns: Vec<String> = DEFAULT_SECRET_PATTERNS
        .iter()
        .map(|s| s.to_string())
        .collect();
    patterns.extend(extra_patterns.iter().cloned());

    let functions = parse_functions(source);

    // Compute summaries to a fixpoint (handles nested helper chains).
    let mut summaries: HashMap<String, Summary> = HashMap::new();
    loop {
        let mut changed = false;
        for func in &functions {
            let mut summary = Summary::default();
            for (i, param) in func.params.iter().enumerate() {
                let initial: HashMap<String, String> = [(
                    param.clone(),
                    format!("%{param} (parameter {} of @{})", i + 1, func.name),
                )]
                .into_iter()
                .collect();
                let result = analyze_body(func, file, &patterns, &initial, false, &summaries, true);
                if !result.findings.is_empty() {
                    summary.sinks_by_param.insert(
                        i,
                        result
                            .findings
                            .iter()
                            .map(|f| (f.rule_id.to_string(), f.line, f.snippet.clone()))
                            .collect(),
                    );
                }
                if result.return_tainted {
                    summary.return_tainted_by_param.insert(i);
                }
            }
            let old = summaries.get(&func.name);
            let differs = match old {
                None => {
                    !summary.sinks_by_param.is_empty()
                        || !summary.return_tainted_by_param.is_empty()
                }
                Some(old) => {
                    old.sinks_by_param.len() != summary.sinks_by_param.len()
                        || old.return_tainted_by_param != summary.return_tainted_by_param
                        || old.sinks_by_param.iter().any(|(k, v)| {
                            summary.sinks_by_param.get(k).map(|s| s.len()) != Some(v.len())
                        })
                }
            };
            if differs {
                changed = true;
            }
            summaries.insert(func.name.clone(), summary);
        }
        if !changed {
            break;
        }
    }

    // Main pass: secret-named parameters are sources; call sinks are
    // instantiated from summaries. Deduplicate identical findings
    // (same rule+line) that arise both directly and via a summary.
    let mut findings: Vec<Finding> = Vec::new();
    for func in &functions {
        let initial: HashMap<String, String> = func
            .params
            .iter()
            .filter(|p| is_secret_name(p, &patterns))
            .map(|p| {
                (
                    p.clone(),
                    format!("%{p} (secret-named argument of @{})", func.name),
                )
            })
            .collect();
        let result = analyze_body(func, file, &patterns, &initial, true, &summaries, true);
        for finding in result.findings {
            if !findings
                .iter()
                .any(|f: &Finding| f.rule_id == finding.rule_id && f.line == finding.line)
            {
                findings.push(finding);
            }
        }
    }
    findings.sort_by_key(|f| f.line);
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id).collect()
    }

    #[test]
    fn kyberslash_division_flagged_with_path() {
        let ir = "define i32 @f(i32 %secret_coeff, i32 %denom) {\n  %d = sdiv i32 %secret_coeff, %denom\n  ret i32 %d\n}\n";
        let f = analyze_ir(ir, "a.ll", &[]);
        assert_eq!(ids(&f), ["PQC401"]);
        assert!(f[0].guidance.contains("secret_coeff"));
        assert_eq!(f[0].line, 2);
    }

    #[test]
    fn branch_and_index_and_select_flagged() {
        let ir = "\
define i32 @g(i32 %secret_flag, ptr %table, i64 %secret_index) {
  %c = icmp ne i32 %secret_flag, 0
  br i1 %c, label %t, label %e
t:
  %p = getelementptr inbounds i8, ptr %table, i64 %secret_index
  %v = load i8, ptr %p
  %s = select i1 %c, i32 1, i32 2
  ret i32 %s
e:
  ret i32 0
}
";
        let f = analyze_ir(ir, "a.ll", &[]);
        assert_eq!(ids(&f), ["PQC402", "PQC403", "PQC404"]);
    }

    #[test]
    fn clean_constant_time_ir_has_no_findings() {
        let ir = include_str!("../tests/fixtures/llvm/clean.ll");
        assert!(analyze_ir(ir, "clean.ll", &[]).is_empty());
    }

    #[test]
    fn clang_generated_fixture_flagged() {
        let ir = include_str!("../tests/fixtures/llvm/kyberslash.ll");
        let f = analyze_ir(ir, "kyberslash.ll", &[]);
        let got = ids(&f);
        assert!(got.contains(&"PQC401"), "{got:?}");
        assert!(got.contains(&"PQC403"), "{got:?}");
        assert!(got.contains(&"PQC404"), "{got:?}");
    }

    #[test]
    fn decaps_call_result_is_secret_source() {
        let ir = "\
define i32 @h(ptr %ct) {
  %ss = call i32 @mlkem_decaps(ptr %ct)
  %q = udiv i32 %ss, 7
  ret i32 %q
}
";
        assert_eq!(ids(&analyze_ir(ir, "a.ll", &[])), ["PQC401"]);
    }

    #[test]
    fn short_pattern_sk_does_not_match_mask() {
        let ir = "define i32 @m(i32 %mask, i32 %task) {\n  %q = sdiv i32 %mask, %task\n  ret i32 %q\n}\n";
        assert!(analyze_ir(ir, "a.ll", &[]).is_empty());
        let ir2 = "define i32 @m(i32 %sk, i32 %n) {\n  %q = sdiv i32 %sk, %n\n  ret i32 %q\n}\n";
        assert_eq!(ids(&analyze_ir(ir2, "a.ll", &[])), ["PQC401"]);
    }

    #[test]
    fn custom_secret_pattern() {
        let ir = "define i32 @m(i32 %poly_coeff, i32 %n) {\n  %q = srem i32 %poly_coeff, %n\n  ret i32 %q\n}\n";
        assert!(analyze_ir(ir, "a.ll", &[]).is_empty());
        assert_eq!(
            ids(&analyze_ir(ir, "a.ll", &["poly".to_string()])),
            ["PQC401"]
        );
    }

    #[test]
    fn interprocedural_secret_into_helper_division_flagged() {
        let ir = include_str!("../tests/fixtures/llvm/interproc.ll");
        let f = analyze_ir(ir, "interproc.ll", &[]);
        let got = ids(&f);
        assert_eq!(got, ["PQC401"], "{f:?}");
        assert!(
            f[0].guidance.contains("decaps_entry") || f[0].guidance.contains("helper_divide"),
            "{}",
            f[0].guidance
        );
        assert!(f[0].guidance.contains("secret_coeff"), "{}", f[0].guidance);
    }

    #[test]
    fn interprocedural_return_taint_and_clean_helper() {
        let ir = "define i32 @helper(i32 %coeff, i32 %n) {
  %m = mul i32 %coeff, %n
  ret i32 %m
}
define i32 @entry(i32 %secret_x, i32 %n) {
  %r = call i32 @helper(i32 %secret_x, i32 %n)
  %q = sdiv i32 %r, %n
  ret i32 %q
}
define i32 @clean(i32 %public_x, i32 %n) {
  %r = call i32 @helper(i32 %public_x, i32 %n)
  %q = sdiv i32 %r, %n
  ret i32 %q
}
";
        let f = analyze_ir(ir, "a.ll", &[]);
        assert_eq!(ids(&f), ["PQC401"], "{f:?}");
    }
}
