//! LLVM IR secret-taint analysis (KyberSlash class).
//!
//! A deliberately small, intra-procedural taint tracker over textual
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
//! Limits (see docs/DESIGN.md): intra-procedural only, name-based
//! sources, no alias analysis, no inter-procedural propagation except
//! the known-decaps call list. This is a lint with a taint path, not a
//! constant-time proof.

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

/// Analyze one `.ll` source text. `extra_patterns` extend the defaults.
pub fn analyze_ir(source: &str, file: &str, extra_patterns: &[String]) -> Vec<Finding> {
    let mut patterns: Vec<String> = DEFAULT_SECRET_PATTERNS
        .iter()
        .map(|s| s.to_string())
        .collect();
    patterns.extend(extra_patterns.iter().cloned());

    let mut findings = Vec::new();
    // Taint state resets per function (intra-procedural).
    let mut tainted: HashSet<String> = HashSet::new();
    // value -> human-readable taint origin chain (first hop only).
    let mut origin: HashMap<String, String> = HashMap::new();
    let mut in_function = false;
    let mut function_name = String::new();

    let lines: Vec<&str> = source.lines().collect();
    for (idx, raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("define ") {
            in_function = true;
            tainted.clear();
            origin.clear();
            function_name = rest
                .split('@')
                .nth(1)
                .and_then(|s| s.split('(').next())
                .unwrap_or("?")
                .trim()
                .to_owned();
            // Arguments: text inside the first parentheses.
            if let (Some(open), Some(close)) = (rest.find('('), rest.rfind(')')) {
                if close > open {
                    for arg in ssa_refs(&rest[open..close]) {
                        if is_secret_name(&arg, &patterns) {
                            origin.insert(
                                arg.clone(),
                                format!("%{arg} (secret-named argument of @{function_name})"),
                            );
                            tainted.insert(arg);
                        }
                    }
                }
            }
            continue;
        }
        if line == "}" {
            in_function = false;
            continue;
        }
        if !in_function {
            continue;
        }

        // Split definition from instruction: `%x = opcode ...`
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
        let opcode = instr.split_whitespace().next().unwrap_or("");
        let operands = ssa_refs(instr);
        let tainted_operands: Vec<&String> =
            operands.iter().filter(|o| tainted.contains(*o)).collect();

        let report = |rule_id: &str, what: &str, findings: &mut Vec<Finding>| {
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
                line_no,
                raw.len() - raw.trim_start().len() + 1,
                "llvm-ir",
                opcode,
                line.chars().take(160).collect(),
                None,
            );
            finding.guidance = format!(
                "{} Taint path: {} -> {what} in @{function_name}.",
                rule.guidance, path
            );
            findings.push(finding);
        };

        match opcode {
            "sdiv" | "udiv" | "srem" | "urem" if !tainted_operands.is_empty() => {
                report(
                    "PQC401",
                    &format!("{opcode} on secret operand"),
                    &mut findings,
                );
            }
            "br" if instr.starts_with("br i1") && !tainted_operands.is_empty() => {
                report("PQC402", "conditional branch on secret", &mut findings);
            }
            "getelementptr"
                if tainted_operands.len() > 1
                    || tainted_operands.iter().any(|o| {
                        // The base pointer being tainted is not an index
                        // leak; a tainted operand after the first is.
                        operands.iter().position(|x| x == *o).is_some_and(|p| p > 0)
                    }) =>
            {
                report("PQC403", "secret-indexed getelementptr", &mut findings);
            }
            "load" | "store" if !tainted_operands.is_empty() && opcode == "store" => {
                // Storing a secret value is normal; only a tainted
                // pointer operand (last SSA ref) is an index leak.
                if let Some(last) = operands.last() {
                    if tainted.contains(last) && operands.len() > 1 {
                        report(
                            "PQC403",
                            "store through secret-derived pointer",
                            &mut findings,
                        );
                    }
                }
            }
            "select" if !tainted_operands.is_empty() => {
                // Only the condition (first operand) is the sink;
                // selecting between secret values is normal.
                if operands.first().is_some_and(|c| tainted.contains(c)) {
                    report("PQC404", "select on secret condition", &mut findings);
                }
            }
            _ => {}
        }

        // Taint propagation to the defined value.
        if let Some(def_name) = def {
            let call_is_decaps = opcode == "call"
                && DECAPS_CALLS
                    .iter()
                    .any(|c| instr.to_ascii_lowercase().contains(c));
            let name_is_secret = is_secret_name(&def_name, &patterns);
            if call_is_decaps || name_is_secret || !tainted_operands.is_empty() {
                let why = if call_is_decaps {
                    format!("%{def_name} (result of decapsulation call)")
                } else if name_is_secret {
                    format!("%{def_name} (secret-named value)")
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
}
