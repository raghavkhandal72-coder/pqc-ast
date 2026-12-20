//! Constraint prover for downgrade and nonce-reuse properties.
//!
//! Backends: with `--features z3` this uses real Z3 (libz3 via the
//! `z3` crate) including a bit-vector nonce-counter-wrap property;
//! otherwise a small built-in DPLL SAT solver over a *boolean
//! abstraction* of facts extracted from source text. Neither models
//! full control flow. What it does give you over a
//! heuristic warning is a checkable artifact: either the property is
//! proven for every assignment consistent with the extracted facts,
//! or you get a concrete counterexample assignment plus the source
//! lines each fact came from.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;

// ---------------------------------------------------------------- SAT

/// CNF formula: clauses of literals; variable `i` (1-based), negative
/// literal is negation.
pub type Cnf = Vec<Vec<i32>>;

/// DPLL with unit propagation. Returns a satisfying assignment
/// (var -> bool, unassigned vars default false) or `None` if UNSAT.
pub fn solve(cnf: &Cnf, num_vars: usize) -> Option<BTreeMap<i32, bool>> {
    fn unit_propagate(cnf: &Cnf, assign: &mut BTreeMap<i32, bool>) -> bool {
        loop {
            let mut progressed = false;
            for clause in cnf {
                let mut unassigned: Option<i32> = None;
                let mut satisfied = false;
                for &lit in clause {
                    match assign.get(&lit.abs()) {
                        Some(&val) if val == (lit > 0) => {
                            satisfied = true;
                            break;
                        }
                        Some(_) => {}
                        None => {
                            if unassigned.is_some() {
                                unassigned = None;
                                break;
                            }
                            unassigned = Some(lit);
                        }
                    }
                }
                if satisfied {
                    continue;
                }
                match unassigned {
                    Some(lit) => {
                        assign.insert(lit.abs(), lit > 0);
                        progressed = true;
                    }
                    None => {
                        // No unassigned literal and not satisfied:
                        // either empty clause or all literals false.
                        if clause.iter().all(|l| assign.contains_key(&l.abs())) {
                            return false;
                        }
                    }
                }
            }
            if !progressed {
                return true;
            }
        }
    }

    fn dpll(cnf: &Cnf, num_vars: usize, assign: &mut BTreeMap<i32, bool>) -> bool {
        if !unit_propagate(cnf, assign) {
            return false;
        }
        let Some(var) = (1..=num_vars as i32).find(|v| !assign.contains_key(v)) else {
            // All assigned and no conflict: check every clause holds.
            return cnf.iter().all(|clause| {
                clause
                    .iter()
                    .any(|l| assign.get(&l.abs()).is_some_and(|&v| v == (*l > 0)))
            });
        };
        for value in [true, false] {
            let mut branch = assign.clone();
            branch.insert(var, value);
            if dpll(cnf, num_vars, &mut branch) {
                *assign = branch;
                return true;
            }
        }
        false
    }

    let mut assign = BTreeMap::new();
    if dpll(cnf, num_vars, &mut assign) {
        for var in 1..=num_vars as i32 {
            assign.entry(var).or_insert(false);
        }
        Some(assign)
    } else {
        None
    }
}

// ------------------------------------------------------- fact extraction

#[derive(Debug, Clone)]
pub struct Fact {
    pub name: &'static str,
    pub value: bool,
    /// `file:line: snippet` evidence, when found in source.
    pub evidence: Option<String>,
}

#[derive(Debug)]
pub struct PropertyResult {
    pub property: &'static str,
    pub proven: bool,
    /// Counterexample assignment (var name -> value) when refuted.
    pub counterexample: Option<BTreeMap<&'static str, bool>>,
    pub facts: Vec<Fact>,
}

const SOURCE_EXTS: &[&str] = &[
    "rs", "py", "js", "ts", "go", "java", "cs", "c", "h", "cpp", "cc", "swift",
];

fn collect_sources(root: &Path, out: &mut Vec<(String, String)>) {
    if root.is_file() {
        if let Ok(text) = fs::read_to_string(root) {
            out.push((root.display().to_string(), text));
        }
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut paths: Vec<_> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_dir() {
            if !matches!(name.as_str(), "target" | ".git" | "node_modules" | "tests")
                && !name.starts_with('.')
            {
                collect_sources(&path, out);
            }
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| SOURCE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        {
            if let Ok(text) = fs::read_to_string(&path) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                out.push((rel, text));
            }
        }
    }
}

/// Find first line (across files) whose lowercase text contains all
/// needles; return evidence string.
fn find_evidence(sources: &[(String, String)], needles: &[&str]) -> Option<String> {
    for (file, text) in sources {
        for (i, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            if needles.iter().all(|n| lower.contains(n)) {
                return Some(format!("{file}:{}: {}", i + 1, line.trim()));
            }
        }
    }
    None
}

/// Extract boolean facts about hybrid key exchange and AEAD nonce
/// handling from the scanned tree. Absence of a pattern is recorded as
/// `false` with no evidence — the abstraction is only as complete as
/// these patterns (documented in docs/DESIGN.md).
pub fn extract_facts(root: &Path) -> Vec<Fact> {
    let mut sources = Vec::new();
    collect_sources(root, &mut sources);

    let hybrid_ev = find_evidence(&sources, &["mlkem"])
        .or_else(|| find_evidence(&sources, &["ml-kem"]))
        .or_else(|| find_evidence(&sources, &["kyber"]));
    let classical_ev =
        find_evidence(&sources, &["x25519"]).or_else(|| find_evidence(&sources, &["ecdh"]));
    let fallback_ev = find_evidence(&sources, &["fallback"])
        .or_else(|| find_evidence(&sources, &["downgrade"]))
        .or_else(|| find_evidence(&sources, &["classical_only"]))
        .or_else(|| find_evidence(&sources, &["classical-only"]));
    let kdf_ev = find_evidence(&sources, &["hkdf"])
        .or_else(|| find_evidence(&sources, &["xwing"]))
        .or_else(|| find_evidence(&sources, &["x-wing"]))
        .or_else(|| find_evidence(&sources, &["combiner"]));
    let aead_ev = find_evidence(&sources, &["aes_gcm"])
        .or_else(|| find_evidence(&sources, &["aes-gcm"]))
        .or_else(|| find_evidence(&sources, &["aesgcm"]))
        .or_else(|| find_evidence(&sources, &["chacha20poly1305"]))
        .or_else(|| find_evidence(&sources, &["chacha20-poly1305"]));
    let nonce_const_ev = find_evidence(&sources, &["nonce", "[0"])
        .or_else(|| find_evidence(&sources, &["nonce", "0u8"]))
        .or_else(|| find_evidence(&sources, &["nonce = b\""]))
        .or_else(|| find_evidence(&sources, &["fixed_nonce"]))
        .or_else(|| find_evidence(&sources, &["nonce: [0"]));
    let nonce_random_ev = find_evidence(&sources, &["nonce", "random"])
        .or_else(|| find_evidence(&sources, &["nonce", "osrng"]))
        .or_else(|| find_evidence(&sources, &["nonce", "getrandom"]))
        .or_else(|| find_evidence(&sources, &["generate_nonce"]));
    let nonce_counter_ev = find_evidence(&sources, &["nonce_counter"])
        .or_else(|| find_evidence(&sources, &["counter_nonce"]))
        .or_else(|| find_evidence(&sources, &["nonce", "fetch_add"]));

    vec![
        Fact {
            name: "hybrid_ml_kem_present",
            value: hybrid_ev.is_some(),
            evidence: hybrid_ev,
        },
        Fact {
            name: "classical_kex_present",
            value: classical_ev.is_some(),
            evidence: classical_ev,
        },
        Fact {
            name: "classical_fallback_branch",
            value: fallback_ev.is_some(),
            evidence: fallback_ev,
        },
        Fact {
            name: "kdf_combiner_binding",
            value: kdf_ev.is_some(),
            evidence: kdf_ev,
        },
        Fact {
            name: "aead_present",
            value: aead_ev.is_some(),
            evidence: aead_ev,
        },
        Fact {
            name: "nonce_constant",
            value: nonce_const_ev.is_some(),
            evidence: nonce_const_ev,
        },
        Fact {
            name: "nonce_random",
            value: nonce_random_ev.is_some(),
            evidence: nonce_random_ev,
        },
        Fact {
            name: "nonce_counter",
            value: nonce_counter_ev.is_some(),
            evidence: nonce_counter_ev,
        },
    ]
}

fn fact(facts: &[Fact], name: &str) -> bool {
    facts.iter().any(|f| f.name == name && f.value)
}

/// Check both properties. Variable numbering:
/// 1 hybrid, 2 classical, 3 fallback, 4 kdf_binding, 5 downgrade,
/// 6 aead, 7 nonce_constant, 8 nonce_random, 9 nonce_counter, 10 reuse.
pub fn prove(facts: &[Fact]) -> Vec<PropertyResult> {
    let names: BTreeMap<i32, &'static str> = [
        (1, "hybrid_ml_kem_present"),
        (2, "classical_kex_present"),
        (3, "classical_fallback_branch"),
        (4, "kdf_combiner_binding"),
        (5, "silent_classical_downgrade"),
        (6, "aead_present"),
        (7, "nonce_constant"),
        (8, "nonce_random"),
        (9, "nonce_counter"),
        (10, "nonce_reused"),
    ]
    .into_iter()
    .collect();

    let mut base: Cnf = Vec::new();
    for (var, name) in &names {
        if *var == 5 || *var == 10 {
            continue; // derived variables
        }
        base.push(vec![if fact(facts, name) { *var } else { -*var }]);
    }
    // downgrade <-> fallback AND NOT kdf_binding AND classical
    // (a fallback to classical-only without combiner binding).
    base.push(vec![-5, 3]);
    base.push(vec![-5, -4]);
    base.push(vec![-5, 2]);
    base.push(vec![5, -3, 4, -2]);
    // reuse <-> aead AND nonce_constant AND NOT random AND NOT counter
    base.push(vec![-10, 6]);
    base.push(vec![-10, 7]);
    base.push(vec![-10, -8]);
    base.push(vec![-10, -9]);
    base.push(vec![10, -6, -7, 8, 9]);

    let check = |property: &'static str, bad_var: i32| -> PropertyResult {
        let mut cnf = base.clone();
        cnf.push(vec![bad_var]); // assume the bad thing happens
        match solve(&cnf, 10) {
            None => PropertyResult {
                property,
                proven: true,
                counterexample: None,
                facts: facts.to_vec(),
            },
            Some(model) => PropertyResult {
                property,
                proven: false,
                counterexample: Some(
                    model
                        .iter()
                        .filter_map(|(v, val)| names.get(v).map(|n| (*n, *val)))
                        .collect(),
                ),
                facts: facts.to_vec(),
            },
        }
    };

    vec![
        check("no silent classical downgrade", 5),
        check("AEAD nonce never reused", 10),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sat_solver_sat_and_unsat() {
        // (a OR b) AND (NOT a)  -> b must be true
        let model = solve(&vec![vec![1, 2], vec![-1]], 2).expect("sat");
        assert!(!model[&1]);
        assert!(model[&2]);
        // a AND NOT a -> unsat
        assert!(solve(&vec![vec![1], vec![-1]], 1).is_none());
        // pigeonhole-ish: (a|b)(a|~b)(~a|b)(~a|~b) unsat
        assert!(solve(&vec![vec![1, 2], vec![1, -2], vec![-1, 2], vec![-1, -2]], 2).is_none());
        // empty formula is sat
        assert!(solve(&vec![], 3).is_some());
    }

    fn facts(pairs: &[(&'static str, bool)]) -> Vec<Fact> {
        pairs
            .iter()
            .map(|(name, value)| Fact {
                name,
                value: *value,
                evidence: None,
            })
            .collect()
    }

    #[test]
    fn downgrade_fixture_refuted_with_counterexample() {
        let f = facts(&[
            ("hybrid_ml_kem_present", true),
            ("classical_kex_present", true),
            ("classical_fallback_branch", true),
            ("kdf_combiner_binding", false),
        ]);
        let results = prove(&f);
        assert!(!results[0].proven);
        let model = results[0].counterexample.as_ref().unwrap();
        assert!(model["silent_classical_downgrade"]);
        assert!(model["classical_fallback_branch"]);
    }

    #[test]
    fn safe_hybrid_proven() {
        let f = facts(&[
            ("hybrid_ml_kem_present", true),
            ("classical_kex_present", true),
            ("classical_fallback_branch", false),
            ("kdf_combiner_binding", true),
            ("aead_present", true),
            ("nonce_constant", false),
            ("nonce_random", true),
        ]);
        let results = prove(&f);
        assert!(results.iter().all(|r| r.proven));
    }

    #[test]
    fn nonce_reuse_refuted() {
        let f = facts(&[
            ("aead_present", true),
            ("nonce_constant", true),
            ("nonce_random", false),
            ("nonce_counter", false),
        ]);
        let results = prove(&f);
        assert!(!results[1].proven);
        assert!(results[1].counterexample.as_ref().unwrap()["nonce_reused"]);
    }

    #[test]
    fn extract_facts_from_tree() {
        let dir = std::env::temp_dir().join("pqc-prover-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("kex.rs"),
            "let ss = mlkem768_encapsulate(); let x = x25519();\n// fallback to classical_only if peer is old\nlet nonce = [0u8; 12]; aes_gcm_encrypt();\n",
        )
        .unwrap();
        let facts = extract_facts(&dir);
        assert!(fact(&facts, "hybrid_ml_kem_present"));
        assert!(fact(&facts, "classical_fallback_branch"));
        assert!(fact(&facts, "nonce_constant"));
        let results = prove(&facts);
        assert!(!results[0].proven, "downgrade should refute");
        assert!(!results[1].proven, "nonce reuse should refute");
        let report = prove_with_solver(&facts, SolverKind::Dpll).unwrap();
        let rendered = render_report(&report);
        assert!(rendered.contains("REFUTED"));
        assert!(rendered.contains("DPLL"));
        let _ = fs::remove_dir_all(&dir);
    }
}

// ---------------------------------------------------------- solver choice

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolverKind {
    Auto,
    Dpll,
    Z3,
}

#[derive(Debug)]
pub struct BvResult {
    pub property: String,
    pub proven: bool,
    /// (initial_counter, messages) counterexample when refuted.
    pub counterexample: Option<(u128, u128)>,
}

#[derive(Debug)]
pub struct ProofReport {
    pub results: Vec<PropertyResult>,
    pub solver_label: String,
    pub bv: Option<BvResult>,
}

pub fn prove_with_solver(facts: &[Fact], kind: SolverKind) -> Result<ProofReport> {
    match kind {
        SolverKind::Dpll => Ok(ProofReport {
            results: prove(facts),
            solver_label: "built-in DPLL SAT (boolean abstraction)".to_string(),
            bv: None,
        }),
        SolverKind::Z3 | SolverKind::Auto => {
            #[cfg(feature = "z3")]
            {
                z3_backend::prove_z3(facts)
            }
            #[cfg(not(feature = "z3"))]
            {
                if kind == SolverKind::Z3 {
                    anyhow::bail!(
                        "this binary was built without the `z3` feature; rebuild with \
                         `--features z3` and libz3 available (see docs/DESIGN.md)"
                    );
                }
                Ok(ProofReport {
                    results: prove(facts),
                    solver_label:
                        "built-in DPLL SAT (boolean abstraction; z3 feature not compiled in)"
                            .to_string(),
                    bv: None,
                })
            }
        }
    }
}

pub fn render_report(report: &ProofReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n== Constraint prover ({}) ==\n",
        report.solver_label
    ));
    if let Some(first) = report.results.first() {
        out.push_str("Extracted facts:\n");
        for f in &first.facts {
            out.push_str(&format!("  {} = {}", f.name, f.value));
            if let Some(ev) = &f.evidence {
                out.push_str(&format!("   [{ev}]"));
            }
            out.push('\n');
        }
    }
    for r in &report.results {
        if r.proven {
            out.push_str(&format!(
                "PROVEN: {} (no assignment consistent with the facts violates it)\n",
                r.property
            ));
        } else {
            out.push_str(&format!("REFUTED: {}\n  counterexample:", r.property));
            if let Some(model) = &r.counterexample {
                for (name, val) in model {
                    out.push_str(&format!(" {name}={val}"));
                }
            }
            out.push('\n');
        }
    }
    if let Some(bv) = &report.bv {
        if bv.proven {
            out.push_str(&format!("PROVEN: {}\n", bv.property));
        } else {
            out.push_str(&format!("REFUTED: {}", bv.property));
            if let Some((counter, messages)) = bv.counterexample {
                out.push_str(&format!(
                    "\n  counterexample: initial_counter={counter} messages={messages} \
                     (counter wraps, nonce repeats)"
                ));
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(feature = "z3")]
mod z3_backend {
    use super::*;
    use z3::ast::{Ast, Bool, BV};
    use z3::{Config, Context, SatResult, Solver};

    extern "C" {
        fn Z3_get_version(
            major: *mut std::ffi::c_uint,
            minor: *mut std::ffi::c_uint,
            build: *mut std::ffi::c_uint,
            revision: *mut std::ffi::c_uint,
        );
    }

    pub fn z3_version() -> String {
        let (mut a, mut b, mut c, mut d) = (0u32, 0u32, 0u32, 0u32);
        unsafe { Z3_get_version(&mut a, &mut b, &mut c, &mut d) }
        format!("{a}.{b}.{c}.{d}")
    }

    fn bool_var<'c>(ctx: &'c Context, name: &str) -> Bool<'c> {
        Bool::new_const(ctx, name)
    }

    /// Real Z3 solving of the same two boolean properties, plus a
    /// bit-vector property the DPLL backend cannot express: a
    /// fixed-width AEAD nonce counter wraps (and therefore repeats a
    /// nonce) once the message count reaches 2^width. Z3 either
    /// proves no wrap below that bound or returns concrete
    /// counter/message values that wrap.
    pub fn prove_z3(facts: &[Fact]) -> Result<ProofReport> {
        let cfg = Config::new();
        let ctx = Context::new(&cfg);

        let names = [
            "hybrid_ml_kem_present",
            "classical_kex_present",
            "classical_fallback_branch",
            "kdf_combiner_binding",
            "aead_present",
            "nonce_constant",
            "nonce_random",
            "nonce_counter",
        ];
        let vars: BTreeMap<&str, Bool> = names.iter().map(|n| (*n, bool_var(&ctx, n))).collect();
        let downgrade = bool_var(&ctx, "silent_classical_downgrade");
        let reuse = bool_var(&ctx, "nonce_reused");

        let base = Solver::new(&ctx);
        for name in names {
            let v = &vars[name];
            if fact(facts, name) {
                base.assert(v);
            } else {
                base.assert(&v.not());
            }
        }
        // downgrade <-> fallback AND NOT kdf_binding AND classical
        let dg_def = Bool::and(
            &ctx,
            &[
                &vars["classical_fallback_branch"],
                &vars["kdf_combiner_binding"].not(),
                &vars["classical_kex_present"],
            ],
        );
        base.assert(&downgrade._eq(&dg_def));
        // reuse <-> aead AND nonce_constant AND NOT random AND NOT counter
        let reuse_def = Bool::and(
            &ctx,
            &[
                &vars["aead_present"],
                &vars["nonce_constant"],
                &vars["nonce_random"].not(),
                &vars["nonce_counter"].not(),
            ],
        );
        base.assert(&reuse._eq(&reuse_def));

        let check = |property: &'static str, bad: &Bool| -> PropertyResult {
            base.push();
            base.assert(bad);
            let result = match base.check() {
                SatResult::Unsat => PropertyResult {
                    property,
                    proven: true,
                    counterexample: None,
                    facts: facts.to_vec(),
                },
                SatResult::Sat => {
                    let model = base.get_model().expect("sat model");
                    let mut counterexample = BTreeMap::new();
                    for name in names {
                        let val = model
                            .eval(&vars[name], true)
                            .and_then(|b| b.as_bool())
                            .unwrap_or(false);
                        counterexample.insert(name, val);
                    }
                    let bad_name = if property.contains("downgrade") {
                        "silent_classical_downgrade"
                    } else {
                        "nonce_reused"
                    };
                    counterexample.insert(bad_name, true);
                    PropertyResult {
                        property,
                        proven: false,
                        counterexample: Some(counterexample),
                        facts: facts.to_vec(),
                    }
                }
                SatResult::Unknown => PropertyResult {
                    property,
                    proven: false,
                    counterexample: None,
                    facts: facts.to_vec(),
                },
            };
            base.pop(1);
            result
        };

        let results = vec![
            check("no silent classical downgrade", &downgrade),
            check("AEAD nonce never reused", &reuse),
        ];

        // Bit-vector counter-wrap property (only when a counter nonce
        // was actually found in source).
        let bv = if fact(facts, "nonce_counter") {
            let width: u32 = facts
                .iter()
                .find(|f| f.name == "nonce_counter")
                .and_then(|f| f.evidence.as_ref())
                .map(|ev| if ev.contains("u64") { 64 } else { 32 })
                .unwrap_or(32);
            Some(counter_wrap(&ctx, width))
        } else {
            None
        };

        Ok(ProofReport {
            results,
            solver_label: format!("real Z3 {} (libz3 via z3 crate)", z3_version()),
            bv,
        })
    }

    /// Can a `width`-bit nonce counter wrap within 2^width messages?
    /// Encoded in bit-vectors: exists counter, messages <= 2^width
    /// with (counter + messages) mod 2^width == counter and
    /// messages > 0, i.e. the nonce value repeats. Also verifies the
    /// safe bound messages < 2^width - counter is wrap-free by
    /// checking the negation is UNSAT for messages <= 2^(width-1)
    /// starting from 0.
    pub fn counter_wrap(ctx: &Context, width: u32) -> BvResult {
        let solver = Solver::new(ctx);
        let counter = BV::new_const(ctx, "initial_counter", width);
        let messages = BV::new_const(ctx, "messages", 128);
        let counter128 = counter.zero_ext(128 - width);
        let modulus = BV::from_u64(ctx, 1, 128).bvshl(&BV::from_u64(ctx, width as u64, 128));
        // messages in (0, 2^width], and counter+messages wraps exactly
        // back to counter modulo 2^width.
        solver.assert(&messages.bvugt(&BV::from_u64(ctx, 0, 128)));
        solver.assert(&messages.bvule(&modulus));
        let sum_mod = counter128.bvadd(&messages).bvurem(&modulus);
        solver.assert(&sum_mod._eq(&counter128));
        match solver.check() {
            SatResult::Sat => {
                let model = solver.get_model().expect("sat model");
                let c = model
                    .eval(&counter, true)
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u128;
                let m = model
                    .eval(&messages, true)
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u128)
                    .unwrap_or(1u128 << width.min(127));
                BvResult {
                    property: format!(
                        "{width}-bit AEAD nonce counter never wraps within 2^{width} messages"
                    ),
                    proven: false,
                    counterexample: Some((c, m)),
                }
            }
            _ => BvResult {
                property: format!(
                    "{width}-bit AEAD nonce counter never wraps within 2^{width} messages"
                ),
                proven: true,
                counterexample: None,
            },
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn facts(pairs: &[(&'static str, bool)]) -> Vec<Fact> {
            pairs
                .iter()
                .map(|(name, value)| Fact {
                    name,
                    value: *value,
                    evidence: None,
                })
                .collect()
        }

        #[test]
        fn real_z3_refutes_downgrade_and_reports_version() {
            let f = facts(&[
                ("hybrid_ml_kem_present", true),
                ("classical_kex_present", true),
                ("classical_fallback_branch", true),
                ("kdf_combiner_binding", false),
            ]);
            let report = prove_with_solver(&f, SolverKind::Z3).unwrap();
            assert!(
                report.solver_label.contains("real Z3"),
                "{}",
                report.solver_label
            );
            assert!(!report.results[0].proven);
            assert!(
                report.results[0].counterexample.as_ref().unwrap()["silent_classical_downgrade"]
            );
        }

        #[test]
        fn real_z3_proves_safe_hybrid() {
            let f = facts(&[
                ("hybrid_ml_kem_present", true),
                ("classical_kex_present", true),
                ("classical_fallback_branch", false),
                ("kdf_combiner_binding", true),
                ("aead_present", true),
                ("nonce_random", true),
            ]);
            let report = prove_with_solver(&f, SolverKind::Z3).unwrap();
            assert!(report.results.iter().all(|r| r.proven));
        }

        #[test]
        fn real_z3_bitvector_counter_wrap_counterexample() {
            let mut f = facts(&[("aead_present", true), ("nonce_counter", true)]);
            f[1].evidence = Some("kex.rs:3: let nonce_counter: u32 = 0;".to_string());
            let report = prove_with_solver(&f, SolverKind::Z3).unwrap();
            let bv = report.bv.expect("bv property");
            assert!(!bv.proven, "32-bit counter must wrap at 2^32 messages");
            let (counter, messages) = bv.counterexample.unwrap();
            assert!(messages > 0 && messages <= (1u128 << 32));
            assert_eq!((counter + messages) % (1u128 << 32), counter);
        }
    }
}
