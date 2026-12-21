//! pqc-ast — inventory the cryptography in a codebase before quantum
//! computers inventory it for you.
//!
//! ```text
//! pqc-ast scan . --format cbom --output cbom.json
//! pqc-ast scan src --format sarif --fail-on vulnerable
//! ```

mod analysis;
mod attest;
mod baseline;
mod binary;
mod diff;
mod doom;
mod fix;
mod llvm;
mod mcp;
mod migrate;
mod notify;
mod patch;
mod prover;
mod report;
mod rules;
mod runtime;
mod scanner;
mod surfaces;
mod tui;
mod zk;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use scanner::ScanOptions;

#[derive(Debug, Parser)]
#[command(
    name = "pqc-ast",
    version,
    about = "Scan source code for quantum-vulnerable and weak cryptography; emit text, JSON, SARIF, CycloneDX CBOM, Markdown, or self-contained HTML",
    long_about = "A fast tree-sitter AST scanner for Rust, Python, JavaScript/TypeScript, Go, Java, C#, C/C++, Swift, and Kotlin, plus LLVM IR secret-taint analysis. \
It inventories quantum-vulnerable algorithms (RSA, ECDSA, ECDH, X25519-only, DSA, DH), weak \
algorithms (SHA-1, MD5, DES, 3DES, RC4), post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA), and \
strong classical algorithms (AES-256, SHA-256/384/512, ChaCha20-Poly1305), with migration \
guidance for every finding.\n\nExamples:\n  pqc-ast scan .\n  pqc-ast scan src --format cbom --output cbom.json\n  \
pqc-ast scan . --format sarif --output results.sarif --fail-on weak\n  \
pqc-ast scan . --diff origin/main --suggest-fix --fail-on weak"
)]
struct Cli {
    /// Run as an MCP server over stdio (tools: pqc_scan).
    #[arg(long)]
    mcp: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a file or directory tree (default: current directory).
    Scan(Box<ScanArgs>),
    /// Interactive 2-pane TUI: findings + red/green migration diff on
    /// the left, severity table + migration guide on the right.
    /// Human-only; errors clearly when stdin/stdout is not a TTY.
    Tui(TuiArgs),
    /// 30-second demo: scan a bundled vulnerable sample (written to a
    /// temp dir) and print findings + migration snippets. Exit 0.
    Demo,
    /// Phased PQC migration roadmap from a scan: Phase 1 critical/key
    /// exchange, Phase 2 signatures, Phase 3 hashes/symmetric, with
    /// per-phase counts, files touched, target algorithms, and a
    /// labelled heuristic effort estimate.
    MigratePlan(MigratePlanArgs),
    /// Quantum Doomsday Clock: heuristic years-until-risk window per
    /// finding category, the earliest-breaking file, and an optional
    /// self-contained SVG badge for your README. Ranges are a
    /// planning estimate anchored in NIST PQC transition guidance —
    /// not a prediction, and no exact doomsday date is claimed.
    Doom(DoomArgs),
}

#[derive(Debug, clap::Args)]
struct DoomArgs {
    /// File or directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Clock report format.
    #[arg(long, value_enum, default_value_t = DoomFormat::Text)]
    format: DoomFormat,

    /// Also write a self-contained SVG badge (e.g. badge.svg) whose
    /// colour encodes the risk level: `crypto risk: ~4-10y (estimate)`.
    #[arg(long)]
    badge: Option<PathBuf>,

    /// Also scan test files and test directories (skipped by default).
    #[arg(long)]
    include_tests: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DoomFormat {
    Text,
    Json,
}

#[derive(Debug, clap::Args)]
struct MigratePlanArgs {
    /// File or directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Plan format.
    #[arg(long, value_enum, default_value_t = PlanFormat::Text)]
    format: PlanFormat,

    /// Write the plan to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// Also scan test files and test directories (skipped by default).
    #[arg(long)]
    include_tests: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PlanFormat {
    Text,
    Json,
    Markdown,
}

#[derive(Debug, clap::Args)]
struct TuiArgs {
    /// File or directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Also scan test files and test directories (skipped by default).
    #[arg(long)]
    include_tests: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    Cbom,
    /// Markdown report for PR comments and audit docs.
    Markdown,
    /// Self-contained HTML report (inline CSS, no external assets);
    /// pair with --output report.html to share or archive.
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    /// Exit non-zero if any quantum-vulnerable crypto is found.
    Vulnerable,
    /// Exit non-zero if any quantum-vulnerable or weak crypto is found.
    Weak,
    /// Always exit zero (unless the scan itself fails).
    Never,
}

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// File or directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Write the report to this file instead of stdout.
    #[arg(long, short)]
    output: Option<PathBuf>,

    /// Suppress findings recorded in this baseline file.
    #[arg(long, conflicts_with = "write_baseline")]
    baseline: Option<PathBuf>,

    /// Record current findings as a baseline file and exit 0.
    #[arg(long)]
    write_baseline: Option<PathBuf>,

    /// Exclude paths matching this pattern (repeatable; glob with */?
    /// or substring). Also read from `.pqcignore` in the scan root.
    #[arg(long = "exclude")]
    excludes: Vec<String>,

    /// Findings at or above this level make the exit code non-zero.
    #[arg(long, value_enum, default_value_t = FailOn::Vulnerable)]
    fail_on: FailOn,

    /// Also scan test files and test directories (skipped by default).
    #[arg(long)]
    include_tests: bool,

    /// PR diff-only mode: only report findings on lines added/modified
    /// relative to this git ref (e.g. `origin/main`, `HEAD~1`).
    /// Untracked files count as entirely added.
    #[arg(long = "diff", value_name = "REF")]
    diff: Option<String>,

    /// Attach a language-specific hybrid-PQC migration snippet to each
    /// migratable finding (guidance pseudocode, not drop-in code).
    #[arg(long)]
    suggest_fix: bool,

    /// Write a unified-diff auto-fix patch here: mechanically safe
    /// weak-hash -> SHA-256 swaps only (exact known call shapes).
    /// All other findings are guidance-only (--suggest-fix), never
    /// guessed. Apply with `git apply`.
    #[arg(long = "fix-patch", value_name = "FILE")]
    fix_patch: Option<PathBuf>,

    /// Also scan this compiled binary for embedded crypto strings/
    /// constants and print a source-vs-binary diff section.
    #[arg(long)]
    binary: Option<PathBuf>,

    /// Analyze this LLVM IR (.ll) file for KyberSlash-class
    /// secret-taint sinks (secret division/branch/indexed memory).
    /// `.ll` files inside the scan path are analyzed automatically.
    #[arg(long = "llvm-ir")]
    llvm_ir: Option<PathBuf>,

    /// Extra secret-name substring for LLVM IR taint sources
    /// (repeatable; extends the defaults).
    #[arg(long = "secret-pattern")]
    secret_patterns: Vec<String>,

    /// Run the constraint prover: prove or refute "no silent
    /// classical downgrade" and "AEAD nonce never reused", with
    /// counterexamples. Solver: --solver auto|z3|dpll (real Z3 when
    /// built with --features z3; bit-vector counter-wrap property
    /// included).
    #[arg(long)]
    prove: bool,

    /// Prover backend: auto (Z3 if compiled in, else DPLL), z3, dpll.
    #[arg(long, value_name = "SOLVER", default_value = "auto")]
    solver: String,

    /// Write a real Groth16 ZK proof (arkworks BN254, MiMC Merkle
    /// tree) that the private CBOM leaves hash to the public root,
    /// without revealing leaves. Requires --features zk. JSON output
    /// includes proof + verifying key + public root.
    #[arg(long = "zk-attest")]
    zk_attest: Option<PathBuf>,

    /// Verify a --zk-attest JSON proof file. Requires --features zk.
    #[arg(long = "zk-verify")]
    zk_verify: Option<PathBuf>,

    /// Write a hash-commitment attested CBOM (Merkle root over
    /// per-file leaves; tamper-evident, NOT zero-knowledge) here.
    #[arg(long = "attest-cbom")]
    attest_cbom: Option<PathBuf>,

    /// Verify this attestation file against a fresh scan of the
    /// path; exit 0 on match, 1 on mismatch.
    #[arg(long = "verify-attestation")]
    verify_attestation: Option<PathBuf>,

    /// Print a Merkle inclusion proof (JSON) for this scanned
    /// relative file path, verifiable against the attestation root.
    #[arg(long = "inclusion-proof")]
    inclusion_proof: Option<String>,

    /// Ring the terminal bell (stderr) when critical findings are
    /// found or the scan errors. Opt-in; stdout stays clean.
    #[arg(long)]
    bell: bool,

    /// POST a small JSON alert (counts only, no snippets) to this
    /// webhook URL on critical findings or scan errors. Opt-in;
    /// http:// direct, https:// via curl if present.
    #[arg(long = "notify-webhook", value_name = "URL")]
    notify_webhook: Option<String>,

    /// Correlate static findings with algorithms observed in this
    /// runtime log (TLS handshake / OpenSSL trace / eBPF JSON lines).
    #[arg(long = "runtime-log")]
    runtime_log: Option<PathBuf>,
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            path: PathBuf::from("."),
            format: Format::Text,
            output: None,
            fail_on: FailOn::Vulnerable,
            include_tests: false,
            baseline: None,
            write_baseline: None,
            excludes: Vec::new(),
            diff: None,
            suggest_fix: false,
            fix_patch: None,
            binary: None,
            llvm_ir: None,
            secret_patterns: Vec::new(),
            prove: false,
            solver: "auto".to_string(),
            zk_attest: None,
            zk_verify: None,
            attest_cbom: None,
            verify_attestation: None,
            runtime_log: None,
            bell: false,
            notify_webhook: None,
            inclusion_proof: None,
        }
    }
}

fn run(args: ScanArgs) -> Result<ExitCode> {
    let mut result = scanner::scan(
        &args.path,
        ScanOptions {
            include_tests: args.include_tests,
            excludes: args.excludes.clone(),
            suggest_fix: args.suggest_fix,
        },
    )?;

    if let Some(binary_path) = &args.binary {
        let binary_findings = binary::scan_binary(binary_path)?;
        result.binary_only_algorithms =
            binary::binary_only_algorithms(&result.findings, &binary_findings);
        result.binary_path = Some(binary_path.display().to_string());
        result.findings.extend(binary_findings);
        result.summary = scanner::summarize(&result.findings);
    }

    if let Some(ir_path) = &args.llvm_ir {
        let ir = fs::read_to_string(ir_path)
            .with_context(|| format!("failed to read LLVM IR {}", ir_path.display()))?;
        let name = ir_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| ir_path.display().to_string());
        result
            .findings
            .extend(llvm::analyze_ir(&ir, &name, &args.secret_patterns));
        result.summary = scanner::summarize(&result.findings);
    }

    if let Some(git_ref) = &args.diff {
        let added = diff::added_lines(&args.path, git_ref)?;
        result.filtered_by_diff = diff::apply_diff(&mut result, &added);
        result.diff_ref = Some(git_ref.clone());
        eprintln!(
            "pqc-ast: diff-only vs {git_ref}: {} findings on unchanged lines filtered out",
            result.filtered_by_diff
        );
    }

    if let Some(patch_path) = &args.fix_patch {
        let outcome = patch::generate_patch(&args.path, &result.findings)?;
        fs::write(patch_path, &outcome.patch)
            .with_context(|| format!("failed to write patch to {}", patch_path.display()))?;
        eprintln!(
            "pqc-ast: fix patch written to {} ({} auto-fixed, {} guidance-only; apply with `git apply {}`)",
            patch_path.display(),
            outcome.fixed,
            outcome.guidance_only,
            patch_path.display()
        );
    }

    if let Some(path) = &args.write_baseline {
        let count = baseline::write_baseline(&result, path)?;
        eprintln!(
            "pqc-ast: wrote baseline with {count} entries to {}",
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(path) = &args.baseline {
        let suppressed = baseline::apply_baseline(&mut result, path)?;
        eprintln!("pqc-ast: {suppressed} findings suppressed by baseline");
    }

    if let Some(att_path) = &args.verify_attestation {
        let att = attest::read_attestation(att_path)?;
        let ok = attest::verify(&args.path, &result, &att);
        println!(
            "attestation {}: {} (root {})",
            att_path.display(),
            if ok {
                "VERIFIED"
            } else {
                "MISMATCH — files or findings changed since attestation"
            },
            att.merkle_root
        );
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }
    if let Some(out_path) = &args.attest_cbom {
        let att = attest::attest(&args.path, &result, "default");
        attest::write_attestation(&att, out_path)?;
        eprintln!(
            "pqc-ast: attested CBOM written to {} (Merkle root {}, {} leaves; hash commitment, not ZK)",
            out_path.display(),
            att.merkle_root,
            att.leaves
        );
    }

    if let Some(rel) = &args.inclusion_proof {
        let leaf_hashes = attest::build_leaves(&args.path, &result);
        let keys: Vec<&String> = leaf_hashes.keys().collect();
        let leaves: Vec<String> = leaf_hashes.values().cloned().collect();
        let Some(index) = keys.iter().position(|k| *k == rel) else {
            anyhow::bail!("{rel} was not among the scanned files");
        };
        let proof = attest::inclusion_proof(&leaves, index).expect("index within leaves");
        debug_assert!(attest::verify_inclusion(&proof));
        println!("{}", serde_json::to_string_pretty(&proof)?);
        return Ok(ExitCode::SUCCESS);
    }

    let mut extra_sections = String::new();
    let mut proof_refuted = false;
    if args.prove {
        let kind = match args.solver.as_str() {
            "auto" => prover::SolverKind::Auto,
            "z3" => prover::SolverKind::Z3,
            "dpll" => prover::SolverKind::Dpll,
            other => anyhow::bail!("unknown --solver {other} (expected auto|z3|dpll)"),
        };
        let facts = prover::extract_facts(&args.path);
        let report = prover::prove_with_solver(&facts, kind)?;
        proof_refuted = report.results.iter().any(|r| !r.proven)
            || report.bv.as_ref().is_some_and(|b| !b.proven);
        extra_sections.push_str(&prover::render_report(&report));
    }
    if let Some(out_path) = &args.zk_attest {
        let leaf_hashes = attest::build_leaves(&args.path, &result);
        let leaves: Vec<String> = leaf_hashes.values().cloned().collect();
        let json = zk::zk_attest(&leaves)?;
        fs::write(out_path, &json)?;
        eprintln!(
            "pqc-ast: Groth16 ZK attestation written to {} ({} leaves; real ZK proof, not zkVM)",
            out_path.display(),
            leaves.len()
        );
    }
    if let Some(proof_path) = &args.zk_verify {
        let json = fs::read_to_string(proof_path)?;
        let ok = zk::zk_verify(&json)?;
        println!(
            "zk attestation {}: {}",
            proof_path.display(),
            if ok { "VERIFIED (Groth16)" } else { "INVALID" }
        );
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }
    if let Some(log_path) = &args.runtime_log {
        let log = fs::read_to_string(log_path)
            .with_context(|| format!("failed to read runtime log {}", log_path.display()))?;
        let observed = runtime::parse_runtime_log(&log);
        let corr = runtime::correlate(&result.findings, &observed);
        extra_sections.push_str(&runtime::render(&corr));
    }

    let rendered = match args.format {
        Format::Text => report::render_text(&result),
        Format::Json => report::render_json(&result),
        Format::Sarif => report::render_sarif(&result),
        Format::Cbom => report::render_cbom(&result),
        Format::Markdown => report::render_markdown(&result),
        Format::Html => report::render_html(&result),
    };

    match &args.output {
        Some(path) => {
            fs::write(path, rendered)
                .with_context(|| format!("failed to write report to {}", path.display()))?;
            eprintln!(
                "pqc-ast: {} findings ({} quantum-vulnerable, {} weak) across {} files; report written to {}",
                result.summary.total,
                result.summary.quantum_vulnerable,
                result.summary.weak,
                result.files_scanned,
                path.display()
            );
        }
        None => {
            if args.format == Format::Html && !extra_sections.is_empty() {
                let extra = format!(
                    "<section><h2>Additional analysis</h2><pre>{}</pre></section>",
                    report::escape_html(&extra_sections)
                );
                print!(
                    "{}",
                    rendered.replace("</body>", &format!("{extra}</body>"))
                );
            } else {
                println!("{rendered}{extra_sections}");
            }
        }
    }

    if let Some(alert) = notify::Alert::from_result(&result) {
        notify::dispatch(
            args.bell,
            args.notify_webhook.as_deref(),
            &alert,
            &result.root,
        );
    }

    if proof_refuted && args.fail_on != FailOn::Never {
        return Ok(ExitCode::from(1));
    }
    let threshold_met = match args.fail_on {
        FailOn::Never => false,
        FailOn::Vulnerable => result.summary.quantum_vulnerable > 0,
        FailOn::Weak => result.summary.quantum_vulnerable > 0 || result.summary.weak > 0,
    };
    Ok(if threshold_met {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn migrate_plan(args: MigratePlanArgs) -> Result<ExitCode> {
    let result = scanner::scan(
        &args.path,
        ScanOptions {
            include_tests: args.include_tests,
            excludes: Vec::new(),
            suggest_fix: false,
        },
    )?;
    let plan = migrate::build_plan(&result);
    let rendered = match args.format {
        PlanFormat::Text => migrate::render_text(&plan),
        PlanFormat::Json => migrate::render_json(&plan),
        PlanFormat::Markdown => migrate::render_markdown(&plan),
    };
    match &args.output {
        Some(path) => {
            fs::write(path, rendered)
                .with_context(|| format!("failed to write plan to {}", path.display()))?;
            eprintln!(
                "pqc-ast: migration plan ({} actionable findings, ~{:.1} days estimate) written to {}",
                plan.actionable_findings,
                plan.total_effort_days_estimate,
                path.display()
            );
        }
        None => println!("{rendered}"),
    }
    Ok(ExitCode::SUCCESS)
}

fn doom_clock(args: DoomArgs) -> Result<ExitCode> {
    let result = scanner::scan(
        &args.path,
        ScanOptions {
            include_tests: args.include_tests,
            excludes: Vec::new(),
            suggest_fix: false,
        },
    )?;
    let report = doom::build_report(&result);
    if let Some(path) = &args.badge {
        fs::write(path, doom::render_badge(&report))
            .with_context(|| format!("failed to write badge to {}", path.display()))?;
        // stderr, so --format json stdout stays machine-pure.
        eprintln!(
            "pqc-ast: doom badge (crypto risk: {}) written to {}",
            report.clock.label,
            path.display()
        );
    }
    match args.format {
        DoomFormat::Text => print!("{}", doom::render_text(&report)),
        DoomFormat::Json => println!("{}", doom::render_json(&report)),
    }
    // A report, not a gate: exit 0 unless the scan itself failed.
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("completions") {
        use clap::CommandFactory;
        let shell: clap_complete::Shell = std::env::args()
            .nth(2)
            .as_deref()
            .unwrap_or("bash")
            .parse()
            .unwrap_or(clap_complete::Shell::Bash);
        clap_complete::generate(
            shell,
            &mut Cli::command(),
            "pqc-ast",
            &mut std::io::stdout(),
        );
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    if cli.mcp {
        return match mcp::serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err:#}");
                ExitCode::from(2)
            }
        };
    }
    if matches!(cli.command, Some(Command::Demo)) {
        return match demo() {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err:#}");
                ExitCode::from(2)
            }
        };
    }
    if let Some(Command::MigratePlan(args)) = cli.command {
        return match migrate_plan(args) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err:#}");
                ExitCode::from(2)
            }
        };
    }
    if let Some(Command::Doom(args)) = cli.command {
        return match doom_clock(args) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err:#}");
                ExitCode::from(2)
            }
        };
    }
    if let Some(Command::Tui(args)) = cli.command {
        return match tui::run(&args.path, args.include_tests) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err:#}");
                ExitCode::from(2)
            }
        };
    }
    let args = match cli.command {
        Some(Command::Scan(args)) => *args,
        _ => ScanArgs::default(),
    };
    let (bell, webhook, root) = (
        args.bell,
        args.notify_webhook.clone(),
        args.path.display().to_string(),
    );
    match run(args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            let alert = notify::Alert::ScanError {
                message: format!("{err:#}"),
            };
            notify::dispatch(bell, webhook.as_deref(), &alert, &root);
            ExitCode::from(2)
        }
    }
}

/// Bundled demo sample: deliberately vulnerable crypto, scanned for real.
fn demo() -> Result<ExitCode> {
    let dir = std::env::temp_dir().join(format!("pqc-ast-demo-{}", std::process::id()));
    fs::create_dir_all(&dir).context("create demo temp dir")?;
    fs::write(
        dir.join("app.py"),
        "import hashlib\nfrom Crypto.PublicKey import RSA\n\nkey = RSA.generate(2048)\ndigest = hashlib.md5(b\"password\").hexdigest()\n",
    )?;
    fs::write(
        dir.join("main.go"),
        "package main\n\nimport \"crypto/md5\"\n\nvar _ = md5.New\n",
    )?;
    println!(
        "pqc-ast demo — scanning a bundled vulnerable sample in {}",
        dir.display()
    );
    println!("(real scan, same engine as `pqc-ast scan --suggest-fix`)\n");
    let args = ScanArgs {
        path: dir.clone(),
        suggest_fix: true,
        fail_on: FailOn::Never,
        ..ScanArgs::default()
    };
    let code = run(args);
    let _ = fs::remove_dir_all(&dir);
    println!("\nTry it on your code:  pqc-ast scan . --suggest-fix");
    println!("Thanks for connecting with pqc-ast — part of the agent-security ecosystem (mcp-keepalive · agent-security-suite · cybersec-agent-skills).");
    code
}
