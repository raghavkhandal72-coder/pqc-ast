//! pqc-ast — inventory the cryptography in a codebase before quantum
//! computers inventory it for you.
//!
//! ```text
//! pqc-ast scan . --format cbom --output cbom.json
//! pqc-ast scan src --format sarif --fail-on vulnerable
//! ```

mod analysis;
mod baseline;
mod binary;
mod diff;
mod fix;
mod mcp;
mod report;
mod rules;
mod scanner;
mod surfaces;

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
    about = "Scan source code for quantum-vulnerable and weak cryptography; emit text, JSON, SARIF, CycloneDX CBOM, or Markdown",
    long_about = "A fast tree-sitter AST scanner for Rust, Python, JavaScript/TypeScript, Go, Java, C#, and C/C++. \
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
    Scan(ScanArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    Cbom,
    /// Markdown report for PR comments and audit docs.
    Markdown,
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

    /// Also scan this compiled binary for embedded crypto strings/
    /// constants and print a source-vs-binary diff section.
    #[arg(long)]
    binary: Option<PathBuf>,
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
            binary: None,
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

    if let Some(git_ref) = &args.diff {
        let added = diff::added_lines(&args.path, git_ref)?;
        result.filtered_by_diff = diff::apply_diff(&mut result, &added);
        result.diff_ref = Some(git_ref.clone());
        eprintln!(
            "pqc-ast: diff-only vs {git_ref}: {} findings on unchanged lines filtered out",
            result.filtered_by_diff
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

    let rendered = match args.format {
        Format::Text => report::render_text(&result),
        Format::Json => report::render_json(&result),
        Format::Sarif => report::render_sarif(&result),
        Format::Cbom => report::render_cbom(&result),
        Format::Markdown => report::render_markdown(&result),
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
        None => println!("{rendered}"),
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

fn main() -> ExitCode {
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
    let args = match cli.command {
        Some(Command::Scan(args)) => args,
        None => ScanArgs::default(),
    };
    match run(args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}
