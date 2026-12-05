//! `qbom` — Quantum Bill of Materials scanner.

mod algorithms;
mod classify;
mod cyclonedx;
mod detect;
mod ingest;
mod inventory;
mod model;
mod report;
mod scanner;

use algorithms::QuantumRisk;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "qbom",
    version,
    about = "Generate a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) and assess post-quantum readiness"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a binary, certificate, directory, tarball or container image archive.
    Scan(ScanArgs),
    /// List the algorithms qbom knows about and their quantum classification.
    Algorithms,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Format {
    /// Human-readable tables.
    Table,
    /// CycloneDX 1.6 JSON on stdout.
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    /// Fail if any quantum-vulnerable algorithm is found.
    Vulnerable,
    /// Fail if any quantum-vulnerable or quantum-weakened algorithm is found.
    Weakened,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Path to a file, directory, `.tar` archive or `docker save` / OCI layout archive.
    target: PathBuf,

    /// Output format for stdout.
    #[arg(short, long, value_enum, default_value_t = Format::Table)]
    format: Format,

    /// Also write the CycloneDX JSON CBOM to this file.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Skip files larger than this many MiB.
    #[arg(long, default_value_t = 512)]
    max_file_size: u64,

    /// Number of worker threads (default: all cores).
    #[arg(short = 'j', long)]
    threads: Option<usize>,

    /// Exit with status 2 if algorithms at or above this risk are found (CI gate).
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,

    /// Print every raw finding in the table output.
    #[arg(short, long)]
    verbose: bool,

    /// Disable colored output.
    #[arg(long)]
    no_color: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Algorithms => list_algorithms().map(|_| ExitCode::SUCCESS),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn run_scan(args: ScanArgs) -> Result<ExitCode> {
    // Plain output in CI logs and pipes unless explicitly forced.
    let piped = !std::io::stdout().is_terminal() && std::env::var_os("CLICOLOR_FORCE").is_none();
    if args.no_color || args.format == Format::Json || piped {
        colored::control::set_override(false);
    }
    if let Some(n) = args.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()
            .ok();
    }
    // Parser panics on hostile input are caught per file; keep stderr clean.
    std::panic::set_hook(Box::new(|_| {}));

    let opts = ingest::IngestOptions {
        max_file_size: args.max_file_size.saturating_mul(1024 * 1024),
    };
    let result = scanner::scan(&args.target, &opts)?;
    let inv = inventory::Inventory::build(&result.findings);
    let bom = cyclonedx::build(&result, &inv);

    if let Some(path) = &args.output {
        let f = std::fs::File::create(path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        serde_json::to_writer_pretty(std::io::BufWriter::new(f), &bom)?;
    }
    let mut stdout = std::io::stdout().lock();
    match args.format {
        Format::Json => {
            serde_json::to_writer_pretty(&mut stdout, &bom)?;
            writeln!(stdout)?;
        }
        Format::Table => {
            write!(stdout, "{}", report::render(&result, &inv, args.verbose))?;
            if let Some(p) = &args.output {
                writeln!(stdout, "\nCBOM written to {}", p.display())?;
            }
        }
    }

    let threshold = match args.fail_on {
        None => return Ok(ExitCode::SUCCESS),
        Some(FailOn::Vulnerable) => QuantumRisk::QuantumVulnerable,
        Some(FailOn::Weakened) => QuantumRisk::QuantumWeakened,
    };
    let failed = inv
        .algorithms
        .values()
        .any(|a| a.algo.def.risk <= threshold);
    Ok(if failed {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

fn list_algorithms() -> Result<()> {
    use comfy_table::{Table, presets::UTF8_FULL_CONDENSED};
    let mut t = Table::new();
    t.load_preset(UTF8_FULL_CONDENSED).set_header(vec![
        "Algorithm",
        "Family",
        "Primitive",
        "Classification",
        "NIST lvl",
        "Note",
    ]);
    let mut algos: Vec<_> = algorithms::ALGORITHMS.iter().collect();
    algos.sort_by(|a, b| a.risk.cmp(&b.risk).then(a.id.cmp(b.id)));
    for a in algos {
        t.add_row(vec![
            a.id.to_string(),
            a.family.to_string(),
            a.primitive.as_str().to_string(),
            a.risk.as_str().to_string(),
            a.nist_quantum_level.to_string(),
            a.note.to_string(),
        ]);
    }
    println!("{t}");
    Ok(())
}
