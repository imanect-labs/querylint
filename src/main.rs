//! The querylint command-line tool.
//!
//! ```text
//! querylint [--root <dir>] [--config <file>] [--lang en|ja] [--update-baseline] [--all] [--list-dynamic]
//! ```
//!
//! - By default, exits with 1 when there are `error` findings missing from the baseline, or
//!   baseline entries that are no longer reported. `warn` findings are printed but never fail.
//! - `--update-baseline`: rewrite the baseline with the current `error` findings (exit 0).
//! - `--all`: print every finding, ignoring the baseline (exit 0).
//! - `--list-dynamic`: list SQL built at runtime that could not be checked.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use querylint::baseline::{self, Entry};
use querylint::message::{Lang, Text};
use querylint::runner::{scan, Config, Report, Violation};
use querylint::Severity;

const USAGE: &str = "usage: querylint [--root <dir>] [--config <file>] [--lang en|ja] [--update-baseline] [--all] [--list-dynamic]";

struct Args {
    root: PathBuf,
    config: PathBuf,
    lang: Option<Lang>,
    update: bool,
    all: bool,
    list_dynamic: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        root: PathBuf::from("."),
        config: PathBuf::from("querylint.toml"),
        lang: None,
        update: false,
        all: false,
        list_dynamic: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| it.next().ok_or(format!("{flag} needs a value\n{USAGE}"));
        match arg.as_str() {
            "--root" => a.root = value("--root")?.into(),
            "--config" => a.config = value("--config")?.into(),
            "--lang" => {
                let v = value("--lang")?;
                a.lang = Some(Lang::parse(&v).ok_or(format!("unknown language `{v}` (en, ja)"))?);
            }
            "--update-baseline" => a.update = true,
            "--all" => a.all = true,
            "--list-dynamic" => a.list_dynamic = true,
            "-h" | "--help" => return Err(USAGE.to_string()),
            other => return Err(format!("unknown argument `{other}`\n{USAGE}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    match run(&mut out, &mut err) {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(err, "querylint: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(out: &mut impl Write, err: &mut impl Write) -> Result<ExitCode, String> {
    let args = parse_args()?;
    let cfg_path = if args.config.is_absolute() {
        args.config.clone()
    } else {
        args.root.join(&args.config)
    };
    let text =
        std::fs::read_to_string(&cfg_path).map_err(|e| format!("{}: {e}", cfg_path.display()))?;
    let cfg = Config::parse(&text)?;
    let env = [std::env::var("LC_ALL").ok(), std::env::var("LANG").ok()];
    let lang = Lang::resolve(args.lang, cfg.lang, &env);
    let report = scan(&args.root, &cfg)?;
    let io = |e: std::io::Error| e.to_string();
    for w in &report.warnings {
        writeln!(err, "warning: {}", w.render(lang)).map_err(io)?;
    }
    summary(out, &report, lang).map_err(io)?;
    if args.list_dynamic {
        for (p, l) in &report.dynamic {
            writeln!(out, "dynamic: {p}:{l}").map_err(io)?;
        }
    }
    if args.all {
        for v in &report.violations {
            print_violation(out, v, lang).map_err(io)?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    // `warn` findings are shown on every run and never enter the baseline.
    for v in report
        .violations
        .iter()
        .filter(|v| v.severity == Severity::Warn)
    {
        print_violation(out, v, lang).map_err(io)?;
    }
    let current: Vec<Entry> = report
        .violations
        .iter()
        .filter(|v| v.severity == Severity::Error)
        .map(|v| v.entry.clone())
        .collect();
    let base_path = cfg.baseline.as_ref().map(|b| args.root.join(b));
    if args.update {
        let path = base_path.ok_or("the configuration has no `baseline`")?;
        std::fs::write(&path, baseline::render(&current)?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let path = path.display().to_string();
        let msg = Text::BaselineWritten {
            count: current.len(),
            path: &path,
        };
        writeln!(out, "{}", msg.render(lang)).map_err(io)?;
        return Ok(ExitCode::SUCCESS);
    }
    let base = match &base_path {
        Some(p) if p.exists() => baseline::parse(
            &std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
        )?,
        _ => Vec::new(),
    };
    let (new, stale) = baseline::diff(&current, &base);
    for v in report
        .violations
        .iter()
        .filter(|v| v.severity == Severity::Error && new.contains(&v.entry))
    {
        print_violation(err, v, lang).map_err(io)?;
    }
    for s in &stale {
        let msg = Text::Stale {
            path: &s.path,
            rule: s.rule.id(),
            scope: &s.scope,
            table: &s.table,
        };
        writeln!(err, "{}", msg.render(lang)).map_err(io)?;
    }
    if new.is_empty() && stale.is_empty() {
        let msg = Text::Clean {
            baseline: base.len(),
        };
        writeln!(out, "{}", msg.render(lang)).map_err(io)?;
        return Ok(ExitCode::SUCCESS);
    }
    let msg = Text::Failed {
        new: new.len(),
        stale: stale.len(),
    };
    writeln!(err, "\n{}", msg.render(lang)).map_err(io)?;
    Ok(ExitCode::FAILURE)
}

fn summary(out: &mut impl Write, r: &Report, lang: Lang) -> std::io::Result<()> {
    let msg = Text::Summary {
        tables: r.tables,
        scoped: &r.scoped,
        files: r.files,
        sites: r.sites,
        dynamic: r.dynamic.len(),
        allowed: r.allowed,
        findings: r.violations.len(),
    };
    writeln!(out, "{}", msg.render(lang))
}

fn print_violation(w: &mut impl Write, v: &Violation, lang: Lang) -> std::io::Result<()> {
    let level = match v.severity {
        Severity::Warn => "warning",
        Severity::Error | Severity::Off => "error",
    };
    let scope = if v.finding.scope.is_empty() {
        String::new()
    } else {
        format!(" ({})", v.finding.scope)
    };
    writeln!(
        w,
        "{}:{}: {level}[{}]{scope}: {}\n    {}",
        v.path,
        v.line,
        v.finding.rule,
        v.finding.message(lang),
        v.snippet
    )
}
