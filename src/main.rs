//! querylint の CLI。
//!
//! ```text
//! querylint [--root <dir>] [--config <file>] [--update-baseline] [--all] [--list-dynamic]
//! ```
//!
//! - 既定: ベースラインに無い指摘と、ベースラインにあるのにもう出ない指摘があれば 1 で終わる。
//! - `--update-baseline`: 今の指摘でベースラインを書き直す（0 で終わる）。
//! - `--all`: ベースラインを無視して全指摘を出す（0 で終わる・調査用）。
//! - `--list-dynamic`: 静的に検査できなかった動的 SQL の位置を出す。

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use querylint::baseline::{self, Entry};
use querylint::runner::{scan, Config, Report, Violation};

struct Args {
    root: PathBuf,
    config: PathBuf,
    update: bool,
    all: bool,
    list_dynamic: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        root: PathBuf::from("."),
        config: PathBuf::from("querylint.toml"),
        update: false,
        all: false,
        list_dynamic: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => a.root = it.next().ok_or("--root に値が要る")?.into(),
            "--config" => a.config = it.next().ok_or("--config に値が要る")?.into(),
            "--update-baseline" => a.update = true,
            "--all" => a.all = true,
            "--list-dynamic" => a.list_dynamic = true,
            other => return Err(format!("知らない引数: {other}")),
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
    let report = scan(&args.root, &cfg)?;
    let io = |e: std::io::Error| e.to_string();
    for w in &report.warnings {
        writeln!(err, "warning: {w}").map_err(io)?;
    }
    summary(out, &report).map_err(io)?;
    if args.list_dynamic {
        for (p, l) in &report.dynamic {
            writeln!(out, "dynamic: {p}:{l}").map_err(io)?;
        }
    }
    let current: Vec<Entry> = report.violations.iter().map(|v| v.entry.clone()).collect();
    if args.all {
        for v in &report.violations {
            print_violation(out, v).map_err(io)?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    let base_path = cfg.baseline.as_ref().map(|b| args.root.join(b));
    if args.update {
        let path = base_path.ok_or("設定に baseline が無い")?;
        std::fs::write(&path, baseline::render(&current)?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        writeln!(
            out,
            "ベースラインを書き直した: {} 件 → {}",
            current.len(),
            path.display()
        )
        .map_err(io)?;
        return Ok(ExitCode::SUCCESS);
    }
    let base = match &base_path {
        Some(p) if p.exists() => baseline::parse(
            &std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
        )?,
        _ => Vec::new(),
    };
    let (new, stale) = baseline::diff(&current, &base);
    for v in report.violations.iter().filter(|v| new.contains(&v.entry)) {
        print_violation(err, v).map_err(io)?;
    }
    for s in &stale {
        writeln!(
            err,
            "stale: {} [{:?}/{}] `{}`（ベースラインにあるがもう出ない。--update-baseline で消す）",
            s.path, s.rule, s.scope, s.table
        )
        .map_err(io)?;
    }
    if new.is_empty() && stale.is_empty() {
        writeln!(out, "✅ 新しい指摘なし（ベースライン {} 件）", base.len()).map_err(io)?;
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(
        err,
        "\n❌ 新しい指摘 {} 件・消えた指摘 {} 件。条件を足すか、正当な例外なら直前 3 行以内に \
         `// <marker>: allow(<理由>)` を書く。直した指摘は --update-baseline でベースラインから消す。",
        new.len(),
        stale.len()
    )
    .map_err(io)?;
    Ok(ExitCode::FAILURE)
}

fn summary(out: &mut impl Write, r: &Report) -> std::io::Result<()> {
    let scoped: Vec<String> = r.scoped.iter().map(|(n, c)| format!("{n} {c}")).collect();
    writeln!(
        out,
        "表 {}（スコープ表: {}）・ファイル {}・SQL {}（動的 {}）・注記で除外 {}・指摘 {}",
        r.tables,
        scoped.join(" / "),
        r.files,
        r.sites,
        r.dynamic.len(),
        r.allowed,
        r.violations.len()
    )
}

fn print_violation(w: &mut impl Write, v: &Violation) -> std::io::Result<()> {
    writeln!(
        w,
        "{}:{}: [{:?}/{}] {}\n    {}",
        v.path, v.line, v.finding.rule, v.finding.scope, v.finding.message, v.snippet
    )
}
