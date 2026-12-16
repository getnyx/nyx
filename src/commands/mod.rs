//! Subcommand handlers and top-level dispatch.
//!
//! [`handle_command`] is the single entry point from `main`. It installs
//! analysis engine options from the resolved config, then routes to the
//! appropriate subcommand module (scan, clean, config, index, list, serve).
//! CLI flags that override config values are applied per-arm before the
//! handler runs.

pub mod clean;
pub mod config;
pub mod incremental;
pub mod index;
pub mod list;
#[cfg(feature = "dynamic")]
pub mod repro;
pub mod rules;
pub mod scan;
#[cfg(feature = "serve")]
pub mod serve;
pub mod surface;

use crate::cli::{Commands, EngineProfile, IndexMode, ScanMode};
use crate::errors::NyxResult;
use crate::patterns::{Severity, SeverityFilter};
use crate::utils::config::{AnalysisMode, Config, ModelGapReport, PerformanceMode};
use std::path::Path;

const MODEL_GAPS_BASELINE_CONFLICT: &str =
    "--model-gaps and --baseline-write require different output paths";

fn same_output_path(a: &Path, b: &Path) -> bool {
    // The files may not exist yet. Resolve their directories, using "." for
    // the empty parent of a bare filename.
    let resolve = |path: &Path| {
        let directory = path.parent()?.join(".").canonicalize().ok()?;
        Some(directory.join(path.file_name()?))
    };
    a == b || resolve(a).is_some_and(|path| Some(path) == resolve(b))
}

pub fn handle_command(
    command: Commands,
    database_dir: &Path,
    config_dir: &Path,
    config: &mut Config,
) -> NyxResult<()> {
    // Resolve engine options once for the whole process.  Scan overlays CLI
    // flags below; other subcommands use the config values verbatim.  The
    // install is a no-op after the first call, so Scan's overlay must happen
    // before we reach this point for its own call path, we delay the install
    // to the Scan arm and gate non-scan commands behind a fallback install of
    // the bare config values.
    let install_from_config = |config: &Config| {
        if config.analysis.engine.parse_timeout_ms == 0 {
            tracing::warn!(
                "parse_timeout_ms = 0 disables tree-sitter parse timeout entirely; \
                 this is unsafe for untrusted input."
            );
        }
        let _ = crate::utils::analysis_options::install(config.analysis.engine);
        let _ = crate::utils::detector_options::install(config.detectors.clone());
    };

    match command {
        Commands::CpuProfile(opts) => crate::performance::capture_manifest(opts, config)?,
        Commands::Scan {
            path,
            config_file,
            trust_project_config,
            explain_config,
            fingerprints,
            index,
            format,
            severity,
            mode,
            profile,
            engine_profile,
            explain_engine,
            model_gaps,
            all_targets,
            keep_nonprod_severity,
            quiet,
            verbose,
            fail_on,
            no_state,
            no_rank,
            show_suppressed,
            show_all,
            include_quality,
            database,
            infrastructure,
            performance,
            no_performance,
            apis,
            all_domains,
            max_low,
            max_low_per_file,
            max_low_per_rule,
            rollup_examples,
            show_instances,
            min_score,
            min_confidence,
            require_converged,
            // Analysis engine toggles
            constraint_solving,
            no_constraint_solving,
            abstract_interp,
            no_abstract_interp,
            context_sensitive,
            no_context_sensitive,
            adaptive_summaries,
            no_adaptive_summaries,
            symex,
            no_symex,
            cross_file_symex,
            no_cross_file_symex,
            symex_interproc,
            no_symex_interproc,
            smt,
            no_smt,
            backwards_analysis,
            no_backwards_analysis,
            env_sources,
            parse_timeout_ms,
            max_origins,
            max_pointsto,
            // Deprecated aliases
            no_index,
            rebuild_index,
            high_only,
            ast_only,
            cfg_only,
            verify,
            no_verify,
            verify_all_confidence,
            unsafe_sandbox,
            backend,
            harden,
            baseline,
            baseline_write,
            gate,
        } => {
            let sources = if trust_project_config || config_file.is_some() {
                config.apply_project(Path::new(&path), config_file.as_deref())?
            } else {
                Vec::new()
            };
            if let Some(ref name) = profile {
                config.apply_profile(name)?;
            }

            // ── Resolve deprecated aliases ──────────────────────────────
            // Each alias still works but emits a one-line stderr nudge so
            // users learn the new flag.  Suppressed under --quiet and
            // structured output formats so machine pipelines stay clean.
            use crate::cli::OutputFormat;
            let effective_format = format.unwrap_or(config.output.default_format);
            if fingerprints && effective_format != OutputFormat::Json {
                return Err("--fingerprints requires JSON output".into());
            }
            config.output.fingerprints = fingerprints;
            config.output.default_format = effective_format;
            let structured = matches!(effective_format, OutputFormat::Json | OutputFormat::Sarif);
            let suppress_warnings = quiet || config.output.quiet || structured;
            let warn_dep = |old: &str, new: &str| {
                if !suppress_warnings {
                    eprintln!(
                        "{}: {} is deprecated; use {} instead.",
                        console::style("warn").yellow().bold(),
                        console::style(old).bold(),
                        console::style(new).bold()
                    );
                }
            };

            // Index mode: explicit --index wins, then deprecated flags
            let effective_index = if no_index {
                warn_dep("--no-index", "--index off");
                IndexMode::Off
            } else if rebuild_index {
                warn_dep("--rebuild-index", "--index rebuild");
                IndexMode::Rebuild
            } else {
                index
            };

            // Analysis mode: explicit --mode wins, then deprecated flags
            let effective_mode = mode.or_else(|| {
                if ast_only {
                    warn_dep("--ast-only", "--mode ast");
                    Some(ScanMode::Ast)
                } else if cfg_only {
                    warn_dep("--cfg-only", "--mode cfg");
                    Some(ScanMode::Cfg)
                } else if all_targets {
                    warn_dep("--all-targets", "--mode full");
                    Some(ScanMode::Full)
                } else {
                    None
                }
            });

            // Severity filter: explicit --severity wins, then --high-only
            let severity_filter = if let Some(ref expr) = severity {
                Some(SeverityFilter::parse(expr).map_err(|e| {
                    crate::errors::NyxError::Msg(format!("invalid --severity expression: {e}"))
                })?)
            } else if high_only {
                warn_dep("--high-only", "--severity HIGH");
                Some(SeverityFilter::parse("HIGH").unwrap())
            } else {
                None
            };

            // Fail-on threshold
            let fail_on_sev = if let Some(ref expr) = fail_on {
                Some(expr.trim().parse::<Severity>().map_err(|e| {
                    crate::errors::NyxError::Msg(format!("invalid --fail-on value: {e}"))
                })?)
            } else {
                None
            };

            // ── Apply to config ─────────────────────────────────────────

            if let Some(mode) = effective_mode {
                config.scanner.mode = match mode {
                    ScanMode::Full => AnalysisMode::Full,
                    ScanMode::Ast => AnalysisMode::Ast,
                    ScanMode::Cfg => AnalysisMode::Cfg,
                    ScanMode::Taint => AnalysisMode::Taint,
                };
            }
            if model_gaps.is_some() && config.scanner.mode == AnalysisMode::Ast {
                return Err(crate::errors::NyxError::Msg(
                    "--model-gaps requires a call graph. Use --mode full, cfg or taint.".into(),
                ));
            }
            if let (Some(report), Some(baseline)) = (&model_gaps, &baseline_write)
                && same_output_path(report, Path::new(baseline))
            {
                return Err(crate::errors::NyxError::Msg(
                    MODEL_GAPS_BASELINE_CONFLICT.into(),
                ));
            }
            config.output.model_gaps = model_gaps.map(|path| ModelGapReport {
                path,
                written: Default::default(),
            });

            if keep_nonprod_severity {
                config.scanner.include_nonprod = true;
            }

            if quiet {
                config.output.quiet = true;
            }

            if no_state {
                config.scanner.enable_state_analysis = false;
            }

            if no_rank {
                config.output.attack_surface_ranking = false;
            }

            // Min-score: CLI wins, then config
            if let Some(s) = min_score {
                config.output.min_score = Some(s);
            }

            // Min-confidence: CLI wins, then config
            if let Some(ref expr) = min_confidence {
                config.output.min_confidence =
                    Some(expr.parse::<crate::evidence::Confidence>().map_err(|e| {
                        crate::errors::NyxError::Msg(format!("invalid --min-confidence value: {e}"))
                    })?);
            }

            if require_converged {
                config.output.require_converged = true;
            }

            if show_all {
                config.output.show_all = true;
            }
            if include_quality {
                config.output.include_quality = true;
            }
            config.advisory.database |= database || all_domains;
            config.advisory.infrastructure |= infrastructure || all_domains;
            if no_performance {
                config.advisory.performance = PerformanceMode::Off;
            } else if performance || all_domains {
                config.advisory.performance = PerformanceMode::Full;
            }
            config.advisory.apis |= apis || all_domains;
            if let Some(value) = max_low {
                config.output.max_low = value;
            }
            if let Some(value) = max_low_per_file {
                config.output.max_low_per_file = value;
            }
            if let Some(value) = max_low_per_rule {
                config.output.max_low_per_rule = value;
            }
            if let Some(value) = rollup_examples {
                config.output.rollup_examples = value;
            }

            // ── Analysis engine toggles: resolve CLI → config ───────────
            // Each pair is a tri-state (flag set ⇒ true, no-flag set ⇒ false,
            // neither ⇒ inherit config default).
            //
            // Application order: profile first (wholesale reset), then
            // individual flags layered on top so users can mix a profile
            // with a targeted override (e.g. `--engine-profile fast
            // --backwards-analysis`).
            let mut engine = config.analysis.engine;
            if let Some(ref prof) = engine_profile {
                engine = prof.apply(engine);
            }
            if constraint_solving {
                engine.constraint_solving = true;
            }
            if no_constraint_solving {
                engine.constraint_solving = false;
            }
            if abstract_interp {
                engine.abstract_interpretation = true;
            }
            if no_abstract_interp {
                engine.abstract_interpretation = false;
            }
            if context_sensitive {
                engine.context_sensitive = true;
            }
            if no_context_sensitive {
                engine.context_sensitive = false;
            }
            if adaptive_summaries {
                engine.adaptive_summaries = true;
            }
            if no_adaptive_summaries {
                engine.adaptive_summaries = false;
            }
            if symex {
                engine.symex.enabled = true;
            }
            if no_symex {
                engine.symex.enabled = false;
            }
            if cross_file_symex {
                engine.symex.cross_file = true;
            }
            if no_cross_file_symex {
                engine.symex.cross_file = false;
            }
            if symex_interproc {
                engine.symex.interprocedural = true;
            }
            if no_symex_interproc {
                engine.symex.interprocedural = false;
            }
            if smt {
                engine.symex.smt = true;
            }
            if no_smt {
                engine.symex.smt = false;
            }
            if backwards_analysis {
                engine.backwards_analysis = true;
            }
            if no_backwards_analysis {
                engine.backwards_analysis = false;
            }
            if let Some(policy) = env_sources {
                engine.env_sources = policy;
            }
            if let Some(ms) = parse_timeout_ms {
                engine.parse_timeout_ms = ms;
            }
            if let Some(n) = max_origins {
                engine.max_origins = n.max(crate::utils::analysis_options::MIN_MAX_ORIGINS);
            }
            if let Some(n) = max_pointsto {
                engine.max_pointsto = n.max(crate::utils::analysis_options::MIN_MAX_POINTSTO);
            }
            config.analysis.engine = engine;
            if engine.parse_timeout_ms == 0 {
                tracing::warn!(
                    "parse_timeout_ms = 0 disables tree-sitter parse timeout entirely; \
                     this is unsafe for untrusted input."
                );
            }
            if !crate::utils::analysis_options::install(engine) {
                tracing::warn!(
                    "analysis-engine runtime already installed; CLI engine flags ignored"
                );
            }
            // Detector knobs (currently `[detectors.data_exfil]`) are
            // resolved straight from config; no CLI overrides yet.
            let _ = crate::utils::detector_options::install(config.detectors.clone());

            // ── Dynamic verification ────────────────────────────────────
            #[cfg(feature = "dynamic")]
            {
                // Validate and apply --unsafe-sandbox / --backend combo.
                let explicit_backend = backend.as_deref().unwrap_or("auto");
                if unsafe_sandbox && explicit_backend == "docker" {
                    return Err(crate::errors::NyxError::Msg(
                        "--unsafe-sandbox and --backend docker are mutually exclusive: \
                         --unsafe-sandbox forces the process backend; \
                         docker cannot be reached through this flag."
                            .into(),
                    ));
                }
                let resolved_backend = if unsafe_sandbox {
                    "process"
                } else {
                    explicit_backend
                };
                // --verify / --no-verify override the config default.
                if no_verify {
                    config.scanner.verify = false;
                } else if verify {
                    config.scanner.verify = true;
                }
                // --verify-all-confidence overrides the confidence gate.
                if verify_all_confidence {
                    config.scanner.verify_all_confidence = true;
                }
                config.scanner.verify_backend = resolved_backend.to_owned();
                // --harden=<standard|strict> overrides the config default.
                if let Some(ref profile) = harden {
                    config.scanner.harden_profile = profile.to_owned();
                }
            }
            // Without the dynamic feature, keep the user's verify toggle in
            // the resolved config so the scan command can either suppress the
            // warning (`--no-verify`) or explain why verification is static-only.
            #[cfg(not(feature = "dynamic"))]
            {
                if no_verify {
                    config.scanner.verify = false;
                } else if verify {
                    config.scanner.verify = true;
                }
                if verify_all_confidence {
                    config.scanner.verify_all_confidence = true;
                }
                let _ = unsafe_sandbox;
                let _ = backend;
                let _ = harden;
            }

            if explain_config {
                println!("# Built-in defaults");
                let local = config_dir.join("nyx.local");
                if local.is_file() {
                    println!("# Local file {local:?}");
                }
                for file in &sources {
                    println!("# Project file {file:?}");
                }
                if let Some(name) = profile {
                    println!("# Profile {name}");
                }
                if let Some(engine) = engine_profile {
                    println!("# Engine profile {engine:?}");
                }
                println!("# Explicit CLI settings applied last");
                return self::config::show(config, true);
            }
            // ── --explain-engine: print resolved config and exit ────────
            if explain_engine {
                print_engine_explanation(config, engine_profile);
                return Ok(());
            }

            if !suppress_warnings {
                let local = config_dir.join("nyx.local");
                if local.is_file() {
                    eprintln!(
                        "{} {}",
                        console::style("Config:").cyan().bold().for_stderr(),
                        local.display()
                    );
                }
                if let Some(path) = sources.last() {
                    eprintln!("Project configuration {path:?}");
                }
            }

            scan::handle(
                &path,
                effective_index,
                effective_format,
                severity_filter,
                fail_on_sev,
                show_suppressed,
                show_instances.as_deref(),
                database_dir,
                config,
                baseline.as_deref().map(std::path::Path::new),
                baseline_write.as_deref().map(std::path::Path::new),
                gate.as_deref(),
                verbose,
            )?;
        }
        #[cfg(feature = "dynamic")]
        Commands::VerifyFeedback {
            finding_id,
            wrong,
            right,
            upload,
        } => {
            handle_verify_feedback(&finding_id, wrong.as_deref(), right, upload)?;
        }
        #[cfg(not(feature = "dynamic"))]
        Commands::VerifyFeedback { .. } => {
            return Err(crate::errors::NyxError::Msg(
                "The `dynamic` feature is not enabled. Rebuild with `cargo build --features dynamic`.".into(),
            ));
        }
        #[cfg(feature = "dynamic")]
        Commands::Repro {
            finding,
            spec_hash,
            bundle,
            docker,
            print_path,
            list,
        } => {
            repro::handle(finding, spec_hash, bundle, docker, print_path, list)?;
        }
        #[cfg(not(feature = "dynamic"))]
        Commands::Repro { .. } => {
            return Err(crate::errors::NyxError::Msg(
                "The `dynamic` feature is not enabled. Rebuild with `cargo build --features dynamic`.".into(),
            ));
        }
        Commands::Index { action } => {
            install_from_config(config);
            index::handle(action, database_dir, config)?;
        }
        Commands::List { verbose } => {
            list::handle(verbose, database_dir)?;
        }
        Commands::Clean { project, all } => {
            clean::handle(project, all, database_dir)?;
        }
        Commands::Config { action } => {
            use crate::cli::ConfigAction;
            match action {
                ConfigAction::Check { path } => {
                    let explicit = (!path.is_dir()).then_some(path.as_path());
                    let sources = config.apply_project(&path, explicit)?;
                    for source in &sources {
                        println!("Checked {source:?}");
                    }
                    if sources.is_empty() {
                        println!("No nyx.toml found. Checked local settings only.");
                    }
                    println!("Configuration valid.");
                }
                ConfigAction::Show { all } => self::config::show(config, all)?,
                ConfigAction::Path => self::config::path(config_dir)?,
                ConfigAction::AddRule {
                    lang,
                    matcher,
                    kind,
                    cap,
                } => self::config::add_rule(config_dir, &lang, &matcher, &kind, &cap)?,
                ConfigAction::AddTerminator { lang, name } => {
                    self::config::add_terminator(config_dir, &lang, &name)?
                }
            }
        }
        Commands::Rules { action } => {
            self::rules::handle(action, config)?;
        }
        Commands::Surface {
            path,
            format,
            build,
        } => {
            install_from_config(config);
            surface::handle(&path, format, build, database_dir, config)?;
        }
        Commands::Serve {
            path,
            port,
            host,
            no_browser,
        } => {
            install_from_config(config);
            #[cfg(feature = "serve")]
            {
                serve::handle(
                    &path,
                    port,
                    host.as_deref(),
                    no_browser,
                    config_dir,
                    database_dir,
                    config,
                )?;
            }
            #[cfg(not(feature = "serve"))]
            {
                let _ = (path, port, host, no_browser);
                return Err(crate::errors::NyxError::Msg(
                    "The `serve` feature is not enabled. Rebuild with `cargo build --features serve`.".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Handle `nyx verify-feedback` (§21.2).
///
/// Records the user's correction or confirmation for a finding verdict.
/// Local-first: writes to the telemetry log; no auto-upload.
#[cfg(feature = "dynamic")]
fn handle_verify_feedback(
    finding_id: &str,
    wrong: Option<&str>,
    right: bool,
    upload: bool,
) -> crate::errors::NyxResult<()> {
    use std::fs::OpenOptions;
    use std::io::Write;

    let feedback_kind = if let Some(reason) = wrong {
        format!("wrong:{reason}")
    } else if right {
        "right".to_owned()
    } else {
        return Err(crate::errors::NyxError::Msg(
            "specify --wrong \"reason\" or --right".into(),
        ));
    };

    let record = serde_json::json!({
        "ts": crate::utils::time::now_rfc3339(),
        "event": "verify_feedback",
        "finding_id": finding_id,
        "feedback": feedback_kind,
    });

    let log_path = crate::dynamic::telemetry::log_path()
        .ok_or("could not determine where to save verification feedback")?;
    let save = || -> std::io::Result<()> {
        if let Some(parent) = log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        file.write_all(format!("{record}\n").as_bytes())
    };
    save().map_err(|err| format!("could not save feedback to {}: {err}", log_path.display()))?;

    eprintln!(
        "{} {finding_id}\n  Log: {}",
        console::style("Feedback saved for")
            .green()
            .bold()
            .for_stderr(),
        log_path.display()
    );
    if upload {
        eprintln!("  Upload is unavailable. Feedback was saved locally.");
    }

    Ok(())
}

/// Pretty-print the effective analysis-engine configuration for
/// `nyx scan --explain-engine`.  Writes to stdout so it composes with
/// standard shell redirection and process substitution.
fn print_engine_explanation(config: &Config, engine_profile: Option<EngineProfile>) {
    use console::style;

    // Plain-text on/off, padded to 3 chars so the trailing column aligns
    // regardless of which value is rendered. Colour is layered on top,
    // the visible width stays 3 characters because `console::style` emits
    // zero-width ANSI codes (and nothing at all when NO_COLOR is set).
    fn onoff(b: bool) -> String {
        if b {
            style("on ").green().to_string()
        } else {
            style("off").red().to_string()
        }
    }

    let engine = config.analysis.engine;
    let scanner = &config.scanner;
    let profile_label = engine_profile
        .map(|p| p.to_string())
        .unwrap_or_else(|| "none".to_string());
    let smt_compiled = cfg!(feature = "smt-system-z3");
    let pipeline_on = matches!(
        scanner.mode,
        AnalysisMode::Full | AnalysisMode::Cfg | AnalysisMode::Taint
    );
    let ast_patterns_on = matches!(scanner.mode, AnalysisMode::Full | AnalysisMode::Ast);

    // Layout: 2sp + label (left-aligned, 24w) + space + value + 3sp + flag info.
    // Label width 24 fits the longest entry ("Abstract interpretation:") with
    // a single trailing space before the value column.  Numeric rows reuse
    // the same alignment so the value column is consistent across sections.
    let row_flag = |label: &str, on: bool, flags: &str| {
        println!("    {:<24} {}   {}", format!("{label}:"), onoff(on), flags);
    };
    let row_plain = |label: &str, value: &str| {
        println!("    {:<24} {}", format!("{label}:"), value);
    };
    let row_value = |label: &str, value: String, flags: &str| {
        println!("    {:<24} {:<10} {}", format!("{label}:"), value, flags);
    };
    let section = |title: &str| {
        println!();
        println!("  {}", style(title).cyan().bold());
    };

    println!("{}", style("Effective engine configuration").bold());
    println!(
        "    {:<24} {}",
        "Engine profile:",
        style(&profile_label).bold()
    );

    section("Pipeline");
    row_plain("AST patterns", &onoff(ast_patterns_on));
    row_plain("CFG construction", &onoff(pipeline_on));
    row_plain("CFG analysis", &onoff(pipeline_on));
    row_plain("Taint (SSA)", &onoff(pipeline_on));
    row_plain("State analysis", &onoff(scanner.enable_state_analysis));
    row_plain("Auth analysis", &onoff(scanner.enable_auth_analysis));
    row_flag("Database review", config.advisory.database, "--database");
    row_flag(
        "Infrastructure review",
        config.advisory.infrastructure,
        "--infrastructure",
    );
    let performance = config.advisory.performance;
    row_value(
        "Performance review",
        performance.as_str().into(),
        "--performance / --no-performance",
    );
    let show_checks = |label: &str, mut checks: Vec<&str>| {
        checks.retain(|&id| !config.analysis.disabled_rules.iter().any(|rule| rule == id));
        if checks.is_empty() {
            row_plain(label, "none (all disabled)");
        } else {
            row_plain(label, &checks.join(", "));
        }
    };
    if config.advisory.database {
        if Severity::Low <= scanner.min_severity {
            row_plain(
                "SQL queries",
                "Pagination and random ordering in .sql files",
            );
            row_plain("Saved query plans", "PostgreSQL, MySQL and SQLite");
            row_plain(
                "MySQL optimizer",
                "Saved plan comparisons and EXPLAIN ANALYZE timings",
            );
        }
        if pipeline_on && Severity::Low <= scanner.min_severity {
            show_checks(
                "Per-item database reads",
                crate::advisory::cfg_database_rule_ids()
                    .chain(["perf.django.query_in_loop"])
                    .collect(),
            );
        } else if Severity::Low <= scanner.min_severity {
            show_checks("Per-item database reads", vec!["perf.django.query_in_loop"]);
        }
    }
    if performance == PerformanceMode::Full {
        row_plain(
            "Sampled CPU profiles",
            if pipeline_on {
                "*.nyx-cpu.json with verified source and profile digests"
            } else {
                "off (requires --mode full, cfg or taint)"
            },
        );
    }
    match performance {
        PerformanceMode::Off => {}
        _ if Severity::Low > scanner.min_severity => {
            row_plain("Performance checks", "none (LOW excluded by scanner)");
        }
        PerformanceMode::Auto => show_checks(
            "Performance checks",
            crate::advisory::automatic_rule_ids().collect(),
        ),
        PerformanceMode::Full if !pipeline_on => {
            row_plain(
                "Performance checks",
                "enabled AST checks and saved Cargo reports",
            );
            row_plain("Repeated work", "off (requires --mode full, cfg or taint)");
        }
        PerformanceMode::Full => {
            row_plain(
                "Performance checks",
                "all enabled source checks and saved Cargo reports",
            );
            for (lang, label) in [
                ("python", "Python repeated work"),
                ("rust", "Rust repeated work"),
                ("javascript", "JavaScript repeated work"),
                ("typescript", "TypeScript repeated work"),
                ("go", "Go repeated work"),
                ("java", "Java repeated work"),
                ("php", "PHP repeated work"),
                ("ruby", "Ruby repeated work"),
                ("c", "C repeated work (preview)"),
                ("cpp", "C++ repeated work (preview)"),
            ] {
                show_checks(
                    label,
                    crate::advisory::cfg_performance_rule_ids(lang).collect(),
                );
            }
        }
    }
    row_flag("API review", config.advisory.apis, "--apis");

    section("Engine toggles");
    row_flag(
        "Abstract interpretation",
        engine.abstract_interpretation,
        "--abstract-interp / NYX_ABSTRACT_INTERP",
    );
    row_flag(
        "Context sensitivity",
        engine.context_sensitive,
        "--context-sensitive / NYX_CONTEXT_SENSITIVE (k=1)",
    );
    row_flag(
        "Adaptive summaries",
        engine.adaptive_summaries,
        "--adaptive-summaries / NYX_ADAPTIVE_SUMMARIES",
    );
    row_flag(
        "Constraint solving",
        engine.constraint_solving,
        "--constraint-solving / NYX_CONSTRAINT",
    );
    // Backwards-taint label and value column kept exact-width-compatible
    // with the legacy format so external scripts grepping for
    // "Backwards taint:         on" continue to match.  The label slot is
    // 24 chars + 1 space → column 25, which lines up with that legacy
    // 9-space gap after "Backwards taint:" (16 chars).
    row_flag(
        "Backwards taint",
        engine.backwards_analysis,
        "--backwards-analysis / NYX_BACKWARDS",
    );
    row_value(
        "Environment reads",
        engine.env_sources.as_str().to_string(),
        "--env-sources / NYX_ENV_SOURCES (operator or attacker)",
    );

    section("Symbolic execution");
    row_flag("Symex", engine.symex.enabled, "--symex / NYX_SYMEX");
    row_flag(
        "Cross-file symex",
        engine.symex.cross_file,
        "--cross-file-symex / NYX_CROSS_FILE_SYMEX",
    );
    row_flag(
        "Interproc symex",
        engine.symex.interprocedural,
        "--symex-interproc / NYX_SYMEX_INTERPROC",
    );
    let smt_note = if smt_compiled {
        "--smt"
    } else {
        "--smt (this binary built without `smt` feature)"
    };
    row_flag("SMT (Z3)", engine.symex.smt && smt_compiled, smt_note);

    section("Limits");
    row_value(
        "Parse timeout",
        format!("{} ms", engine.parse_timeout_ms),
        "--parse-timeout-ms / NYX_PARSE_TIMEOUT_MS (0 disables)",
    );
    row_value(
        "Max taint origins",
        engine.max_origins.to_string(),
        "--max-origins / NYX_MAX_ORIGINS (per-lattice-value cap)",
    );
    row_value(
        "Max worklist iterations",
        engine.max_worklist_iterations.to_string(),
        "analysis.engine.max_worklist_iterations",
    );
    row_value(
        "Max points-to set",
        engine.max_pointsto.to_string(),
        "--max-pointsto / NYX_MAX_POINTSTO (per-variable heap cap)",
    );
    println!();
}
