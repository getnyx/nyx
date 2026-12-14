//! Closed, finite language experiment. Only the generated marker programs are inputs.
//! `--adaptive` enables adaptive summaries for extraction and all scan profiles.
//! `--smoke` retains all 37 callers in each language and samples eight helpers.
//! `--jobs N` partitions helpers among isolated processes.
use nyx_scanner::{
    ast::{build_cfg_for_file, extract_all_summaries_from_bytes},
    cli::EngineProfile,
    constraint::ConditionExpr,
    scan_no_index,
    ssa::{SsaBody, SsaOp, SsaValue, Terminator, lower_to_ssa_with_params},
    utils::{
        analysis_options::{self, AnalysisOptions},
        config::{AnalysisMode, CapName, Config, ConfigLabelRule, RuleKind},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::{Command, Stdio},
};

// (truth mask, number of tested selectors). The one-guard pair returns
// opposite inputs. The two-guard XOR and 0x7e distinguish repeated arguments.
// Keep both constants and each endpoint singleton at full depth as controls.
const SMOKE: &[(u8, usize)] = &[
    (0x00, 3),
    (0x01, 3),
    (0x0f, 1),
    (0x3c, 2),
    (0x7e, 3),
    (0x80, 3),
    (0xf0, 1),
    (0xff, 3),
];

fn config() -> Config {
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Taint;
    cfg.scanner.read_vcsignore = false;
    cfg.performance.worker_threads = Some(1);
    cfg.scanner.enable_state_analysis = false;
    cfg.scanner.enable_auth_analysis = false;
    for lang in ["python", "javascript"] {
        let rules = &mut cfg.analysis.languages.entry(lang.into()).or_default().rules;
        for (name, kind) in [("paint", RuleKind::Source), ("observe", RuleKind::Sink)] {
            rules.push(ConfigLabelRule {
                matchers: vec![name.into()],
                kind,
                cap: CapName::HtmlEscape,
                case_sensitive: true,
            });
        }
    }
    cfg
}

// One representative per distinct nonempty set of selector values expressible
// by constants and repeated independent Boolean inputs. The oracle expands
// source-level expressions, independently of the analyzer and its SSA.
fn contexts() -> BTreeMap<u8, [char; 3]> {
    let mut out = BTreeMap::new();
    let atoms = ['f', 't', 'p', 'q', 'r'];
    for a in atoms {
        for b in atoms {
            for c in atoms {
                let args = [a, b, c];
                let mut set = 0;
                for env in 0..8 {
                    let mut index = 0;
                    for arg in args {
                        index = 2 * index
                            + match arg {
                                'f' => 0,
                                't' => 1,
                                'p' => env & 1,
                                'q' => (env >> 1) & 1,
                                'r' => env >> 2,
                                _ => unreachable!(),
                            };
                    }
                    set |= 1 << index;
                }
                out.entry(set).or_insert(args);
            }
        }
    }
    assert_eq!(out.len(), 37);
    out
}

fn tree(py: bool, table: u8, guards: usize, depth: usize, index: usize) -> String {
    let pad = "    ".repeat(depth + 1);
    if depth == guards {
        let value = if table & (1 << index) != 0 { "x" } else { "y" };
        let end = if py { "" } else { ";" };
        return format!("{pad}return {value}{end}\n");
    }
    let flag = ["a", "b", "c"][depth];
    // Short trees ignore trailing selector bits, retaining the 8-bit oracle.
    let yes = tree(py, table, guards, depth + 1, index | (4 >> depth));
    let no = tree(py, table, guards, depth + 1, index);
    if py {
        format!("{pad}if {flag}:\n{yes}{pad}else:\n{no}")
    } else {
        format!("{pad}if ({flag}) {{\n{yes}{pad}}} else {{\n{no}{pad}}}\n")
    }
}

fn program(
    py: bool,
    table: u8,
    guards: usize,
    queries: &[(u8, [char; 3])],
) -> (String, Vec<usize>) {
    let mut code = String::from(if py {
        "def choose(a,b,c,x,y):\n"
    } else {
        "function choose(a,b,c,x,y) {\n"
    });
    code.push_str(&tree(py, table, guards, 0, 0));
    code.push_str(if py {
        "\ndef trial(p,q,r):\n    f = False\n    t = True\n    x = paint()\n    y = 'grey'\n"
    } else {
        "}\nfunction trial(p,q,r) {\n    const f = false;\n    const t = true;\n    const x = paint();\n    const y = 'grey';\n"
    });
    let (decl, end) = if py { ("", "") } else { ("const ", ";") };
    let mut lines = Vec::new();
    for (i, (_, [a, b, c])) in queries.iter().enumerate() {
        code.push_str(&format!(
            "    {decl}z{i} = choose({a},{b},{c},x,y){end}\n    observe(z{i}){end}\n"
        ));
        lines.push(code.lines().count());
    }
    for arg in ["x", "y"] {
        code.push_str(&format!("    observe({arg}){end}\n"));
        lines.push(code.lines().count());
    }
    if !py {
        code.push_str("}\n");
    }
    (code, lines)
}

fn operation(ssa: &SsaBody, v: SsaValue) -> &SsaOp {
    &ssa.blocks
        .iter()
        .flat_map(|b| &b.body)
        .find(|i| i.value == v)
        .unwrap()
        .op
}

// Caller half. Read constants and, optionally, equality of SSA operands.
// Repeated unknowns must agree when they denote the same SSA value.
fn requests(ssa: &SsaBody, equalities: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for inst in ssa.blocks.iter().flat_map(|b| &b.body) {
        let SsaOp::Call { callee, args, .. } = &inst.op else {
            continue;
        };
        if callee != "choose" {
            continue;
        }
        assert!(args[..5].iter().all(|arg| arg.len() == 1));
        assert!(matches!(operation(ssa,args[3][0]), SsaOp::Call {callee,..} if callee=="paint"));
        assert!(matches!(operation(ssa,args[4][0]), SsaOp::Const(Some(v)) if v=="'grey'"));
        let mut mask = 0;
        for index in 0..8 {
            let mut bindings = BTreeMap::new();
            let consistent = (0..3).all(|k| {
                let arg = args[k][0];
                let bit = index & (4 >> k) != 0;
                match operation(ssa, arg) {
                    SsaOp::Const(Some(v)) if v.eq_ignore_ascii_case("true") => bit,
                    SsaOp::Const(Some(v)) if v.eq_ignore_ascii_case("false") => !bit,
                    SsaOp::Param { .. } => {
                        !equalities || bindings.insert(arg.0, bit).is_none_or(|b| b == bit)
                    }
                    other => panic!("unexpected argument {other:?}"),
                }
            });
            if consistent {
                mask |= 1 << index;
            }
        }
        assert!(mask != 0);
        out.push(mask);
    }
    out
}

// Callee half. Explore only the requested part of the decision tree.
// Stop at the first marked return. Unsupported operations fail the experiment.
fn answer(ssa: &SsaBody, mask: u8) -> bool {
    let mut pending = vec![(ssa.entry, mask)];
    let mut fuel = ssa.blocks.len();
    while let Some((id, active)) = pending.pop() {
        assert!(fuel > 0, "expected a tree");
        fuel -= 1;
        match &ssa.block(id).terminator {
            Terminator::Branch {
                condition: Some(expr),
                true_blk,
                false_blk,
                ..
            } => {
                let ConditionExpr::BoolTest { var, negated } = expr.as_ref() else {
                    panic!("{expr:?}")
                };
                let SsaOp::Param { index } = operation(ssa, *var) else {
                    panic!("non-formal guard")
                };
                let mut yes = [0xf0, 0xcc, 0xaa][*index];
                if *negated {
                    yes = !yes;
                }
                for (child, subset) in [(*true_blk, active & yes), (*false_blk, active & !yes)] {
                    if subset != 0 {
                        pending.push((child, subset));
                    }
                }
            }
            Terminator::Return(Some(rv)) => {
                let SsaOp::Assign(values) = operation(ssa, *rv) else {
                    panic!("expected copy")
                };
                assert_eq!(values.len(), 1);
                match operation(ssa, values[0]) {
                    SsaOp::Param { index: 3 } => return true,
                    SsaOp::Param { index: 4 } => (),
                    other => panic!("unexpected return {other:?}"),
                }
            }
            other => panic!("unexpected terminator {other:?}"),
        }
    }
    false
}

fn predictions(dir: &Path, cfg: &Config, lines: &[usize], options: AnalysisOptions) -> u64 {
    analysis_options::reinstall(options);
    let hits: BTreeSet<_> = scan_no_index(dir, cfg)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| d.line)
        .collect();
    let n = lines.len() - 2;
    assert!(
        hits.contains(&lines[n]) && !hits.contains(&lines[n + 1]),
        "controls {lines:?} {hits:?}"
    );
    assert!(
        hits.iter().all(|i| lines.contains(i)),
        "unexpected hits {hits:?}"
    );
    pack(lines[..n].iter().map(|i| hits.contains(i)))
}

fn pack(bits: impl Iterator<Item = bool>) -> u64 {
    bits.enumerate()
        .fold(0, |v, (i, bit)| v | ((bit as u64) << i))
}

// Language, truth mask, both serialized summary pairs and the six answer rows.
type Trial = (String, u8, String, String, [u64; 6]);

fn parallel(jobs: usize, tables: &[(u8, usize)], mut emit: impl FnMut(Trial)) {
    // Drain every worker's stdout concurrently. Summary JSON can fill a pipe.
    let workers: Vec<_> = (0..jobs)
        .map(|index| {
            std::thread::spawn(move || {
                let output = Command::new(std::env::current_exe().unwrap())
                    .args(std::env::args_os().skip(1))
                    .arg("--worker")
                    .arg(index.to_string())
                    .stderr(Stdio::inherit())
                    .output()
                    .unwrap();
                assert!(output.status.success(), "worker {index} failed");
                String::from_utf8(output.stdout).unwrap()
            })
        })
        .collect();
    let mut rows = BTreeMap::new();
    for worker in workers {
        for line in worker.join().unwrap().lines() {
            let trial: Trial = serde_json::from_str(line).unwrap();
            assert!(rows.insert((trial.0.clone(), trial.1), trial).is_none());
        }
    }
    for ext in ["py", "js"] {
        for &(table, _) in tables {
            emit(rows.remove(&(ext.to_owned(), table)).unwrap());
        }
    }
    assert!(rows.is_empty());
}

fn main() {
    let mut adaptive_summaries = false;
    let mut smoke = false;
    let mut jobs = 1;
    let mut worker = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--adaptive" => adaptive_summaries = true,
            "--smoke" => smoke = true,
            "--jobs" => {
                let Some(n) = args
                    .next()
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|n| *n > 0)
                else {
                    eprintln!("--jobs requires a positive integer");
                    std::process::exit(2);
                };
                jobs = n;
            }
            "--worker" => worker = Some(args.next().unwrap().parse::<usize>().unwrap()),
            "-h" | "--help" => {
                println!("Usage: probe [--adaptive] [--smoke] [--jobs N]");
                println!("  --adaptive  Enable adaptive summaries during extraction and scans");
                println!("  --smoke     Test eight helpers per language with one to three guards");
                println!("  --jobs N    Use up to N worker processes (default 1)");
                return;
            }
            _ => {
                eprintln!("Unknown argument {arg}. Run probe --help for usage.");
                std::process::exit(2);
            }
        }
    }
    let options = AnalysisOptions {
        adaptive_summaries,
        ..Default::default()
    };
    let tables = if smoke {
        SMOKE.to_vec()
    } else {
        (0..=255u8).map(|table| (table, 3)).collect()
    };
    let jobs = jobs.min(tables.len());
    if let Some(index) = worker {
        let subset: Vec<_> = tables.into_iter().skip(index).step_by(jobs).collect();
        run(options, &subset, |trial| {
            println!("{}", serde_json::to_string(&trial).unwrap())
        });
        return;
    }
    println!(
        "language,table,raw_class,edge_sorted_class,fast,balanced,deep,constants,relational,oracle"
    );
    // Assign representatives only after restoring the serial table order.
    let mut raw = BTreeMap::new();
    let mut sorted = BTreeMap::new();
    let emit = |(ext, table, original, canonical, answers): Trial| {
        let id = *raw.entry((ext.clone(), original)).or_insert(table);
        let sorted_id = *sorted.entry((ext.clone(), canonical)).or_insert(table);
        let [fast, balanced, deep, constants, relational, oracle] = answers;
        println!(
            "{ext},{table},{id},{sorted_id},{fast},{balanced},{deep},{constants},{relational},{oracle}"
        );
    };
    if jobs == 1 {
        run(options, &tables, emit);
    } else {
        parallel(jobs, &tables, emit);
    }
}

fn run(options: AnalysisOptions, tables: &[(u8, usize)], mut emit: impl FnMut(Trial)) {
    let cfg = config();
    let queries: Vec<_> = contexts().into_iter().collect();
    let dir = tempfile::tempdir().unwrap();
    for ext in ["py", "js"] {
        let folder = dir.path().join(ext);
        fs::create_dir(&folder).unwrap();
        let path = folder.join(format!("chooser.{ext}"));
        // FuncSummary serializes file_path. Give the in-memory extraction the
        // same logical path in every process while scans use private files.
        let logical_path = path.strip_prefix(dir.path()).unwrap();
        for &(table, guards) in tables {
            let (code, lines) = program(ext == "py", table, guards, &queries);
            fs::write(&path, &code).unwrap();
            analysis_options::reinstall(EngineProfile::Balanced.apply(options));
            let (f, ss, ..) =
                extract_all_summaries_from_bytes(code.as_bytes(), logical_path, &cfg, None)
                    .unwrap();
            let coarse = f.iter().find(|s| s.name == "choose").unwrap();
            let summary = &ss.iter().find(|(k, _)| k.name == "choose").unwrap().1;
            let mut pair = serde_json::json!([coarse, summary]);
            let original = pair.to_string();
            if let Some(edges) = pair
                .pointer_mut("/1/points_to/edges")
                .and_then(|e| e.as_array_mut())
            {
                edges.sort_by_key(|e| e.to_string());
            }
            let canonical = pair.to_string();
            let (file, _) = build_cfg_for_file(&path, &cfg).unwrap().unwrap();
            let lower = |name: &str| {
                let b = file
                    .function_bodies()
                    .iter()
                    .find(|b| b.meta.name.as_deref() == Some(name))
                    .unwrap();
                lower_to_ssa_with_params(&b.graph, b.entry, Some(name), false, &b.meta.params)
                    .unwrap()
            };
            let caller = lower("trial");
            let callee = lower("choose");
            let predict = |equalities| {
                let req = requests(&caller, equalities);
                assert_eq!(req.len(), queries.len());
                pack(req.iter().map(|&mask| answer(&callee, mask)))
            };
            let constants = predict(false);
            let relational = predict(true);
            let oracle = pack(queries.iter().map(|(set, _)| set & table != 0));
            assert_eq!(relational, oracle, "{ext} table {table}");
            let [fast, balanced, deep] = [
                EngineProfile::Fast,
                EngineProfile::Balanced,
                EngineProfile::Deep,
            ]
            .map(|p| predictions(&folder, &cfg, &lines, p.apply(options)));
            emit((
                ext.to_owned(),
                table,
                original,
                canonical,
                [fast, balanced, deep, constants, relational, oracle],
            ));
        }
    }
}
