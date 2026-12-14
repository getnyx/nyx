//! Count structural opportunities only. No findings, no call resolution.
use nyx_scanner::{
    ast::build_cfg_for_file,
    constraint::ConditionExpr,
    ssa::{SsaOp, Terminator, lower_to_ssa_with_params},
    utils::Config,
};
use std::{collections::HashSet, fs, path::Path};

fn count(folder: &Path, extensions: &[&str], cfg: &Config, n: &mut [usize; 13]) {
    for item in fs::read_dir(folder).unwrap() {
        let item = item.unwrap();
        let path = item.path();
        let ty = item.file_type().unwrap();
        if ty.is_dir() {
            count(&path, extensions, cfg, n);
            continue;
        }
        if !ty.is_file()
            || !path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| extensions.contains(&e))
        {
            continue;
        }
        n[0] += 1;
        let Ok(Some((file, _))) = build_cfg_for_file(&path, cfg) else {
            n[1] += 1;
            continue;
        };
        for b in file.function_bodies() {
            let Some(name) = b.meta.name.as_deref() else {
                continue;
            };
            n[2] += 1;
            n[11] += usize::from(b.meta.params.len() > 8);
            n[12] = n[12].max(b.meta.params.len());
            let Ok(ssa) =
                lower_to_ssa_with_params(&b.graph, b.entry, Some(name), false, &b.meta.params)
            else {
                n[3] += 1;
                continue;
            };
            let mut formals = HashSet::new();
            for inst in &ssa.block(ssa.entry).body {
                if let SsaOp::Param { index } = inst.op
                    && b.meta
                        .params
                        .get(index)
                        .is_some_and(|s| Some(s) == inst.var_name.as_ref())
                {
                    formals.insert(inst.value);
                }
            }
            let mut tests = HashSet::new();
            let mut returns = 0;
            let mut branch = false;
            for bb in &ssa.blocks {
                match &bb.terminator {
                    Terminator::Branch { condition, .. } => {
                        branch = true;
                        if let Some(ConditionExpr::BoolTest { var, .. }) = condition.as_deref()
                            && formals.contains(var)
                        {
                            tests.insert(*var);
                        }
                    }
                    Terminator::Return(Some(_)) => returns += 1,
                    _ => (),
                }
                for inst in &bb.body {
                    if let SsaOp::Call { args, .. } = &inst.op {
                        let bare = b.graph[inst.cfg_node].call.arg_bare_names;
                        let mut values = HashSet::new();
                        let mut total = 0;
                        for (i, arg) in args.iter().enumerate().take(64) {
                            if bare & (1 << i) != 0 && arg.len() == 1 {
                                values.insert(arg[0]);
                                total += 1;
                            }
                        }
                        n[8] += 1;
                        n[9] += usize::from(total >= 2);
                        n[10] += usize::from(total > values.len());
                    }
                }
            }
            n[4] += usize::from(branch);
            n[5] += usize::from(!tests.is_empty());
            n[6] += usize::from(!tests.is_empty() && returns >= 2);
            n[7] += usize::from(tests.len() >= 3 && returns >= 8);
        }
    }
}

fn main() {
    let cfg = Config::default();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    println!(
        "root,files,skipped_files,named_bodies,failed_lowerings,branch,formal_bool_test,also_multi_return,three_tests_eight_returns,calls,two_bare,repeated,over_eight,max_arity"
    );
    for (folder, exts) in [
        ("src", &["rs"][..]),
        ("frontend/src", &["ts", "tsx", "js", "jsx"][..]),
        ("scripts", &["py"][..]),
    ] {
        let mut n = [0; 13];
        count(&repo.join(folder), exts, &cfg, &mut n);
        println!("{folder},{}", n.map(|i| i.to_string()).join(","));
    }
}
