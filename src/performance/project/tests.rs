use super::*;
use crate::{
    ast::extract_all_summaries_from_bytes,
    callgraph::{analyse, build_call_graph},
    summary::merge_summaries,
    utils::config::PerformanceMode,
};

#[cfg(unix)]
#[test]
fn cache_distinguishes_paths_with_identical_lossy_text() {
    use std::os::unix::ffi::OsStrExt;
    let hash = |name: &[u8]| {
        let mut fingerprint = blake3::Hasher::new();
        hash_path(
            &mut fingerprint,
            Path::new(std::ffi::OsStr::from_bytes(name)),
        );
        fingerprint.finalize()
    };
    assert_ne!(hash(b"\xff.py"), hash(b"\xfe.py"));
}

#[test]
fn project_cache_rejects_stale_or_incomplete_snapshots_before_lookup() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("shop");
    std::fs::create_dir(&root).unwrap();
    let caller = root.join("shop.py");
    let helper = root.join("index.py");
    let mut files = vec![caller.clone(), helper.clone()];
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    let helper_source = "def known(keys: list[int], x: int):\n    return x in keys\n";
    let source = "from index import known
def check(rows: list[int], keys: list[int]):
    for row in rows:
        known(keys, row)
";
    std::fs::write(&caller, source).unwrap();
    std::fs::write(&helper, helper_source).unwrap();
    let mut hashes = HashMap::new();
    let mut all = Vec::new();
    for path in &files {
        let bytes = std::fs::read(path).unwrap();
        hashes.insert(path.clone(), blake3::hash(&bytes));
        all.extend(
            extract_all_summaries_from_bytes(&bytes, path, &cfg, Some(&root))
                .unwrap()
                .0,
        );
    }
    let pool = Indexer::init(&home.path().join("nyx.db")).unwrap();
    let index = Indexer::from_pool("test", &pool).unwrap();
    let run = |summaries: Vec<FuncSummary>,
               files: &[PathBuf],
               hashes: &HashMap<PathBuf, blake3::Hash>| {
        let gs = merge_summaries(summaries, root.to_str());
        let graph = build_call_graph(&gs, &[]);
        let analysis = analyse(&graph);
        review_project(
            ProjectScan {
                root: &root,
                files,
                summaries: &gs,
                graph: &graph,
                analysis: &analysis,
                file_hash: &|p| hashes.get(p).copied(),
            },
            &cfg,
            Some(&index),
            &mut [],
        )
        .unwrap()
    };
    let first = run(all.clone(), &files, &hashes);
    assert_eq!(first.len(), 1);
    // A second INSERT would fail. Prove reuse even when insertion order
    // changes (e.g. parallel pass 1), rather than only comparing outputs.
    pool.get()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER no_rewrite BEFORE INSERT ON project_analysis
        WHEN NEW.analyzer = 'performance' BEGIN SELECT RAISE(FAIL, 'unexpected cache miss'); END;",
        )
        .unwrap();
    all.reverse();
    files.reverse();
    assert_eq!(run(all.clone(), &files, &hashes).len(), 1);
    assert!(run(all.clone(), &files, &HashMap::new()).is_empty());
    let mut incomplete = all.clone();
    for s in &mut incomplete {
        if s.name == "known" {
            std::sync::Arc::make_mut(s.performance.as_mut().unwrap()).incomplete = true;
        }
    }
    assert!(run(incomplete, &files, &hashes).is_empty());
    let edited = helper_source.replace("x in keys", "x is keys");
    assert_eq!(edited.len(), helper_source.len());
    std::fs::write(&helper, &edited).unwrap();
    assert!(run(all.clone(), &files, &hashes).is_empty());
    // A refreshed files row with a stale summary must also be rejected.
    hashes.insert(helper.clone(), blake3::hash(edited.as_bytes()));
    assert!(run(all.clone(), &files, &hashes).is_empty());
    std::fs::remove_file(&helper).unwrap();
    assert!(run(all, &files, &hashes).is_empty());
}

#[test]
fn a_file_pass_one_could_not_analyze_vetoes_only_the_names_in_its_text() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("shop");
    std::fs::create_dir(&root).unwrap();
    let caller = root.join("shop.py");
    let helper = root.join("index.py");
    let broken = root.join("broken.py");
    let mut cfg = Config::default();
    cfg.advisory.performance = PerformanceMode::Full;
    std::fs::write(
        &caller,
        "from index import known
def check(rows: list[int], keys: list[int]):
    for row in rows:
        known(keys, row)
",
    )
    .unwrap();
    std::fs::write(
        &helper,
        "def known(keys: list[int], x: int):\n    return x in keys\n",
    )
    .unwrap();
    let mut hashes = HashMap::new();
    let mut all = Vec::new();
    for path in [&caller, &helper] {
        let bytes = std::fs::read(path).unwrap();
        hashes.insert(path.clone(), blake3::hash(&bytes));
        all.extend(
            extract_all_summaries_from_bytes(&bytes, path, &cfg, Some(&root))
                .unwrap()
                .0,
        );
    }
    let gs = merge_summaries(all, root.to_str());
    let graph = build_call_graph(&gs, &[]);
    let analysis = analyse(&graph);
    let shadow = root.join("index").join("__init__.py");
    let files = [caller, helper, broken.clone(), shadow];
    let run = |files: &[PathBuf]| {
        review_project(
            ProjectScan {
                root: &root,
                files,
                summaries: &gs,
                graph: &graph,
                analysis: &analysis,
                file_hash: &|p| hashes.get(p).copied(),
            },
            &cfg,
            None,
            &mut [],
        )
        .unwrap()
        .len()
    };
    // Unreadable: outside the scan.
    assert_eq!(run(&files[..3]), 1);
    // The name inside a longer word is another name.
    std::fs::write(&broken, "def unknown(): pass\n").unwrap();
    assert_eq!(run(&files[..3]), 1);
    // PHP names ignore case, so every language is matched that way.
    std::fs::write(&broken, "\u{feff}KNOWN = lambda keys, x: 1\n").unwrap();
    assert_eq!(run(&files[..3]), 0);
    // Escapes and full-width letters spell the same name.
    for name in [
        "\u{ff4b}\u{ff4e}\u{ff4f}\u{ff57}\u{ff4e}",
        "\\u006bnown",
        "kn\\u{000000006f}wn",
    ] {
        std::fs::write(&broken, format!("def {name}(keys, x): pass\n")).unwrap();
        assert_eq!(run(&files[..3]), 0, "{name}");
    }
    // A second file for the imported module leaves the import ambiguous.
    std::fs::remove_file(&broken).unwrap();
    assert_eq!(run(&files), 0);
}
