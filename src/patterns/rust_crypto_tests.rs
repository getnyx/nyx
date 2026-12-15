use super::*;
use tree_sitter::{Parser, Query, QueryCursor, StreamingIterator};

fn findings(pattern: Pattern, source: &str, confirms: fn(Node<'_>, &[u8]) -> bool) -> Vec<usize> {
    let lang = tree_sitter_rust::LANGUAGE.into();
    let mut parser = Parser::new();
    parser.set_language(&lang).unwrap();
    let tree = parser.parse(source, None).unwrap();
    let root = tree.root_node();
    assert!(!root.has_error(), "{source}");
    let query = Query::new(&lang, pattern.query).unwrap();
    let capture = query.capture_index_for_name("vuln").unwrap();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, root, source.as_bytes());
    let mut lines = Vec::new();
    while let Some(matched) = matches.next() {
        let call = matched
            .captures
            .iter()
            .find(|c| c.index == capture)
            .unwrap()
            .node;
        if confirms(call, source.as_bytes()) {
            lines.push(call.start_position().row + 1);
        }
    }
    lines.sort_unstable();
    lines.dedup();
    lines
}

#[test]
fn weak_random_tracks_the_rng_and_its_consuming_context() {
    let source = r#"
use fastrand as fast;
use rand::rngs::StdRng as Seeded;
fn mint() {
    let random_bytes = fast::u128(..).to_le_bytes();
    let reset_token = hex::encode(random_bytes);
    let rng = fastrand::Rng::new();
    let session_id = rng.u64(..);
    let mut nonce = [0u8; 16];
    fast::fill(&mut nonce);
    let mut rng = Seeded::seed_from_u64(42);
    let api_key = rng.random::<u128>();
    let delay = rng.random_range(0..500);
    let session_token = rand::random::<u128>();
    let secure = Seeded::from_os_rng();
    let refresh_token = secure.random::<u128>();
    let _ = fast::u64(..);
}
fn rotate_token() -> u64 { fast::u64(..) }
mod nested {
    mod fastrand { pub fn u64(_: std::ops::RangeFull) -> u64 { 42 } }
    fn mint() { let token = fastrand::u64(..); }
}
"#;
    assert_eq!(
        findings(WEAK_RANDOM, source, uses_weak_random),
        [5, 8, 10, 12, 19]
    );
}

#[test]
fn value_bindings_shadow_imported_free_functions() {
    let source = r#"
use fastrand::u64;
fn mint() {
    let nonce = u64(..);
    {
        let mut u64 = |_| 0u64;
        u64 = |_| 1u64;
        let session_token = u64(..);
    }
    let (u64, _) = (|_| 2u64, ());
    let session_token = u64(..);
    let nested = || { let csrf_token = u64(..); };
}
"#;
    assert_eq!(findings(WEAK_RANDOM, source, uses_weak_random), [4]);
}

#[test]
fn condition_bindings_shadow_imports_only_where_they_are_visible() {
    let source = r#"
use fastrand::u64;
fn mint(callback: Option<fn(std::ops::RangeFull) -> u64>) {
    if let Some(u64) = {
        let nonce = u64(..); // finding
        callback
    } {
        let session_token = u64(..);
    } else {
        let session_token = u64(..); // finding
    }
    while let Some(u64) = callback {
        let reset_token = u64(..);
        break;
    }
    if let Some(u64) = callback && {
        let api_key = u64(..);
        api_key > 0
    } {
        let csrf_token = u64(..);
    }
}
"#;
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| index + 1)
        .collect();
    assert_eq!(findings(WEAK_RANDOM, source, uses_weak_random), expected);
}

#[test]
fn random_generator_assignment_and_shadowing_reset_the_proof() {
    let source = r#"
use rand::rngs::StdRng;
fn mint() {
    let mut rng = StdRng::seed_from_u64(42);
    rng = StdRng::from_os_rng();
    let token = rng.random::<u128>();
    let rng = fastrand::Rng::new();
    {
        let rng = StdRng::from_os_rng();
        let token = rng.random::<u128>();
    }
    let ticket = rng.u128(..);
    let ticket = String::new();
    let token = ticket;
}
"#;
    assert!(findings(WEAK_RANDOM, source, uses_weak_random).is_empty());
}

#[test]
fn clone_from_replaces_the_previous_rng_state() {
    let source = r#"
use rand::{RngExt, SeedableRng, rngs::StdRng};
fn mint() {
    let mut replaced = StdRng::seed_from_u64(42);
    replaced.clone_from(&StdRng::from_os_rng());
    let token = replaced.random::<u128>();
    let mut weak = StdRng::seed_from_u64(42);
    let _snapshot = weak.clone();
    replaced.clone_from(&weak);
    let session_token = weak.random::<u128>();
}
"#;
    assert_eq!(findings(WEAK_RANDOM, source, uses_weak_random), [10]);
}

#[test]
fn legacy_ciphers_use_the_resolved_algorithm() {
    let source = r#"
use cbc::Encryptor as Cbc;
use des::TdesEde3 as Ede;
fn encrypt(key: &[u8], iv: &[u8]) {
    Cbc::<Ede>::new_from_slices(key, iv);
    cbc::Encryptor::<blowfish::Blowfish>::new_from_slices(key, iv);
    des::Des::new_from_slice(key);
    ecb::Encryptor::<aes::Aes256>::new_from_slice(key);
    Cbc::<aes::Aes256>::new_from_slices(key, iv);
    aes_gcm::Aes256Gcm::new_from_slice(key);
}
mod nested {
    mod des { pub struct Des; }
    fn bind(key: &[u8]) { des::Des::new_from_slice(key); }
}
"#;
    assert_eq!(
        findings(WEAK_CIPHER, source, uses_weak_cipher),
        [5, 6, 7, 8]
    );
}
