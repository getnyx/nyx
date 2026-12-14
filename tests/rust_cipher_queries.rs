use nyx_scanner::ast::bench_run_ast_queries;
use nyx_scanner::utils::config::Config;
use std::path::Path;

#[test]
fn raw_aes_distinguishes_padded_text_from_other_block_streams() {
    let source = r#"
use aes::Aes128 as Aes;
fn encrypt(text: &str, key: &[u8]) {
    if let Ok(cipher) = Aes::new_from_slice(key) {
        let mut buffer = text.as_bytes().to_vec();
        let pad = 16 - buffer.len() % 16;
        buffer.resize(buffer.len() + pad, pad as u8);
        for block in buffer.chunks_exact_mut(16) {
            cipher.encrypt_block(block.try_into().expect("one AES block")); // finding
        }
    }
    des::Des::new_from_slice(key); // finding
    let cipher = aes::Aes256::new_from_slice(key).unwrap();
    let mut buffer = text.as_bytes().to_vec();
    let pad = 16 - buffer.len() % 16;
    buffer.resize(buffer.len() + pad, pad as u8);
    for block in buffer.chunks_exact_mut(16) {
        cipher.encrypt_block(generic_array::GenericArray::from_mut_slice(block)); // finding
    }
    let mut buffer = text.as_bytes().to_vec();
    let pad = 16 - buffer.len() % 16;
    buffer.resize(buffer.len() + pad, pad as u8);
    for block in buffer.chunks_exact_mut(16) {
        chain_block(block);
        cipher.encrypt_block(block.try_into().unwrap());
    }
    if let Ok(cipher) = custom::Aes::new_from_slice(key) {
        let mut buffer = text.as_bytes().to_vec();
        let pad = 16 - buffer.len() % 16;
        buffer.resize(buffer.len() + pad, pad as u8);
        for block in buffer.chunks_exact_mut(16) {
            cipher.encrypt_block(block.try_into().unwrap());
        }
    }
}
fn generate_keystream(counters: &mut [u8], key: &[u8]) {
    let cipher = Aes::new_from_slice(key).unwrap();
    for counter in counters.chunks_exact_mut(16) {
        cipher.encrypt_block(counter.try_into().unwrap());
    }
}
"#;
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| index + 1)
        .collect();
    let mut actual: Vec<_> = bench_run_ast_queries(
        source.as_bytes(),
        Path::new("crypto.rs"),
        &Config::default(),
    )
    .into_iter()
    .filter(|diag| diag.id == "rs.crypto.weak_cipher")
    .map(|diag| diag.line)
    .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}
