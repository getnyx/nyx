//! Rust authentication results that decide nothing: hand-rolled JWT claims
//! read without a signature check (`rs.authn.jwt_unverified`) and
//! verification or permission checks whose result is discarded or whose
//! failing branch has no effect (`rs.authn.unenforced_verification`,
//! `rs.auth.unenforced_permission_check`).
//!
//! Each fixture marks the lines a rule must report with a trailing
//! `// <rule id>` comment; every other line must stay silent.

mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

const RULES: &[&str] = &[
    "rs.authn.jwt_unverified",
    "rs.authn.unenforced_verification",
    "rs.auth.unenforced_permission_check",
];

fn assert_marked(fixtures: &[(&str, &str)]) {
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, code) in fixtures {
        std::fs::write(dir.path().join(format!("{name}.rs")), code).unwrap();
        for (index, line) in code.lines().enumerate() {
            for rule in RULES {
                if line.ends_with(&format!("// {rule}")) {
                    expected.insert((name.to_string(), index + 1, rule.to_string()));
                }
            }
        }
    }
    let actual: BTreeSet<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| RULES.contains(&d.id.as_str()))
        .map(|d| {
            #[cfg(feature = "dynamic")]
            assert!(matches!(
                nyx_scanner::dynamic::spec::HarnessSpec::from_finding(&d),
                Err(nyx_scanner::evidence::UnsupportedReason::SpecDerivationFailed)
            ));
            let stem = std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            (stem, d.line, d.id)
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn payload_claims_of_an_unchecked_token_are_reported() {
    assert_marked(&[
        (
            "split_in_handler",
            r#"
fn decode_segment(segment: &str) -> String { segment.to_string() }
fn role_of(claims: &str) -> String { claims.to_string() }
pub fn profile(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if parts.len() != 3 {
        return super::desk::DeskResponse::refuse("malformed");
    }
    let claims = decode_segment(parts[1]); // rs.authn.jwt_unverified
    if role_of(&claims) == "editor" {
        return super::desk::DeskResponse::done("editor view");
    }
    super::desk::DeskResponse::done("reader view")
}
"#,
        ),
        (
            "claims_helper",
            r#"
fn payload_text(segment: &str) -> String { segment.to_string() }
fn claims_from(token: &str) -> String {
    let pieces: Vec<&str> = token.split('.').collect();
    if pieces.len() < 3 {
        return String::new();
    }
    payload_text(pieces[1])
}
pub fn inbox(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let bearer = req.header("Authorization");
    let subject = claims_from(&bearer); // rs.authn.jwt_unverified
    if subject.is_empty() {
        return super::desk::DeskResponse::refuse("no subject");
    }
    super::desk::DeskResponse::done(&subject)
}
"#,
        ),
        (
            "iterator_segments",
            r#"
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

pub async fn settings(headers: HeaderMap) -> impl IntoResponse {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let mut segments = token.split('.');
    let _header = segments.next();
    let payload = segments.next().unwrap_or_default();
    let _signature = segments.next();
    let bytes = URL_SAFE_NO_PAD.decode(payload).unwrap_or_default(); // rs.authn.jwt_unverified
    let claims: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    if claims["scope"] == "settings" {
        return "settings".into_response();
    }
    "nothing".into_response()
}
"#,
        ),
        (
            "decoded_then_matched",
            r#"
fn decode_segment(segment: &str) -> Result<String, String> { Ok(segment.to_string()) }
pub fn profile(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    let claims = match decode_segment(parts[1]) { // rs.authn.jwt_unverified
        Ok(c) => c,
        Err(_) => return super::desk::DeskResponse::refuse("malformed"),
    };
    match claims.as_str() {
        "editor" => super::desk::DeskResponse::done("editor view"),
        _ => super::desk::DeskResponse::done("reader view"),
    }
}
"#,
        ),
        (
            "claim_presence_decides",
            r#"
fn decode_segment(segment: &str) -> Option<String> { Some(segment.to_string()) }
pub fn profile(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if let Some(_) = decode_segment(parts[1]) { // rs.authn.jwt_unverified
        return super::desk::DeskResponse::done("editor view");
    }
    super::desk::DeskResponse::done("reader view")
}
"#,
        ),
        (
            "claims_used_in_nested_else",
            r#"
fn decode_segment(segment: &str) -> Result<String, String> { Ok(segment.to_string()) }
pub fn profile(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    match decode_segment(parts[1]) { // rs.authn.jwt_unverified
        Ok(claims) => {
            if parts.len() != 3 {
                super::desk::DeskResponse::refuse("malformed")
            } else if claims == "editor" {
                super::desk::DeskResponse::done("editor view")
            } else {
                super::desk::DeskResponse::done("reader view")
            }
        }
        Err(_) => super::desk::DeskResponse::refuse("malformed"),
    }
}
"#,
        ),
        (
            "disabled_validation",
            r#"
use jsonwebtoken::{decode, DecodingKey, Validation};
fn decode_segment(segment: &str) -> String { segment.to_string() }
pub fn report(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let mut validation = Validation::default();
    validation.insecure_disable_signature_validation();
    let _parsed = decode::<serde_json::Value>(&token, &DecodingKey::from_secret(b""), &validation);
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    let owner = decode_segment(parts[1]); // rs.authn.jwt_unverified
    super::desk::DeskResponse::done(&owner)
}
"#,
        ),
    ]);
}

#[test]
fn checked_or_unrelated_dotted_values_stay_silent() {
    assert_marked(&[
        (
            "signature_checked",
            r#"
fn decode_segment(segment: &str) -> String { segment.to_string() }
fn mac_matches(key: &str, signed: &str, mac: &str) -> bool { key.len() + signed.len() == mac.len() }
pub fn profile(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if parts.len() != 3 {
        return super::desk::DeskResponse::refuse("malformed");
    }
    let signed = format!("{}.{}", parts[0], parts[1]);
    if !mac_matches("desk-key", &signed, parts[2]) {
        return super::desk::DeskResponse::refuse("bad signature");
    }
    let claims = decode_segment(parts[1]);
    super::desk::DeskResponse::done(&claims)
}
"#,
        ),
        (
            "helper_checks_signature",
            r#"
fn payload_text(segment: &str) -> String { segment.to_string() }
fn signature_ok(signed: &str, sig: &str) -> bool { signed.len() == sig.len() }
fn checked_claims(token: &str) -> Option<String> {
    let pieces: Vec<&str> = token.split('.').collect();
    if pieces.len() != 3 || !signature_ok(&format!("{}.{}", pieces[0], pieces[1]), pieces[2]) {
        return None;
    }
    Some(payload_text(pieces[1]))
}
pub fn inbox(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let bearer = req.header("Authorization");
    match checked_claims(&bearer) {
        Some(subject) => super::desk::DeskResponse::done(&subject),
        None => super::desk::DeskResponse::refuse("rejected"),
    }
}
"#,
        ),
        (
            "token_checked_elsewhere",
            r#"
fn decode_segment(segment: &str) -> String { segment.to_string() }
pub fn profile(req: &super::desk::DeskRequest) -> Result<super::desk::DeskResponse, String> {
    let token = req.header("Authorization");
    super::keys::check_token(&token)?;
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    let subject = decode_segment(parts[1]);
    Ok(super::desk::DeskResponse::done(&subject))
}
"#,
        ),
        (
            "two_part_api_key",
            r#"
fn decode_segment(segment: &str) -> String { segment.to_string() }
pub fn key_owner(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let key = req.header("X-Api-Key");
    let parts: Vec<&str> = key.split('.').collect();
    if parts.len() != 2 {
        return super::desk::DeskResponse::refuse("malformed key");
    }
    let secret = decode_segment(parts[1]);
    super::desk::DeskResponse::done(&secret)
}
"#,
        ),
        (
            "version_header",
            r#"
fn minor_number(segment: &str) -> u32 { segment.len() as u32 }
pub fn features(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let version = req.header("X-Client-Version");
    let parts: Vec<&str> = version.splitn(3, '.').collect();
    if minor_number(parts[1]) > 4 {
        return super::desk::DeskResponse::done("new layout");
    }
    super::desk::DeskResponse::done("old layout")
}
"#,
        ),
        (
            "claims_only_logged",
            r#"
fn decode_segment(segment: &str) -> String { segment.to_string() }
pub fn ping(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    let claims = decode_segment(parts[1]);
    tracing::debug!("token claims {}", claims);
    super::desk::DeskResponse::done("pong")
}
"#,
        ),
        (
            "decode_outcome_only",
            r#"
fn decode_segment(segment: &str) -> Result<String, String> { Ok(segment.to_string()) }
pub fn ping(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if let Ok(claims) = decode_segment(parts[1]) {
        tracing::debug!("claims of {} bytes", claims.len());
    }
    if decode_segment(parts[1]).is_err() {
        return super::desk::DeskResponse::refuse("malformed");
    }
    super::desk::DeskResponse::done("pong")
}
"#,
        ),
        (
            "signature_split_off_in_helper",
            r#"
fn decode_segment(segment: &str) -> String { segment.to_string() }
fn mac_matches(signed: &str, mac: &str) -> bool { signed.len() == mac.len() }
fn signed_ok(token: &str) -> bool {
    match token.rsplit_once('.') {
        Some((signed, mac)) => mac_matches(signed, mac),
        None => false,
    }
}
pub fn profile(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    if !signed_ok(&token) {
        return super::desk::DeskResponse::refuse("bad signature");
    }
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    let claims = decode_segment(parts[1]);
    if claims == "editor" {
        return super::desk::DeskResponse::done("editor view");
    }
    super::desk::DeskResponse::done("reader view")
}
"#,
        ),
        (
            "client_side_expiry",
            r#"
fn decode_segment(segment: &str) -> String { segment.to_string() }
fn expires_soon(token: &str) -> bool {
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    decode_segment(parts[1]).contains("\"exp\":0")
}
fn main() {
    let token = std::env::var("DESK_TOKEN").unwrap_or_default();
    if expires_soon(&token) {
        println!("refresh the session");
    }
}
"#,
        ),
        (
            "library_decode_checks_first",
            r#"
use jsonwebtoken::{decode, DecodingKey, Validation};
fn decode_segment(segment: &str) -> String { segment.to_string() }
pub fn report(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.header("Authorization");
    let checked = decode::<serde_json::Value>(&token, &DecodingKey::from_secret(b"desk"), &Validation::default());
    if checked.is_err() {
        return super::desk::DeskResponse::refuse("rejected");
    }
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    let owner = decode_segment(parts[1]);
    super::desk::DeskResponse::done(&owner)
}
"#,
        ),
    ]);
}

#[test]
fn discarded_or_ignored_checks_are_reported() {
    assert_marked(&[
        (
            "discarded_password",
            r#"
fn verify_password(given: &str, stored: &str) -> bool { given == stored }
fn stored_hash(user: &str) -> String { user.to_string() }
pub fn login(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.param("user");
    let given = req.param("password");
    let _ = verify_password(&given, &stored_hash(&user)); // rs.authn.unenforced_verification
    super::desk::DeskResponse::done("signed in")
}
"#,
        ),
        (
            "bcrypt_question_mark",
            r#"
use bcrypt::verify;
pub fn sign_in(name: &str, given: &str, stored: &str) -> Result<String, bcrypt::BcryptError> {
    verify(given, stored)?; // rs.authn.unenforced_verification
    Ok(format!("session for {name}"))
}
"#,
        ),
        (
            "unread_permission",
            r#"
fn check_permission(user: &str, doc: &str) -> bool { user == doc }
fn load(doc: &str) -> String { doc.to_string() }
pub fn document(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let doc = req.param("doc");
    let user = req.header("X-User");
    let permitted = check_permission(&user, &doc); // rs.auth.unenforced_permission_check
    super::desk::DeskResponse::done(&load(&doc))
}
"#,
        ),
        (
            "constant_check_then_proceed",
            r#"
const MASTER_HASH: &str = "$2b$12$mastermastermastermastermastermastermastermastermast";
pub fn sign_in(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let given = req.param("password");
    let _ = bcrypt::verify(&given, MASTER_HASH); // rs.authn.unenforced_verification
    super::desk::DeskResponse::done("signed in")
}
"#,
        ),
        (
            "answer_in_ok",
            r#"
fn check_permission(user: &str, doc: &str) -> Result<bool, String> {
    if doc.is_empty() {
        return Err("no document".to_string());
    }
    Ok(user == doc)
}
pub fn document(user: &str, doc: &str) -> Result<String, String> {
    check_permission(user, doc)?; // rs.auth.unenforced_permission_check
    Ok(doc.to_string())
}
"#,
        ),
        (
            "logged_denial",
            r#"
fn is_admin(user: &str) -> bool { user == "root" }
fn note_denial(user: &str) {
    tracing::warn!("denied {}", user);
}
fn purge(scope: &str) -> String { scope.to_string() }
pub fn purge_all(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.header("X-User");
    if !is_admin(&user) { // rs.auth.unenforced_permission_check
        note_denial(&user);
    }
    super::desk::DeskResponse::done(&purge("all"))
}
"#,
        ),
    ]);
}

#[test]
fn enforced_or_effectful_checks_stay_silent() {
    assert_marked(&[
        (
            "denied_early",
            r#"
fn is_admin(user: &str) -> bool { user == "root" }
pub fn purge_all(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.header("X-User");
    if !is_admin(&user) {
        return super::desk::DeskResponse::refuse("admins only");
    }
    super::desk::DeskResponse::done("purged")
}
"#,
        ),
        (
            "row_scope",
            r#"
fn is_admin(user: &str) -> bool { user == "root" }
pub fn list_posts(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.header("X-User");
    let mut query = super::store::posts();
    if !is_admin(&user) {
        query = query.owned_by(&user);
    }
    super::desk::DeskResponse::done(&query.render())
}
"#,
        ),
        (
            "result_tested",
            r#"
fn verify_password(given: &str, stored: &str) -> bool { given == stored }
pub fn login(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let given = req.param("password");
    let matched = verify_password(&given, "stored");
    if !matched {
        return super::desk::DeskResponse::refuse("wrong password");
    }
    super::desk::DeskResponse::done("signed in")
}
"#,
        ),
        (
            "underscore_result_enforced",
            r#"
fn check_permission(scope: &str) -> bool { scope == "public" }
pub fn page(scope: &str) -> Option<&'static str> {
    let _permitted = check_permission(scope);
    if !_permitted {
        return None;
    }
    Some("page")
}
"#,
        ),
        (
            "checked_again_later",
            r#"
fn has_role(user: &str, role: &str) -> bool { user == role }
pub fn panel(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.header("X-User");
    if !has_role(&user, "staff") {
        tracing::info!("plain user {}", user);
    }
    let view = if has_role(&user, "staff") { "staff panel" } else { "user panel" };
    super::desk::DeskResponse::done(view)
}
"#,
        ),
        (
            "unknown_branch_effect",
            r#"
fn is_admin(user: &str) -> bool { user == "root" }
pub fn purge_all(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.header("X-User");
    if !is_admin(&user) {
        super::audit::lock_account(&user);
    }
    super::desk::DeskResponse::done("purged")
}
"#,
        ),
        (
            "unit_result_propagated",
            r#"
fn check_permission(user: &str, doc: &str) -> Result<(), String> {
    if user == doc { Ok(()) } else { Err("denied".to_string()) }
}
pub fn document(user: &str, doc: &str) -> Result<String, String> {
    check_permission(user, doc)?;
    Ok(doc.to_string())
}
"#,
        ),
        (
            "local_verifier_module",
            r#"
mod bcrypt {
    pub fn verify(scope: &str) -> Result<(), &'static str> {
        if scope == "public" { Ok(()) } else { Err("restricted") }
    }
}
pub fn page(scope: &str) -> Result<&'static str, &'static str> {
    bcrypt::verify(scope)?;
    Ok("page")
}
"#,
        ),
        (
            "local_verifier_import",
            r#"
mod checks {
    pub fn verify(scope: &str) -> Result<(), &'static str> {
        if scope == "public" { Ok(()) } else { Err("restricted") }
    }
}
pub fn page(scope: &str) -> Result<&'static str, &'static str> {
    use crate::checks as bcrypt;
    bcrypt::verify(scope)?;
    Ok("page")
}
"#,
        ),
        (
            "macro_declares_local_verifier",
            r#"
macro_rules! local_checks {
    () => {
        mod bcrypt {
            pub fn verify(scope: &str) -> Result<(), &'static str> {
                if scope == "public" { Ok(()) } else { Err("restricted") }
            }
        }
    };
}
pub fn page(scope: &str) -> Result<&'static str, &'static str> {
    local_checks!();
    bcrypt::verify(scope)?;
    Ok("page")
}
"#,
        ),
        (
            "denial_macro",
            r#"
macro_rules! warn {
    ($reason:literal) => { return super::desk::DeskResponse::refuse($reason) };
}
fn check_permission(user: &str) -> bool { user == "staff" }
pub fn panel(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.header("X-User");
    if !check_permission(&user) {
        warn!("restricted");
    }
    super::desk::DeskResponse::done("staff panel")
}
"#,
        ),
        (
            "plain_bool_discarded",
            r#"
fn is_valid(value: &str) -> bool { !value.is_empty() }
pub fn store(value: &str) -> String {
    let _ = is_valid(value);
    value.to_string()
}
"#,
        ),
        (
            "expiry_polarity",
            r#"
fn is_token_expired(token: &str) -> bool { token.is_empty() }
pub fn touch(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let token = req.cookie("sid");
    if !is_token_expired(&token) {
        tracing::debug!("token still fresh");
    }
    super::desk::DeskResponse::done("touched")
}
"#,
        ),
        (
            "timing_decoy",
            r#"
const DECOY_HASH: &str = "$2b$12$decoydecoydecoydecoydecoydecoydecoydecoydecoydecoyde";
pub fn sign_in(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let given = req.param("password");
    let Some(stored) = super::store::hash_of(&req.param("user")) else {
        let _ = bcrypt::verify(&given, DECOY_HASH);
        return super::desk::DeskResponse::refuse("wrong user or password");
    };
    match bcrypt::verify(&given, &stored) {
        Ok(true) => super::desk::DeskResponse::done("signed in"),
        _ => super::desk::DeskResponse::refuse("wrong user or password"),
    }
}
"#,
        ),
        (
            "denial_is_the_error",
            r#"
fn check_permission(user: &str, doc: &str) -> Result<bool, String> {
    if user != doc {
        return Err("denied".to_string());
    }
    Ok(true)
}
pub fn document(user: &str, doc: &str) -> Result<String, String> {
    check_permission(user, doc)?;
    Ok(doc.to_string())
}
"#,
        ),
        (
            "shape_and_capability_tests",
            r#"
fn can_cache(path: &str) -> bool { !path.contains('?') }
fn is_jwt(value: &str) -> bool { value.matches('.').count() == 2 }
fn is_password_strong(value: &str) -> bool { value.len() >= 12 }
pub fn page(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let path = req.param("path");
    let client = req.header("X-Client");
    let chosen = req.param("password");
    if !can_cache(&path) {
        tracing::debug!("not cacheable");
    }
    if !is_jwt(&client) {
        tracing::debug!("opaque client value");
    }
    if !is_password_strong(&chosen) {
        tracing::info!("weak password");
    }
    super::desk::DeskResponse::done("page")
}
"#,
        ),
        (
            "check_in_unit_check",
            r#"
fn verify_password(given: &str, stored: &str) -> bool { given == stored }
#[test]
fn password_helper_runs() {
    let _ = verify_password("a", "b");
    assert!(true);
}
"#,
        ),
    ]);
}

#[test]
fn cargo_packages_with_modeled_aliases_keep_their_own_behavior() {
    assert_cargo_checks_enforced(
        "site-policy",
        "site-log",
        r#"
[dependencies]
bcrypt = { package = "site-policy", path = "policy" }
tracing = { package = "site-log", path = "log" }
"#,
    );
}

#[test]
fn cargo_packages_with_source_overrides_keep_their_own_behavior() {
    for manifest in [
        r#"
[dependencies]
bcrypt = { path = "policy" }
tracing = { workspace = true }

[workspace.dependencies]
tracing = { path = "log" }
"#,
        r#"
[dependencies]
bcrypt = "0.1.0"
tracing = "0.1.0"

[patch.crates-io]
local-policy = { package = "bcrypt", path = "policy" }
tracing = { path = "log" }
"#,
        r#"
[dependencies]
bcrypt = "0.1.0"
tracing = "0.1.0"

[replace]
"bcrypt:0.1.0" = { path = "policy" }
"tracing:0.1.0" = { path = "log" }
"#,
    ] {
        assert_cargo_checks_enforced("bcrypt", "tracing", manifest);
    }
}

fn assert_cargo_checks_enforced(policy: &str, logging: &str, dependencies: &str) {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        format!(
            r#"
[package]
name = "site"
version = "0.1.0"
edition = "2024"
{dependencies}
"#
        ),
    )
    .unwrap();
    for (folder, name, code) in [
        (
            "policy",
            policy,
            r#"
pub fn verify(scope: &str) -> Result<(), &'static str> {
    if scope == "public" { Ok(()) } else { Err("restricted") }
}
"#,
        ),
        (
            "log",
            logging,
            r#"
#[macro_export]
macro_rules! warn {
    ($message:literal) => { return super::desk::DeskResponse::refuse($message) };
}
"#,
        ),
    ] {
        let child = dir.path().join(folder);
        std::fs::create_dir_all(child.join("src")).unwrap();
        std::fs::write(
            child.join("Cargo.toml"),
            format!("[package]\nname = {name:?}\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        std::fs::write(child.join("src/lib.rs"), code).unwrap();
    }
    std::fs::write(
        src.join("lib.rs"),
        r#"
pub fn page(scope: &str) -> Result<&'static str, &'static str> {
    bcrypt::verify(scope)?;
    Ok("page")
}
mod desk {
    pub struct DeskRequest(pub String);
    impl DeskRequest {
        pub fn header(&self, _: &str) -> String { self.0.clone() }
    }
    pub struct DeskResponse(pub u16, pub &'static str);
    impl DeskResponse {
        pub fn done(body: &'static str) -> Self { Self(200, body) }
        pub fn refuse(body: &'static str) -> Self { Self(403, body) }
    }
}
mod routes;
"#,
    )
    .unwrap();
    std::fs::write(
        src.join("routes.rs"),
        r#"
fn check_permission(user: &str) -> bool { user == "staff" }
pub fn panel(req: &super::desk::DeskRequest) -> super::desk::DeskResponse {
    let user = req.header("X-User");
    if !check_permission(&user) {
        tracing::warn!("restricted");
    }
    super::desk::DeskResponse::done("staff panel")
}
"#,
    )
    .unwrap();
    for unresolved_include in [false, true] {
        if unresolved_include {
            std::fs::write(
                src.join("generated.rs"),
                r#"include!(concat!(env!("OUT_DIR"), "/generated.rs"));"#,
            )
            .unwrap();
        }
        for root in [
            dir.path().to_owned(),
            src.clone(),
            src.join("lib.rs"),
            src.join("routes.rs"),
        ] {
            let diagnostics = scan_fixture_dir(&root, AnalysisMode::Full);
            assert!(
                diagnostics
                    .iter()
                    .all(|diag| !RULES.contains(&diag.id.as_str())),
                "scan root: {root:?}, unresolved include: {unresolved_include}\n{diagnostics:#?}"
            );
        }
    }
}
