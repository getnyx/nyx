use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, utils::config::Config};

const RULE: &str = "rs.config.insecure_cookie_secure";

fn assert_cookie_lines(code: &str) {
    let mut reported: Vec<_> = bench_run_ast_queries(
        code.as_bytes(),
        Path::new("src/routes.rs"),
        &Config::default(),
    )
    .into_iter()
    .filter(|finding| finding.id == RULE)
    .map(|finding| finding.line)
    .collect();
    reported.sort_unstable();
    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("// insecure").then_some(index + 1))
        .collect();
    assert_eq!(reported, expected);
}

#[test]
fn actix_response_cookie_flags() {
    assert_cookie_lines(
        r#"
use actix_web::{HttpResponse as Response, cookie::{Cookie, SameSite}};

fn plain(value: String) {
    let cookie = Cookie::build("session", value).same_site(SameSite::Lax).finish();
    Response::Ok().cookie(cookie).finish(); // insecure
}

fn configured(value: String, secure: bool) {
    Response::Ok().cookie(Cookie::build("session", value.clone()).secure(secure).finish()).finish();
    Response::Ok().cookie(Cookie::build("session", value.clone()).same_site(SameSite::None).finish()).finish();
    Response::Ok().cookie(Cookie::build("session", value.clone()).same_site(SameSite::None).secure(false).finish()).finish(); // insecure
    Response::Ok().cookie(Cookie::build("session", value).secure(true).finish()).finish();
    Response::Ok().cookie(Cookie::new("session", "")).finish();
}

fn mutable(value: String) {
    let mut cookie = Cookie::new("session", value);
    cookie.set_secure(true);
    Response::Ok().cookie(cookie).finish();
}

fn unrelated(req: actix_web::HttpRequest, value: String) {
    let unused = Cookie::new("session", value);
    req.cookie("session");
}

mod local {
    struct Response;
    fn plain() {
        Response::Ok().cookie(actix_web::cookie::Cookie::new("session", "value"));
    }
}
"#,
    );
}

#[test]
fn recognizes_set_cookie_response_headers() {
    assert_cookie_lines(
        r##"
use axum::{http::header::SET_COOKIE as COOKIE, response::AppendHeaders as Headers};
use cookie::Cookie;

fn actix(value: &str) {
    actix_web::HttpResponse::Ok().insert_header(("set-cookie", "session=token; Path=/")).finish(); // insecure
    actix_web::HttpResponse::Ok().append_header(("set-cookie", "session=token; sEcUrE")).finish();
    actix_web::HttpResponse::Ok().insert_header(("content-type", "session=token")).finish();
    actix_web::HttpResponse::Ok().append_header(("set-cookie", r#"session=token; Max-Age=0"#)).finish();
    actix_web::HttpResponse::Ok().append_header(("set-cookie", "session=token; \u{0053}ecure")).finish();
}

fn axum(value: String, attrs: &str) {
    let cookie = Cookie::build(("session", value)).build();
    Headers([(COOKIE, cookie.to_string())]); // insecure
    Headers([(COOKIE, format!("session={}; Path=/", cookie.value()))]); // insecure
    Headers([(COOKIE, format!("session={}; Secure; Path=/", cookie.value()))]);
    Headers([(COOKIE, format!("session={}; {attrs}", cookie.value()))]);
    Headers([(COOKIE, Cookie::build(("session", "token")).secure(false).partitioned(true).to_string())]);
}

fn mutated_cookie(value: String) {
    let cookie = &mut Cookie::new("session", value);
    cookie.set_secure(true);
    Headers([(COOKIE, cookie.to_string())]);
}

fn local_macro() {
    macro_rules! format { ($ignored:expr) => { "session=token; Secure" }; }
    Headers([(COOKIE, format!("session=token"))]);
}
"##,
    );
}
