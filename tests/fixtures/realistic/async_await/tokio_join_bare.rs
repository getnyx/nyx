// Phase 12 deferred-fix fixture (Rust combinator, bare macro form).
// `use tokio::join;` brings the macro into scope; the call site then uses
// the bare `join!(...)` shape.  `cfg::push_node` rewrites the bare macro
// callee text to `tokio::join` when the file imports the matching macro,
// so `is_promise_combinator("rust", "tokio::join")` recognises the
// resulting SSA Call op and unions argument taint into the tuple value.
use tokio::join;

pub async fn run(headers: &http::HeaderMap) {
    let url_a = headers.get("url-a").unwrap().to_str().map(str::to_string).unwrap_or_default();
    let url_b = headers.get("url-b").unwrap().to_str().map(str::to_string).unwrap_or_default();
    let results = join!(url_a, url_b);
    reqwest::get(results.0).await.ok();
}
