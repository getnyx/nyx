// Unsafe: tainted env value flows directly into `Redirect::to`, the axum
// open-redirect entry point.
use axum::response::Redirect;
use http::HeaderMap;

fn bounce(headers: &HeaderMap) -> Redirect {
    let next = headers.get("next").unwrap().to_str().map(str::to_string).unwrap_or_default();
    Redirect::to(&next)
}
