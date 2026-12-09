// Safe: tainted value routed through `validate_redirect_url` allowlist
// before being passed to `Redirect::to`.
use axum::response::Redirect;
use http::HeaderMap;

fn validate_redirect_url(raw: &str) -> String {
    if raw.starts_with('/') {
        raw.to_string()
    } else {
        "/".to_string()
    }
}

fn bounce(headers: &HeaderMap) -> Redirect {
    let next = headers.get("next").unwrap().to_str().map(str::to_string).unwrap_or_default();
    let safe = validate_redirect_url(&next);
    Redirect::to(&safe)
}
