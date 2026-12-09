// Unsafe: tainted env value flows directly into actix-web's
// `HttpResponse::Found().header("Location", url)` builder.  Without an
// allowlist check, a tainted URL is the actix open-redirect vector.
use actix_web::HttpResponse;
use http::HeaderMap;

fn bounce(headers: &HeaderMap) -> HttpResponse {
    let next = headers.get("next").unwrap().to_str().map(str::to_string).unwrap_or_default();
    let resp = HttpResponse::Found().header("Location", next);
    resp.finish()
}
