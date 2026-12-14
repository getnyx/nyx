// Safe: tainted value flows into a non-Location header.  The actix
// builder gate only activates on `"Location"` so `"Content-Type"` headers
// stay clean.
use actix_web::HttpResponse;
use http::HeaderMap;

fn render(headers: &HeaderMap) -> HttpResponse {
    let next = headers.get("next").unwrap().to_str().map(str::to_string).unwrap_or_default();
    HttpResponse::Ok().header("Content-Type", next).finish()
}
