// Unsafe: tainted env value flows into actix-web's
// `HttpResponse::Found().header("Location", url)` builder, then chained
// `.finish()` returns the response in one expression. The chained
// `.finish()` is the outer call; without chained inner-gate rebinding
// the outer `.finish()` swallows classification and the inner `.header`
// open-redirect gate never fires.
use actix_web::HttpResponse;
use http::HeaderMap;

fn bounce(headers: &HeaderMap) -> HttpResponse {
    let next = headers.get("next").unwrap().to_str().map(str::to_string).unwrap_or_default();
    HttpResponse::Found().header("Location", next).finish()
}
