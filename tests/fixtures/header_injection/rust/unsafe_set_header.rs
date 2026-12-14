// Unsafe: tainted env value flows into `response.headers_mut().insert`.
// HEADER_INJECTION fires on the value argument.
use http::HeaderMap;

fn handler(response: &mut http::Response<(, headers: &HeaderMap)>) {
    let lang = headers.get("lang").unwrap().to_str().map(str::to_string).unwrap_or_default();
    let value = http::HeaderValue::from_str(&lang).unwrap();
    response.headers_mut().insert("X-Lang", value);
}
