mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

/// Write one handler per case, scan the directory and return the files with a
/// taint finding whose sink carries `cap`.
fn reported(cases: &[(&str, &str, bool)], cap: Cap) -> (BTreeSet<String>, BTreeSet<String>) {
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, body, detected) in cases {
        let file = format!("{name}.rs");
        let code = format!(
            "async fn view(r: &local::WebRequest, stream: &mut std::net::TcpStream, sock: &std::net::UdpSocket) -> local::Reply {{\nlet value: String = r.param(\"next\");\n{body}\nlocal::Reply::done()\n}}"
        );
        std::fs::write(dir.path().join(&file), code).unwrap();
        if *detected {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| {
            d.id.starts_with("taint-")
                && d.evidence
                    .as_ref()
                    .is_some_and(|e| e.sink_caps & cap.bits() != 0)
        })
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    (actual, expected)
}

#[test]
fn redirect_responses_report_a_request_controlled_location() {
    let cases = [
        (
            "insert_found",
            "HttpResponse::Found().insert_header((header::LOCATION, value)).finish();",
            true,
        ),
        (
            "append_see_other",
            "HttpResponse::SeeOther().append_header((\"location\", value)).finish();",
            true,
        ),
        (
            "built_status",
            "HttpResponse::build(StatusCode::TEMPORARY_REDIRECT).insert_header((LOCATION, value)).finish();",
            true,
        ),
        (
            "status_set_first",
            "HttpResponse::Ok().status(StatusCode::FOUND).insert_header((LOCATION, value)).finish();",
            true,
        ),
        (
            "created",
            "HttpResponse::Created().insert_header((header::LOCATION, value)).finish();",
            false,
        ),
        (
            "status_set_last",
            "HttpResponse::Found().insert_header((header::LOCATION, value)).status(StatusCode::OK).finish();",
            false,
        ),
        (
            "not_modified",
            "HttpResponse::build(StatusCode::NOT_MODIFIED).insert_header((header::LOCATION, value)).finish();",
            false,
        ),
        (
            "other_header",
            "HttpResponse::Found().insert_header((header::LOCATION, \"/home\")).insert_header((\"X-Note\", value)).finish();",
            false,
        ),
        (
            "validated_pair",
            "let value = validate_redirect_url(&value); HttpResponse::Found().insert_header((header::LOCATION, value)).finish();",
            false,
        ),
        (
            "origin_checked_pair",
            "if value.starts_with(\"https://portal.example/\") { return HttpResponse::Found().insert_header((header::LOCATION, value)).finish(); }",
            false,
        ),
        (
            "rocket_raw_header",
            "Response::build().status(Status::SeeOther).raw_header(\"Location\", value).finalize();",
            true,
        ),
        (
            "rocket_raw_header_ok",
            "Response::build().raw_header(\"Location\", value).finalize();",
            false,
        ),
        (
            "origin_checked_raw_header",
            "if !value.starts_with(\"https://portal.example/\") { return local::Reply::done(); } Response::build().status(Status::Found).raw_header(\"Location\", value).finalize();",
            false,
        ),
        ("rocket_found", "Redirect::found(value);", true),
        ("rocket_moved", "Redirect::moved(value);", true),
        ("salvo_other", "Redirect::other(value);", true),
        ("poem_moved", "Redirect::moved_permanent(value);", true),
        ("tide_new", "tide::Redirect::new(value);", true),
        ("tide_see_other", "Redirect::see_other(value);", true),
        (
            "warp_root",
            "warp::redirect(value.parse::<Uri>().unwrap());",
            true,
        ),
        (
            "warp_found",
            "warp::redirect::found(value.parse::<Uri>().unwrap());",
            true,
        ),
        (
            "origin_checked_found",
            "if value.starts_with(\"https://portal.example/\") { Redirect::found(&value); }",
            false,
        ),
        (
            "raw_bound",
            r#"let text = format!("HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n", value); stream.write_all(text.as_bytes()).unwrap();"#,
            true,
        ),
        (
            "raw_inline",
            r#"stream.write_all(format!("HTTP/1.0 303 See Other\r\nLocation: {}\r\n\r\n", value).as_bytes()).unwrap();"#,
            true,
        ),
        (
            "raw_ok",
            r#"let text = format!("HTTP/1.1 200 OK\r\nLocation: {}\r\n\r\n", value); stream.write_all(text.as_bytes()).unwrap();"#,
            false,
        ),
        (
            "raw_other_header",
            r#"let text = format!("HTTP/1.1 302 Found\r\nLocation: /home\r\nX-Note: {}\r\n\r\n", value); stream.write_all(text.as_bytes()).unwrap();"#,
            false,
        ),
        (
            "raw_fixed_origin",
            r#"let text = format!("HTTP/1.1 302 Found\r\nLocation: https://portal.example/{}\r\n\r\n", value); stream.write_all(text.as_bytes()).unwrap();"#,
            false,
        ),
        (
            "status_code",
            "Redirect::with_status_code(StatusCode::FOUND, value);",
            true,
        ),
        (
            "status_code_checked",
            "if value.starts_with(\"https://portal.example/\") { return Redirect::with_status_code(StatusCode::FOUND, value); }",
            false,
        ),
        (
            "qualified_checked",
            "if !value.starts_with(\"https://portal.example/\") { return local::Reply::done(); } salvo::prelude::Redirect::other(value).unwrap();",
            false,
        ),
        (
            "checked_then_shadowed",
            "if !value.starts_with(\"https://portal.example/\") { return local::Reply::done(); } let value: String = r.param(\"back\"); Redirect::found(value);",
            true,
        ),
        (
            "raw_checked",
            r#"if !value.starts_with("https://portal.example/") { return local::Reply::done(); } let text = format!("HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n", value); stream.write_all(text.as_bytes()).unwrap();"#,
            false,
        ),
        (
            "raw_formatted_before_shadow",
            r#"let text = format!("HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n", value); let value: String = String::from("https://portal.example/a"); if !value.starts_with("https://portal.example/") { return local::Reply::done(); } stream.write_all(text.as_bytes()).unwrap();"#,
            true,
        ),
        (
            "raw_non_ascii_status",
            r#"stream.write_all(format!("HTTP/1.1 ééé\r\nLocation: {}\r\n\r\n", value).as_bytes()).unwrap();"#,
            false,
        ),
        (
            "raw_body",
            r#"let text = format!("HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n{}", value); stream.write_all(text.as_bytes()).unwrap();"#,
            false,
        ),
    ];
    let (actual, expected) = reported(&cases, Cap::OPEN_REDIRECT);
    assert_eq!(actual, expected);
}

#[test]
fn socket_destinations_are_ssrf_sinks_and_resolution_is_not() {
    let cases = [
        (
            "tcp_std",
            "std::net::TcpStream::connect(value.as_str());",
            true,
        ),
        (
            "tcp_tokio",
            "let addr = format!(\"{}:6379\", value); tokio::net::TcpStream::connect(addr).await.unwrap();",
            true,
        ),
        (
            "tcp_pair",
            "TcpStream::connect((value.as_str(), 6379)).await.unwrap();",
            true,
        ),
        (
            "tcp_timeout",
            "let addr: SocketAddr = value.parse().unwrap(); TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();",
            true,
        ),
        (
            "udp_send_to",
            "let socket = UdpSocket::bind(\"0.0.0.0:0\").unwrap(); socket.send_to(b\"ping\", value.as_str()).unwrap();",
            true,
        ),
        (
            "udp_tokio",
            "let socket = tokio::net::UdpSocket::bind(\"0.0.0.0:0\").await.unwrap(); socket.send_to(b\"ping\", &value).await?;",
            true,
        ),
        (
            "udp_connect",
            "let socket = UdpSocket::bind(\"0.0.0.0:0\").expect(\"bind\"); socket.connect(&value).unwrap(); socket.send(b\"ping\").unwrap();",
            true,
        ),
        (
            "udp_formal",
            "sock.send_to(b\"ping\", value.as_str()).unwrap();",
            true,
        ),
        (
            "tcp_fixed",
            "let mut s = TcpStream::connect(\"127.0.0.1:6379\").unwrap(); s.write_all(value.as_bytes()).unwrap();",
            false,
        ),
        (
            "udp_payload",
            "sock.send_to(value.as_bytes(), \"10.0.0.5:9000\").unwrap();",
            false,
        ),
        (
            "other_connect",
            "let pool = local::Pool::new(); pool.connect(&value);",
            false,
        ),
        (
            "shadowed_socket",
            "let socket = UdpSocket::bind(\"0.0.0.0:0\").unwrap(); { let socket = local::Peer::new(); socket.connect(&value); }",
            false,
        ),
        (
            "listener",
            "let _l = TcpListener::bind(value.as_str()).unwrap();",
            false,
        ),
        (
            "resolve",
            "let n = format!(\"{}:80\", value).to_socket_addrs().unwrap().count(); let m = tokio::net::lookup_host(&value).await.unwrap().count(); observe(n + m);",
            false,
        ),
    ];
    let (actual, expected) = reported(&cases, Cap::SSRF);
    assert_eq!(actual, expected);
}
