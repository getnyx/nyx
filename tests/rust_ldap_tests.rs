mod common;

use std::collections::BTreeSet;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn rust_ldap_search_tracks_filters_on_verified_receivers() {
    let inputs = [
        (
            "sync_search",
            r#"let mut ldap = ldap3::LdapConn::new(url).unwrap(); let _ = ldap.search("dc=example", ldap3::Scope::Subtree, &input, ["cn"]);"#,
            true,
        ),
        (
            "async_search",
            r#"use ldap3::LdapConnAsync as Connection; if let Ok((_, mut client)) = Connection::new(url).await { let _ = client.search("dc=example", ldap3::Scope::Subtree, &input, ["cn"]).await; }"#,
            true,
        ),
        (
            "declared_handle",
            r#"let _ = ldap3::Ldap::search(client, "dc=example", ldap3::Scope::Subtree, &input, ["cn"]).await;"#,
            true,
        ),
        (
            "streaming",
            r#"let _ = client.streaming_search_with(adapters, "dc=example", ldap3::Scope::Subtree, &input, ["cn"]).await;"#,
            true,
        ),
        (
            "escaped_filter",
            r#"use ldap3::ldap_escape as escape_filter; let escaped = escape_filter(&input).into_owned(); let filter = format!("(uid={escaped})"); let _ = client.search("dc=example", ldap3::Scope::Subtree, &filter, ["cn"]).await;"#,
            false,
        ),
        (
            "escaped_positional_assertion",
            r#"let escaped = ldap3::ldap_escape(&input); let _ = client.search("dc=example", ldap3::Scope::Subtree, &format!("(uid={})", escaped), ["cn"]).await;"#,
            false,
        ),
        (
            "escaped_filter_attribute",
            r#"let escaped = ldap3::ldap_escape(&input).into_owned(); let filter = format!("({escaped}=active)"); let _ = client.search("dc=example", ldap3::Scope::Subtree, &filter, ["cn"]).await;"#,
            true,
        ),
        (
            "escaped_whole_filter",
            r#"let filter = ldap3::ldap_escape(&input); let _ = client.search("dc=example", ldap3::Scope::Subtree, &filter, ["cn"]).await;"#,
            true,
        ),
        (
            "fixed_filter",
            r#"let _ = client.search("dc=example", ldap3::Scope::Subtree, "(objectClass=person)", [input]).await;"#,
            false,
        ),
        (
            "non_ldap_search",
            r#"let client = local::Lookup::new(); let _ = client.search("dc=example", Scope::Subtree, &input, ["cn"]);"#,
            false,
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, body, detected) in inputs {
        let file = format!("{name}.rs");
        let code = format!(
            "async fn view(request: &local::WebRequest, client: &mut ldap3::Ldap, url: &str) -> local::Reply {{\nlet input = request.param(\"query\");\n{body}\nlocal::Reply::done()\n}}"
        );
        std::fs::write(dir.path().join(&file), code).unwrap();
        if detected {
            expected.insert(file);
        }
    }
    let actual: BTreeSet<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|diagnostic| diagnostic.id.starts_with("taint-ldap-injection"))
        .map(|diagnostic| {
            std::path::Path::new(&diagnostic.path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(actual, expected);
}
