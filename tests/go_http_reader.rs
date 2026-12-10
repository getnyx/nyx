mod common;

use common::test_config;
use nyx_scanner::{scan_no_index, utils::config::AnalysisMode};
use std::collections::BTreeSet;

#[test]
fn http_reader_body_origins() {
    let source = r#"package inbox
import ("io"; "encoding/json"; "net/http"; "strings")

type envelope struct { Body io.Reader }
type localClient struct{}
func (*localClient) Do(*http.Request) (*envelope, error) { return nil, nil }

func response(r *http.Response) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func outbound(client *http.Client, incoming *http.Request) {
    r, _ := client.Do(incoming)
    if r == nil { return }
    defer r.Body.Close()
    data, _ := io.ReadAll(io.LimitReader(r.Body, 80))
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func outboundFactory(incoming *http.Request) {
    r, _ := transport().Do(incoming)
    data, _ := io.ReadAll(io.LimitReader(r.Body, 80))
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func independent(r *http.Response, incoming *http.Request) {
    data, _ := io.ReadAll(io.MultiReader(r.Body,
        incoming.Body))
    var fields map[string]any
    json.Unmarshal(data, &fields) // mixed
}
func inbound(r *http.Request) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func overwritten(r *http.Response, req *http.Request) {
    r.Body = req.Body
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func escaped(r *http.Response, req *http.Request) {
    alias := r
    alias.Body = req.Body
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func nested(r *http.Response, req *http.Request) {
    { r := req
      data, _ := io.ReadAll(r.Body)
      var fields map[string]any
      json.Unmarshal(data, &fields) // report
    }
}
func mixedOutput(r *http.Response, req *http.Request) {
    data, _ := io.ReadAll(io.MultiReader(r.Body, strings.NewReader(req.FormValue("entry"))))
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func lookalike(c *localClient, incoming *http.Request) {
    r, _ := c.Do(incoming)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func shadowFactory(incoming *http.Request) {
    transport := func() *localClient { return &localClient{} }
    r, _ := transport().Do(incoming)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func literal() {
    data, _ := io.ReadAll(io.LimitReader(strings.NewReader("{}"), 80))
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("read.go"), source).unwrap();
    std::fs::write(
        dir.path().join("transport.go"),
        r#"package inbox
import web "net/http"
func transport() *web.Client { return web.DefaultClient }
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("consumer.go"),
        r#"package inbox
import ("io"; "encoding/json"; web "net/http")
func aliased(r *web.Response) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("other.go"),
        r#"package inbox
import ("io"; "encoding/json"; http "example.test/http")
func foreign(r *http.Response) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
"#,
    )
    .unwrap();

    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &config).unwrap();
    let flows: Vec<_> = findings
        .iter()
        .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
        .collect();
    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("// report") || l.ends_with("// mixed"))
        .map(|(i, _)| i + 1)
        .collect();
    let reported: BTreeSet<_> = flows
        .iter()
        .filter(|f| f.path.ends_with("read.go"))
        .map(|f| f.line)
        .collect();
    assert_eq!(reported, expected);
    assert!(!flows.iter().any(|f| f.path.ends_with("consumer.go")));
    assert!(flows.iter().any(|f| f.path.ends_with("other.go")));
    let mixed = source
        .lines()
        .position(|l| l.ends_with("// mixed"))
        .unwrap()
        + 1;
    let reader = source
        .lines()
        .position(|l| l.contains("incoming.Body"))
        .unwrap()
        + 1;
    let reference = source.lines().nth(reader - 1).unwrap();
    let expected_col = reference.find("incoming.Body").unwrap() + 1;
    for finding in flows
        .iter()
        .filter(|f| f.path.ends_with("read.go") && f.line == mixed)
    {
        let origin = finding.evidence.as_ref().unwrap().source.as_ref().unwrap();
        assert_eq!(
            (origin.line as usize, origin.col as usize),
            (reader, expected_col)
        );
        assert_eq!(origin.snippet.as_deref(), Some("incoming.Body"));
    }
}

#[test]
fn aliased_and_repeated_reader_operands_keep_their_own_origin() {
    let code = r#"package records
import ("io"; web "net/http"; "encoding/json")
func read(r *web.Response, incoming *web.Request) {
    read, _ := io.ReadAll(io.MultiReader(r.Body,
        r.Body,
        incoming.Body))
    var output map[string]any
    json.Unmarshal(read, &output) // inbound
}
func outbound(r *web.Response) {
    read, _ := io.ReadAll(io.MultiReader(r.Body, r.Body))
    var output map[string]any
    json.Unmarshal(read, &output)
}
func possibleAlias(r, other *web.Response, incoming *web.Request) {
    other.Body = incoming.Body
    read, _ := io.ReadAll(r.Body)
    var output map[string]any
    json.Unmarshal(read, &output) // mutated
}
func forward(r *web.Response, q *web.Request) { possibleAlias(r,r,q) }
func mixedClient(c *web.Client, remote, input *web.Request) {
    r, _ := c.Do(remote)
    read, _ := io.ReadAll(io.MultiReader(r.Body,
        input.Body))
    var output map[string]any
    json.Unmarshal(read, &output)
}
func decode(r *web.Response) {
    read, _ := io.ReadAll(r.Body)
    var output map[string]any
    json.Unmarshal(read, &output)
}
func assemble(q *web.Request) { decode(&web.Response{Body:q.Body}) }
func retained(r *web.Response, q *web.Request) {
    stream := q.Body
    read, _ := io.ReadAll(io.MultiReader(r.Body, stream))
    var output map[string]any
    json.Unmarshal(read, &output)
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("main.go"), code).unwrap();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &config).unwrap();
    let mut origins = Vec::new();
    for finding in findings
        .iter()
        .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
    {
        let origin = finding.evidence.as_ref().unwrap().source.as_ref().unwrap();
        if finding.line == 34 {
            let sink = finding.evidence.as_ref().unwrap().sink.as_ref().unwrap();
            let line = code.lines().nth(33).unwrap();
            assert_eq!(sink.col as usize, line.find("decode(").unwrap() + 1);
        }
        origins.push((
            finding.line,
            origin.line,
            origin.col,
            origin.snippet.as_deref(),
        ));
    }
    origins.sort_unstable();
    assert_eq!(
        origins,
        [
            (8, 6, 9, Some("incoming.Body")),
            (19, 17, 27, Some("r.Body")),
            (27, 25, 9, Some("input.Body")),
            (34, 34, 59, Some("q.Body")),
            (39, 36, 15, Some("q.Body"))
        ]
    );
}

#[test]
fn echoed_request_body_keeps_its_origin_only_where_the_response_is_html() {
    let code = r#"package relay
import ("io"; "net/http")
func Text(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/plain")
    data, err := io.ReadAll(r.Body)
    if err != nil { return }
    w.Write(data)
}
func Page(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/html")
    data, err := io.ReadAll(r.Body)
    if err != nil { return }
    w.Write(data) // inbound
}
func Merge(w http.ResponseWriter, r *http.Request) {
    resp, err := http.Get("https://upstream.example/part")
    if err != nil { return }
    defer resp.Body.Close()
    data, _ := io.ReadAll(io.MultiReader(resp.Body, r.Body))
    w.Header().Set("Content-Type", "text/plain")
    w.Write(data)
}
func Combined(w http.ResponseWriter, r *http.Request) {
    resp, err := http.Get("https://upstream.example/part")
    if err != nil { return }
    defer resp.Body.Close()
    data, _ := io.ReadAll(io.MultiReader(resp.Body, r.Body))
    w.Header().Set("Content-Type", "text/html")
    w.Write(data) // mixed
}
func Upstream(w http.ResponseWriter, r *http.Request) {
    resp, err := http.Get("https://upstream.example/part")
    if err != nil { return }
    defer resp.Body.Close()
    data, _ := io.ReadAll(resp.Body)
    w.Header().Set("Content-Type", "text/html")
    w.Write(data)
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("relay.go"), code).unwrap();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &config).unwrap();
    let mut origins = Vec::new();
    for finding in findings.iter().filter(|f| {
        (f.id.starts_with("taint-unsanitised-flow") || f.id == "cfg-unguarded-sink")
            && f.evidence.as_ref().is_some_and(|e| e.sink_caps & 2 != 0)
    }) {
        let evidence = finding.evidence.as_ref().unwrap();
        let origin = evidence.source.as_ref().map(|s| (s.line, s.col));
        origins.push((finding.line, origin, evidence.source_kind));
    }
    origins.sort_unstable_by_key(|o| format!("{o:?}"));
    origins.dedup();
    let line = |marker: &str| code.lines().position(|l| l.ends_with(marker)).unwrap() + 1;
    let column =
        |line: usize| code.lines().nth(line - 1).unwrap().rfind("r.Body").unwrap() as u32 + 1;
    let (inbound, mixed) = (line("// inbound"), line("// mixed"));
    let user = Some(nyx_scanner::labels::SourceKind::UserInput);
    let mut expected = vec![
        (
            inbound,
            Some((inbound as u32 - 2, column(inbound - 2))),
            user,
        ),
        (mixed, Some((mixed as u32 - 2, column(mixed - 2))), user),
    ];
    expected.sort_unstable_by_key(|o| format!("{o:?}"));
    let taint: Vec<_> = origins.iter().filter(|o| o.1.is_some()).cloned().collect();
    assert_eq!(taint, expected);
    assert!(origins.iter().all(|o| o.0 == inbound || o.0 == mixed));
}

#[test]
fn package_helper_and_literal_client_responses_are_not_request_bodies() {
    let source = r#"package inbox
import ("io"; "encoding/json"; "net/http")

type envelope struct { Body io.Reader }
type fake struct{}
func (fake) Get(string) (*envelope, error) { return nil, nil }

func packageGet(u string) {
    r, err := http.Get(u)
    if err != nil { return }
    defer r.Body.Close()
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func packagePost(u string) {
    r, _ := http.Post(u, "text/plain", nil)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func defaultClient(q *http.Request) {
    r, _ := http.DefaultClient.Do(q)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func literalClient(q *http.Request) {
    c := &http.Client{Timeout: 0}
    r, _ := c.Do(q)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func valueClient(u string) {
    var c = http.Client{}
    r, _ := c.Get(u)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func lookalikeLiteral(u string) {
    c := &fake{}
    r, _ := c.Get(u)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func shadowedPackage(u string) {
    http := fake{}
    r, _ := http.Get(u)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func inbound(r *http.Request) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("fetch.go"), source).unwrap();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let reported: BTreeSet<_> = scan_no_index(dir.path(), &config)
        .unwrap()
        .iter()
        .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
        .map(|f| f.line)
        .collect();
    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("// report"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(reported, expected);
}
