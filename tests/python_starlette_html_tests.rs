use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};

#[test]
fn fastapi_and_starlette_html_responses_check_only_their_content() {
    let source = r#"
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse as Page, PlainTextResponse
import starlette.responses as responses
from html import escape as encode

app = FastAPI()

@app.get('/positional')
def positional(request: Request):
    name = request.query_params.get('name', '')
    return Page(f'Hello {name}')  # response-content flow

@app.get('/keyword')
def keyword(request: Request):
    return responses.HTMLResponse(content=request.query_params.get('name', ''))  # response-content flow

@app.get('/headers-only')
def headers_only(request: Request):
    page = 'Hello'.upper()
    return Page(content=page, headers={'X-Name': request.query_params.get('name', '')})

@app.get('/escaped')
def escaped(request: Request):
    name = request.query_params.get('name', '')
    return Page(content=f'Hello {encode(name)}')

@app.get('/plain')
def plain(request: Request):
    return Page(request.query_params.get('name', ''), media_type='text/plain')

@app.get('/plain-header')
def plain_header(request: Request):
    return Page(request.query_params.get('name', ''), headers={'CONTENT-TYPE': 'text/plain; charset=utf-8'})

@app.get('/html-header')
def html_header(request: Request):
    name = request.query_params.get('name', '')
    return Page(name, media_type='text/plain', headers={'Content-Type': 'text/html'})  # response-content flow

@app.get('/plain-response')
def plain_response(request: Request):
    return PlainTextResponse(request.query_params.get('name', ''))

def shadowed(request, responses):
    return responses.HTMLResponse(request.query_params.get('name', ''))

def unrelated(request):
    from other_library import HTMLResponse
    return HTMLResponse(request.query_params.get('name', ''))
"#;

    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join("views.py"), source).unwrap();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    let diagnostics = nyx_scanner::scan_no_index(workspace.path(), &config).unwrap();
    let mut actual: Vec<_> = diagnostics
        .iter()
        .filter(|diag| {
            diag.evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .map(|diag| diag.line)
        .collect();
    actual.sort_unstable();
    actual.dedup();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            line.ends_with("# response-content flow")
                .then_some(index + 1)
        })
        .collect();
    assert_eq!(actual, expected, "{diagnostics:#?}");
}
