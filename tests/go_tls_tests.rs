//! Go TLS configuration rules (`go.transport.insecure_skip_verify` and
//! `go.transport.weak_tls_version`).
//!
//! A line that must be reported ends with `// want:` and the rules it
//! reports (`skip`, `version`); every other line must stay silent.

use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, utils::config::Config};

const SKIP_VERIFY: &str = "go.transport.insecure_skip_verify";
const WEAK_VERSION: &str = "go.transport.weak_tls_version";

fn reported(path: &str, rule: &str, code: &str) -> Vec<usize> {
    let mut lines: Vec<_> =
        bench_run_ast_queries(code.as_bytes(), Path::new(path), &Config::default())
            .into_iter()
            .filter(|finding| finding.id == rule)
            .map(|finding| finding.line)
            .collect();
    lines.sort_unstable();
    lines
}

fn expected(code: &str, marker: &str) -> Vec<usize> {
    code.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, want) = line.split_once("// want:")?;
            want.split_whitespace()
                .any(|w| w == marker)
                .then_some(index + 1)
        })
        .collect()
}

fn assert_tls_lines(code: &str) {
    let path = "internal/client/transport.go";
    assert_eq!(
        reported(path, SKIP_VERIFY, code),
        expected(code, "skip"),
        "{SKIP_VERIFY}"
    );
    assert_eq!(
        reported(path, WEAK_VERSION, code),
        expected(code, "version"),
        "{WEAK_VERSION}"
    );
}

#[test]
fn config_literals_reaching_a_client_or_server() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net"
	"net/http"

	"google.golang.org/grpc/credentials"
)

const legacyFloor = tls.VersionTLS11

func Legacy() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10}, // want: version
	}}
}

func Capped() *http.Server {
	return &http.Server{TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS11, // want: version
	}}
}

func Numeric(addr string) (net.Listener, error) {
	return tls.Listen("tcp", addr, &tls.Config{MinVersion: 0x0302}) // want: version
}

func Named() credentials.TransportCredentials {
	cfg := &tls.Config{MinVersion: legacyFloor} // want: version
	return credentials.NewTLS(cfg)
}

func Converted(addr string) (*tls.Conn, error) {
	return tls.Dial("tcp", addr, &tls.Config{MinVersion: uint16(tls.VersionSSL30)}) // want: version
}

func Modern(addr string) (*tls.Conn, error) {
	_, _ = tls.Dial("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12})
	_, _ = tls.Dial("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
	return tls.Dial("tcp", addr, &tls.Config{MinVersion: 0})
}

func Skip() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // want: skip
}

func Verified() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}
}
"#,
    );
}

#[test]
fn constants_through_local_struct_literals() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net/http"
)

type options struct {
	SkipVerify bool
	MinTLS     uint16
	BaseURL    string
}

const insecure = true

func Pinned() *http.Client {
	opts := options{SkipVerify: true, MinTLS: tls.VersionTLS10, BaseURL: "https://backend.internal"}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: opts.SkipVerify, // want: skip
		MinVersion:         opts.MinTLS,     // want: version
	}}}
}

func Named() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}} // want: skip
}

func Modern() *http.Transport {
	opts := options{MinTLS: tls.VersionTLS12, BaseURL: "https://backend.internal"}
	return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: opts.MinTLS}}
}

func Rewritten(override bool) *http.Transport {
	opts := options{SkipVerify: true}
	opts.SkipVerify = override
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.SkipVerify}}
}
"#,
    );
}

#[test]
fn operator_choices_stay_silent() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"flag"
	"net/http"
	"os"
)

var insecureFlag = flag.Bool("insecure", false, "skip certificate checks")

type Settings struct {
	SkipVerify bool
	MinTLS     uint16
	Mode       string
}

func FromFlag() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecureFlag}}
}

func FromEnv() *http.Transport {
	skip := os.Getenv("SKIP_TLS_VERIFY") == "1"
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: skip}}
}

func FromSettings(s Settings) *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: s.SkipVerify, MinVersion: s.MinTLS}}
}

func Toggled(s Settings) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.SkipVerify {
		cfg.InsecureSkipVerify = true
	}
	switch s.Mode {
	case "legacy":
		cfg.MinVersion = tls.VersionTLS10
	}
	return cfg
}

func Chosen(s Settings) *tls.Config {
	version := uint16(tls.VersionTLS12)
	if s.Mode == "legacy" {
		version = tls.VersionTLS10
	}
	return &tls.Config{MinVersion: version}
}

func Literal(s Settings) *http.Transport {
	if s.Mode == "legacy" {
		return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10}}
	}
	return http.DefaultTransport.(*http.Transport)
}
"#,
    );
}

#[test]
fn field_writes_after_construction() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net"
	"net/http"
)

func Local(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{ServerName: "db.internal"}
	cfg.InsecureSkipVerify = true // want: skip
	cfg.MinVersion = tls.VersionTLS11 // want: version
	return tls.Dial("tcp", addr, cfg)
}

func Value(conn net.Conn) *tls.Conn {
	var cfg tls.Config
	cfg.MaxVersion = tls.VersionTLS10 // want: version
	return tls.Client(conn, &cfg)
}

func Built() *tls.Config {
	cfg := new(tls.Config)
	cfg.MinVersion = tls.VersionTLS10 // want: version
	return cfg
}

func Weaken(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS10 // want: version
}

func Transport() *http.Transport {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	tr.TLSClientConfig.InsecureSkipVerify = true // want: skip
	return tr
}

func Server(srv *http.Server) {
	srv.TLSConfig.MinVersion = tls.VersionTLS11 // want: version
}

func Escaped() error {
	cfg := &tls.Config{}
	srv := &http.Server{TLSConfig: cfg}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	return srv.ListenAndServeTLS("cert.pem", "key.pem")
}

type holder struct{ MinVersion uint16 }

func NotTLS(h *holder) {
	h.MinVersion = tls.VersionTLS10
}
"#,
    );
}

#[test]
fn replaced_or_unused_settings_stay_silent() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net/http"
)

func Restored(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}
	cfg.MinVersion = tls.VersionTLS12
	cfg.InsecureSkipVerify = false
	return tls.Dial("tcp", addr, cfg)
}

func RestoredWrite() *tls.Config {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10
	cfg.MinVersion = tls.VersionTLS12
	return cfg
}

func RestoredParam(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS11
	cfg.MinVersion = tls.VersionTLS13
}

func Replaced(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10}
	cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	return tls.Dial("tcp", addr, cfg)
}

func Discarded() {
	_ = &tls.Config{MinVersion: tls.VersionTLS10}
	cfg := &tls.Config{InsecureSkipVerify: true}
	cfg.MinVersion = tls.VersionTLS10
	_ = cfg
}

func RestoredTransport() *http.Transport {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS10
	tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	return tr
}
"#,
    );
}

#[test]
fn restores_that_do_not_cover_every_use_keep_the_finding() {
    assert_tls_lines(
        r#"package client

import "crypto/tls"

func UsedFirst(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10} // want: version
	conn, err := tls.Dial("tcp", addr, cfg)
	cfg.MinVersion = tls.VersionTLS12
	return conn, err
}

func OneBranch(addr string, strict bool) (*tls.Conn, error) {
	cfg := &tls.Config{InsecureSkipVerify: true} // want: skip
	if strict {
		cfg.InsecureSkipVerify = false
	}
	return tls.Dial("tcp", addr, cfg)
}

func Captured(addr string) func() (*tls.Conn, error) {
	cfg := &tls.Config{}
	dial := func() (*tls.Conn, error) { return tls.Dial("tcp", addr, cfg) }
	cfg.MinVersion = tls.VersionTLS11 // want: version
	return dial
}

func Loop(addrs []string) {
	cfg := &tls.Config{}
	for _, a := range addrs {
		tls.Dial("tcp", a, cfg)
		cfg.MinVersion = tls.VersionTLS10 // want: version
	}
}
"#,
    );
}

#[test]
fn packages_and_aliases_resolve_through_imports() {
    assert_tls_lines(
        r#"package client

import (
	stdtls "crypto/tls"
	"net/http"

	tls "example.com/internal/tlsprofile"
)

func Aliased() *http.Transport {
	return &http.Transport{TLSClientConfig: &stdtls.Config{MinVersion: stdtls.VersionTLS10}} // want: version
}

func Profile() tls.Config {
	return tls.Config{MinVersion: tls.VersionTLS10}
}
"#,
    );
}

#[test]
fn test_files_stay_silent() {
    let code = r#"package client

import (
	"crypto/tls"
	"net/http"
)

func newTestClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
	}}
}
"#;
    for rule in [SKIP_VERIFY, WEAK_VERSION] {
        assert_eq!(
            reported("internal/client/transport_test.go", rule, code),
            Vec::<usize>::new(),
            "{rule}"
        );
        assert_eq!(
            reported("internal/client/transport.go", rule, code),
            vec![10],
            "{rule}"
        );
    }
}

#[test]
fn large_functions_keep_the_literal_skip_verify() {
    let mut code = String::from(
        "package client\n\nimport (\n\t\"crypto/tls\"\n\t\"net/http\"\n)\n\nfunc Generated() *http.Transport {\n\tvar n int\n",
    );
    for i in 0..2000 {
        code.push_str(&format!(
            "\tn += {i} // generated statement padding the body\n"
        ));
    }
    code.push_str("\t_ = n\n");
    let line = code.lines().count() + 1;
    code.push_str(
        "\treturn &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}\n}\n",
    );
    assert!(code.len() > 64 * 1024);
    let path = "internal/client/transport.go";
    assert_eq!(reported(path, SKIP_VERIFY, &code), vec![line]);
    assert_eq!(reported(path, WEAK_VERSION, &code), Vec::<usize>::new());
}

#[test]
fn restores_seen_by_earlier_holders() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"log"
	"net/http"
)

func StoredThenRestored(h http.Handler) error {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg.MinVersion = tls.VersionTLS10
	cfg.ServerName = "api.internal"
	cfg.MinVersion = tls.VersionTLS12
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func ServedBeforeRestore(h http.Handler) error {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	go srv.ListenAndServeTLS("server.crt", "server.key")
	cfg.MinVersion = tls.VersionTLS12
	return nil
}

func ParamLogged(cfg *tls.Config) {
	log.Printf("config %p", cfg)
	cfg.InsecureSkipVerify = true
	cfg.InsecureSkipVerify = false
}

func Replaced(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10}
	*cfg = tls.Config{MinVersion: tls.VersionTLS12}
	return tls.Dial("tcp", addr, cfg)
}

func ReplacedAfterUse(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS11} // want: version
	conn, err := tls.Dial("tcp", addr, cfg)
	*cfg = tls.Config{MinVersion: tls.VersionTLS12}
	return conn, err
}
"#,
    );
}

#[test]
fn rebinding_or_calling_before_a_restore_keeps_the_finding() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net/http"
)

func name(c *http.Client) string {
	resp, err := c.Get("https://inventory.internal/name")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	return resp.Header.Get("X-Name")
}

func floor(c *http.Client) uint16 {
	if _, err := c.Get("https://inventory.internal/ping"); err != nil {
		return tls.VersionTLS12
	}
	return tls.VersionTLS13
}

func StoredThenRebound(h http.Handler) error {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	_ = cfg
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func UnstoredRebound(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10
	cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	return tls.Dial("tcp", addr, cfg)
}

func ParamRebound(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true // want: skip
	cfg = &tls.Config{}
	_ = cfg
}

func CallBetween() *http.Client {
	cfg := &tls.Config{}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	cfg.InsecureSkipVerify = true // want: skip
	cfg.ServerName = name(client)
	cfg.InsecureSkipVerify = false
	return client
}

func ConstantBetween() *http.Client {
	cfg := &tls.Config{}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	cfg.InsecureSkipVerify = true
	cfg.ServerName = "inventory.internal"
	cfg.InsecureSkipVerify = false
	return client
}

func CallInRestore() *http.Client {
	cfg := &tls.Config{}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	cfg.MinVersion = floor(client)
	return client
}

func StoredThenReplaced(h http.Handler) error {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg.InsecureSkipVerify = true
	*cfg = tls.Config{MinVersion: tls.VersionTLS12}
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func RequestBetween(url string) (*http.Response, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	client := &http.Client{Transport: tr}
	tr.TLSClientConfig.InsecureSkipVerify = true // want: skip
	resp, err := client.Get(url)
	tr.TLSClientConfig.InsecureSkipVerify = false
	return resp, err
}

func FieldRestored() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	tr.TLSClientConfig.InsecureSkipVerify = true
	idle := 4
	tr.TLSClientConfig.InsecureSkipVerify = false
	tr.MaxIdleConns = idle
	return &http.Client{Transport: tr}
}
"#,
    );
}

#[test]
fn skipped_restores_and_in_place_values_keep_the_finding() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"os"
)

func Trust(cfg *tls.Config, path string) error {
	cfg.InsecureSkipVerify = true // want: skip
	if _, err := os.Stat(path); err != nil {
		return err
	}
	cfg.InsecureSkipVerify = false
	return nil
}

func PerHost(cfg *tls.Config, hosts []string) {
	for _, h := range hosts {
		cfg.MinVersion = tls.VersionTLS10 // want: version
		if h == "" {
			continue
		}
		cfg.MinVersion = tls.VersionTLS12
	}
}

func Floor(tr *http.Transport, legacy bool) {
	tr.TLSClientConfig.MinVersion = tls.VersionTLS10 // want: version
	if legacy {
		return
	}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS12
}

func Handoff(url string, ready chan<- struct{}) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	client := &http.Client{Transport: tr}
	go func() { _, _ = client.Get(url) }()
	tr.TLSClientConfig.InsecureSkipVerify = true // want: skip
	ready <- struct{}{}
	tr.TLSClientConfig.InsecureSkipVerify = false
}

func ServeValue(h http.Handler) error {
	var cfg tls.Config
	srv := &http.Server{Handler: h, TLSConfig: &cfg}
	cfg = tls.Config{InsecureSkipVerify: true} // want: skip
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func Cloner() func() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS11} // want: version
	clone := cfg.Clone
	return clone
}

func Logged(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true
	log.Printf("probing %s", "inventory.internal")
	cfg.InsecureSkipVerify = false
}

func Checked(cfg *tls.Config, name string) (func() error, error) {
	if name == "" {
		return nil, errors.New("no server name")
	}
	cfg.MinVersion = tls.VersionTLS10
	check := func() error { return nil }
	cfg.MinVersion = tls.VersionTLS12
	return check, nil
}

func Sized(tr *http.Transport, mode string) {
	n := 2
	tr.TLSClientConfig.InsecureSkipVerify = true
	switch mode {
	case "wide":
		n = 8
		break
	}
	tr.TLSClientConfig.InsecureSkipVerify = false
	tr.MaxIdleConnsPerHost = n
}

func ServeRestored(h http.Handler) error {
	var cfg tls.Config
	srv := &http.Server{Handler: h, TLSConfig: &cfg}
	cfg.MinVersion = tls.VersionTLS10
	cfg = tls.Config{MinVersion: tls.VersionTLS12}
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func Rebound(h http.Handler) error {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg = &tls.Config{InsecureSkipVerify: true}
	cfg = nil
	_ = cfg
	return srv.ListenAndServeTLS("server.crt", "server.key")
}
"#,
    );
}
