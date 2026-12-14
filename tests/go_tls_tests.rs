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
fn earlier_holders_keep_the_finding_after_a_restore() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

var Shared *tls.Config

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

func StoredThenRestored(h http.Handler) error {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	cfg.ServerName = "api.internal"
	cfg.MinVersion = tls.VersionTLS12
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func Serving(ln net.Listener, h http.Handler) {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	go srv.ServeTLS(ln, "server.crt", "server.key")
	cfg.MinVersion = tls.VersionTLS10 // want: version
	cfg.MinVersion = tls.VersionTLS12
}

func ServingValue(ln net.Listener, h http.Handler) {
	var cfg tls.Config
	srv := &http.Server{Handler: h, TLSConfig: &cfg}
	go srv.ServeTLS(ln, "server.crt", "server.key")
	cfg.MinVersion = tls.VersionTLS10 // want: version
	cfg = tls.Config{MinVersion: tls.VersionTLS12}
}

func Polling(addr string) {
	cfg := &tls.Config{}
	go func() {
		for range time.Tick(time.Second) {
			if c, err := tls.Dial("tcp", addr, cfg); err == nil {
				c.Close()
			}
		}
	}()
	cfg.InsecureSkipVerify = true // want: skip
	cfg.InsecureSkipVerify = false
}

func Published() {
	cfg := &tls.Config{}
	Shared = cfg
	cfg.InsecureSkipVerify = true // want: skip
	cfg.InsecureSkipVerify = false
}

func Recovered(names []string, i int) {
	cfg := &tls.Config{}
	defer func() {
		if recover() != nil {
			Shared = cfg
		}
	}()
	cfg.InsecureSkipVerify = true // want: skip
	cfg.ServerName = names[i]
	cfg.InsecureSkipVerify = false
}

func StoredThenReplaced(h http.Handler) error {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg.InsecureSkipVerify = true // want: skip
	*cfg = tls.Config{MinVersion: tls.VersionTLS12}
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func StoredThenRebound(h http.Handler) error {
	cfg := &tls.Config{}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	_ = cfg
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func CallBetween() *http.Client {
	cfg := &tls.Config{}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	cfg.InsecureSkipVerify = true // want: skip
	cfg.ServerName = name(client)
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

func ServeValue(h http.Handler) error {
	var cfg tls.Config
	srv := &http.Server{Handler: h, TLSConfig: &cfg}
	cfg = tls.Config{InsecureSkipVerify: true} // want: skip
	return srv.ListenAndServeTLS("server.crt", "server.key")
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
fn caller_and_field_configs_keep_the_finding() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net/http"
	"os"
)

func RestoredParam(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS11 // want: version
	cfg.MinVersion = tls.VersionTLS13
}

func ParamRebound(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true // want: skip
	cfg = &tls.Config{}
	_ = cfg
}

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

func RestoredTransport() *http.Transport {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS10 // want: version
	tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	return tr
}

func Handoff(url string) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{}}
	client := &http.Client{Transport: tr}
	go func() { _, _ = client.Get(url) }()
	tr.TLSClientConfig.InsecureSkipVerify = true // want: skip
	tr.TLSClientConfig.InsecureSkipVerify = false
}

func NamedValue() (cfg tls.Config) {
	cfg = tls.Config{InsecureSkipVerify: true} // want: skip
	return
}

func NamedPointer() (cfg *tls.Config, err error) {
	cfg = &tls.Config{InsecureSkipVerify: true} // want: skip
	return
}

func NamedWrite() (cfg tls.Config) {
	cfg.MinVersion = tls.VersionTLS10 // want: version
	return
}

func Harden(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS12
	cfg.InsecureSkipVerify = false
}

func NamedStrong() (cfg tls.Config) {
	cfg = tls.Config{MinVersion: tls.VersionTLS12}
	return
}

func NamedFromLocal() (out *tls.Config) {
	cfg := &tls.Config{InsecureSkipVerify: true}
	cfg.InsecureSkipVerify = false
	out = cfg
	return
}
"#,
    );
}

#[test]
fn skipped_or_copied_restores_keep_the_finding() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net/http"
)

func Jumped(addr string, fast bool) (*tls.Conn, error) {
	cfg := tls.Config{InsecureSkipVerify: true} // want: skip
	if fast {
		goto dial
	}
	cfg.InsecureSkipVerify = false
dial:
	return tls.Dial("tcp", addr, &cfg)
}

func JumpedWrite(addr string, legacy bool) (*tls.Conn, error) {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	if legacy {
		goto dial
	}
	cfg.MinVersion = tls.VersionTLS12
dial:
	return tls.Dial("tcp", addr, cfg)
}

func Broken(addr, mode string, quick bool) (*tls.Conn, error) {
	var cfg *tls.Config
	switch mode {
	case "lab":
		cfg = &tls.Config{InsecureSkipVerify: true} // want: skip
		if quick {
			break
		}
		cfg.InsecureSkipVerify = false
	default:
		cfg = &tls.Config{}
	}
	return tls.Dial("tcp", addr, cfg)
}

func Returned(fast bool) *tls.Config {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true // want: skip
	if fast {
		return cfg
	}
	cfg.InsecureSkipVerify = false
	return cfg
}

func FieldCopied() *http.Client {
	base := &tls.Config{InsecureSkipVerify: true} // want: skip
	skip := base.InsecureSkipVerify
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: skip},
	}}
}

func RestoreCopies(addr string) (*tls.Conn, error) {
	cfg := tls.Config{InsecureSkipVerify: true} // want: skip
	cfg = tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify, ServerName: "api.internal"}
	return tls.Dial("tcp", addr, &cfg)
}

func FloorCopied(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	floor := cfg.MinVersion
	cfg.MinVersion = tls.VersionTLS13
	return tls.Dial("tcp", addr, &tls.Config{MinVersion: floor})
}

func Snapshot(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10 // want: version
	snap := *cfg
	cfg.MinVersion = tls.VersionTLS12
	return tls.Dial("tcp", addr, &snap)
}

func Cloner() func() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS11} // want: version
	clone := cfg.Clone
	return clone
}

func Addressed() *tls.Config {
	var cfg tls.Config
	p := &cfg
	cfg.MinVersion = tls.VersionTLS11 // want: version
	return p
}
"#,
    );
}

#[test]
fn restores_before_the_config_is_shared_stay_silent() {
    assert_tls_lines(
        r#"package client

import (
	"crypto/tls"
	"net"
	"net/http"
)

type profile struct {
	Name string
	TLS  tls.Config
}

func keep(c tls.Config) tls.Config { return c }

func Replaced(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10}
	*cfg = tls.Config{MinVersion: tls.VersionTLS12}
	return tls.Dial("tcp", addr, cfg)
}

func UnstoredRebound(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10
	cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	return tls.Dial("tcp", addr, cfg)
}

func Rebound(h http.Handler) error {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	cfg = &tls.Config{InsecureSkipVerify: true}
	cfg = nil
	_ = cfg
	return srv.ListenAndServeTLS("server.crt", "server.key")
}

func ValueRestored(addr string) (*tls.Conn, error) {
	cfg := tls.Config{InsecureSkipVerify: true}
	cfg.InsecureSkipVerify = false
	return tls.Dial("tcp", addr, &cfg)
}

func JumpBefore(addr string, plain bool) (*tls.Conn, error) {
	cfg := &tls.Config{}
	if plain {
		goto dial
	}
	cfg.MinVersion = tls.VersionTLS10
	cfg.MinVersion = tls.VersionTLS12
dial:
	return tls.Dial("tcp", addr, cfg)
}

func InnerBreak(addr string, names []string) (*tls.Conn, error) {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true
	for _, n := range names {
		if n == "" {
			break
		}
	}
	cfg.InsecureSkipVerify = false
	return tls.Dial("tcp", addr, cfg)
}

func ServedAfter(ln net.Listener, h http.Handler) {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS10
	cfg.MinVersion = tls.VersionTLS12
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	go srv.ServeTLS(ln, "server.crt", "server.key")
}

func DialerAfter(addr string) func() (*tls.Conn, error) {
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true
	cfg.InsecureSkipVerify = false
	return func() (*tls.Conn, error) { return tls.Dial("tcp", addr, cfg) }
}

func OtherFieldRead(addr string) (*tls.Conn, error) {
	base := &tls.Config{InsecureSkipVerify: true, ServerName: "api.internal"}
	name := base.ServerName
	return tls.Dial("tcp", addr, &tls.Config{ServerName: name})
}

func FloorFromCaller(addr string, floor uint16) (*tls.Conn, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS10}
	cfg.MinVersion = floor
	return tls.Dial("tcp", addr, cfg)
}

func CopiedBefore() profile {
	cfg := tls.Config{MinVersion: tls.VersionTLS12}
	snap := profile{Name: "default", TLS: cfg}
	cfg.MinVersion = tls.VersionTLS10
	return snap
}

func PassedBefore() tls.Config {
	var cfg tls.Config
	out := keep(cfg)
	cfg.InsecureSkipVerify = true
	return out
}
"#,
    );
}
