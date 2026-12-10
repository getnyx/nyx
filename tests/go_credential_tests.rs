//! Go credential comparisons (`go.authn.timing_unsafe_compare`).
//!
//! A line that must be reported ends with `// want`; every other line must
//! stay silent.

use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, utils::config::Config};

const RULE: &str = "go.authn.timing_unsafe_compare";

fn reported(path: &str, code: &str) -> Vec<usize> {
    let mut lines: Vec<_> =
        bench_run_ast_queries(code.as_bytes(), Path::new(path), &Config::default())
            .into_iter()
            .filter(|finding| finding.id == RULE)
            .map(|finding| finding.line)
            .collect();
    lines.sort_unstable();
    lines
}

fn expected(code: &str) -> Vec<usize> {
    code.lines()
        .enumerate()
        .filter_map(|(index, line)| line.trim_end().ends_with("// want").then_some(index + 1))
        .collect()
}

fn assert_lines(code: &str) {
    assert_eq!(reported("internal/web/auth.go", code), expected(code));
}

#[test]
fn net_http_request_credentials() {
    assert_lines(
        r#"package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const apiKeyHeader = "X-Service-Token"

type Server struct {
	db       *sql.DB
	token    string
	user     string
	password string
	webhook  []byte
}

func (s *Server) StoredKey(w http.ResponseWriter, r *http.Request) {
	given := r.Header.Get("X-API-Key")
	if given == "" || len(given) == 0 {
		http.Error(w, "missing", http.StatusUnauthorized)
		return
	}
	var stored string
	if err := s.db.QueryRow("SELECT api_key FROM keys WHERE active").Scan(&stored); err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if given == stored { // want
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func (s *Server) Metrics(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	if !ok || user != s.user || pass != s.password { // want
		w.WriteHeader(http.StatusForbidden)
		return
	}
}

func (s *Server) Login(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("username")
	password := r.FormValue("password")
	var hash string
	row := s.db.QueryRow("SELECT password FROM users WHERE name = ?", name)
	if err := row.Scan(&hash); err != nil {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	if strings.Compare(password, hash) != 0 { // want
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(password), []byte(hash)) != 1 {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
}

func (s *Server) Webhook(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	sig, err := hex.DecodeString(strings.TrimPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256="))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	mac := hmac.New(sha256.New, s.webhook)
	mac.Write(body)
	expected := mac.Sum(nil)
	if !hmac.Equal(sig, expected) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !bytesEqual(sig, expected) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if hex.EncodeToString(sig) != hex.EncodeToString(expected) { // want
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TenantID string `json:"tenant_id"`
}

type account struct {
	Password string
	Tenant   string
}

func (s *Server) find(name string) (account, error) { return account{}, nil }

func (s *Server) JSONLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	acct, err := s.find(req.Username)
	if err != nil {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	if req.TenantID != acct.Tenant {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	if req.Password != acct.Password { // want
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
}

func (s *Server) Session(w http.ResponseWriter, r *http.Request) {
	ck, err := r.Cookie("session_token")
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if ck.Value != s.token { // want
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Header.Get(apiKeyHeader) != s.token { // want
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
}

func (s *Server) Fallback(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("X-Auth-Token")
	if token == "" {
		token = r.URL.Query().Get("access_token")
	}
	if token != s.token { // want
		http.Error(w, "no", http.StatusUnauthorized)
	}
	user := r.Header.Get("X-Auth-Token")
	if user == "" {
		user = r.URL.Query().Get("user")
	}
	if user != s.token {
		http.Error(w, "no", http.StatusUnauthorized)
	}
}

func decodeBasic(h http.Header) (string, string) { return "", "" }

func (s *Server) Helper(w http.ResponseWriter, r *http.Request) {
	username, password := decodeBasic(r.Header)
	if username != s.user || password != s.password { // want
		w.WriteHeader(http.StatusForbidden)
	}
}
"#,
    );
}

/// Comparisons that must stay silent: identifiers, emptiness, values both
/// taken from the request, literals and comparisons that reject nothing.
#[test]
fn net_http_safe_twins() {
    assert_lines(
        r#"package web

import (
	"net/http"
	"strings"
)

type Server struct {
	token  string
	userID string
	key    string
}

func parseAuthorization(h string) (struct{ User, Password string }, bool) {
	return struct{ User, Password string }{}, false
}

func (s *Server) Confirm(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("password") != r.FormValue("confirm_password") {
		http.Error(w, "mismatch", http.StatusForbidden)
		return
	}
	secret := r.PostFormValue("client_secret")
	_, basicPassword, ok := r.BasicAuth()
	if ok && secret != basicPassword {
		http.Error(w, "inconsistent", http.StatusUnauthorized)
		return
	}
	parsed, ok := parseAuthorization(r.Header.Get("Authorization"))
	if ok && secret != parsed.Password {
		http.Error(w, "inconsistent", http.StatusUnauthorized)
		return
	}
	want := r.URL.Query().Get("token")
	if r.Header.Get("X-Auth-Token") != want {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
}

func (s *Server) Identifiers(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-User-Id") != s.userID {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	if r.URL.Query().Get("key") != s.key {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	if r.Header.Get("X-Key-Id") != s.key {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	token := r.Header.Get("X-Auth-Token")
	if token == "" || len(token) == 0 || token == "test" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	if strings.TrimSpace(token) == s.token {
		w.Header().Set("X-Cache", "hit")
	}
	if token != s.token {
		http.NotFound(w, r)
		return
	}
}

type sessionStore struct{}

func (sessionStore) Get(r *http.Request, name string) (map[string]interface{}, error) {
	return nil, nil
}

var sessions sessionStore

func (s *Server) Forgery(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("csrf_token") != s.token {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sess, _ := sessions.Get(r, "app")
	expected, ok := sess["api_token"].(string)
	if !ok || r.Header.Get("X-Api-Token") != expected {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
}

func check(token, expected string) bool {
	return token == expected
}
"#,
    );
}

#[test]
fn framework_contexts() {
    assert_lines(
        r#"package web

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
)

type Config struct{ Token string }

func APIKey(key string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("X-API-Key") != key { // want
			c.AbortWithStatusJSON(401, gin.H{"error": "unauthorized"})
			return
		}
		if c.GetHeader("X-Request-Id") != key {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		if c.Query("access_token") == c.GetHeader("X-Access-Token") {
			c.AbortWithStatus(http.StatusUnauthorized)
		}
		c.Next()
	}
}

func EchoAuth(cfg Config) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if c.Request().Header.Get("Authorization") != "Bearer "+cfg.Token { // want
				return echo.ErrUnauthorized
			}
			if c.QueryParam("user") != cfg.Token {
				return echo.ErrUnauthorized
			}
			return next(c)
		}
	}
}

type Handler struct{ token string }

func (h *Handler) Fiber(c *fiber.Ctx) error {
	if c.Get("X-Api-Token") != h.token { // want
		return c.SendStatus(fiber.StatusUnauthorized)
	}
	return c.SendString("ok")
}

func (h *Handler) Chi(w http.ResponseWriter, r *http.Request) {
	if chi.URLParam(r, "token") != h.token { // want
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if chi.URLParam(r, "tenant") != h.token {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if mux.Vars(r)["api_key"] != h.token { // want
		w.WriteHeader(http.StatusForbidden)
		return
	}
}

func (h *Handler) GinLogin(c *gin.Context) {
	var req struct{ User, Password string }
	if err := c.ShouldBindJSON(&req); err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	if req.User != h.token {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	if req.Password != h.token { // want
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	if c.Request.Header.Get("X-Api-Key") != h.token { // want
		c.AbortWithStatus(http.StatusForbidden)
	}
}
"#,
    );
}

#[test]
fn packages_are_resolved_through_imports() {
    // `http` here is a local value, not net/http, and the file imports no
    // web framework: nothing is a request.
    assert_lines(
        r#"package web

type request struct{ Header map[string]string }

func Handle(r *request, token string) int {
	if r.Header["X-API-Key"] != token {
		return 401
	}
	return 200
}
"#,
    );
}

#[test]
fn test_files_are_not_reported() {
    let code = r#"package web

import "net/http"

func handler(w http.ResponseWriter, r *http.Request, want string) {
	if r.Header.Get("X-API-Key") != want {
		w.WriteHeader(http.StatusUnauthorized)
	}
}
"#;
    assert_eq!(reported("internal/web/auth.go", code), vec![6]);
    assert!(reported("internal/web/auth_test.go", code).is_empty());
}

/// Request data reaches the expected side through writes that are not a
/// plain local binding: a struct literal, a field or element store, a
/// compound assignment, a channel, a range, a type switch or a closure.
/// Each such value is the request's, so the comparison stays silent; the
/// same shapes filled from server values still report.
#[test]
fn request_data_through_stores_and_iteration() {
    assert_lines(
        r#"package web

import (
	"net/http"
	"os"
)

type clientForm struct{ ID, Secret string }

type gate struct {
	upstream string
	expected string
	agent    string
	clients  map[string]string
}

func (g *gate) Literal(w http.ResponseWriter, r *http.Request) {
	form := clientForm{ID: r.FormValue("client_id"), Secret: r.FormValue("client_secret")}
	_, pass, _ := r.BasicAuth()
	if form.Secret != pass {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var stored clientForm
	stored.Secret = r.PostFormValue("client_secret")
	if stored.Secret != pass {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	g.upstream = r.Header.Get("X-Upstream-Token")
	if r.Header.Get("X-Token") != g.upstream {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	seen := map[string]string{}
	seen["copy"] = r.Header.Get("X-Copy-Token")
	if r.Header.Get("X-Token") != seen["copy"] {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	joined := ""
	joined += r.Header.Get("X-Copy-Token")
	if r.Header.Get("X-Token") != joined {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
}

func (g *gate) Iterate(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("X-Session-Token")
	for _, c := range r.Cookies() {
		if c.Value != token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	ch := make(chan string, 1)
	ch <- r.Header.Get("X-Copy-Token")
	relayed := <-ch
	if token != relayed {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var boxed interface{} = r.Header.Get("X-Copy-Token")
	switch v := boxed.(type) {
	case string:
		if token != v {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	read := func() string { return r.Header.Get("X-Copy-Token") }
	if token != read() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var unset string
	if token == unset {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var blank []byte
	if string(blank) == token {
		w.WriteHeader(http.StatusForbidden)
		return
	}
}

func (g *gate) Server(secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.expected = secret
		g.agent = r.UserAgent()
		if r.Header.Get("X-Api-Token") != g.expected { // want
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		want := clientForm{Secret: secret}
		if r.FormValue("client_secret") != want.Secret { // want
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		for id, s := range g.clients {
			if id == r.FormValue("client_id") && s != r.FormValue("client_secret") { // want
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		var admin string
		load := func() { admin = os.Getenv("ADMIN_TOKEN") }
		load()
		if r.Header.Get("X-Admin-Token") != admin { // want
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
}
"#,
    );
}
