//! Path confinement, validation guards, and summary narrowing.

use super::*;

/// Three-hop transitive propagation: handler -> middle -> helper ->
/// downloadFromUri (Promise wrapper) -> http.get. The second extraction
/// pass must lift `downloadFromUri.summary.param_to_sink` (single-hop
/// from augment) onto `helper.summary.param_to_sink`, then onto
/// `middle.summary.param_to_sink`, then handler's call site picks it up.
///
/// Today the second-pass runs only once (no fixed-point), so depth-3+
/// is expected to NOT fire, guards against accidental fixed-point
/// regression that would mask an over-eager rewrite.  Marked
/// `#[ignore]` so it documents the depth limit without breaking CI.
/// Motivated by CVE-2025-64430 corner case; remove the `#[ignore]` and
/// any guarding `assert!` polarity if a fixed-point is added later.
/// Indirect-validator branch narrowing: when an if-condition is a
/// bare result variable whose reaching SSA def is a Call to a
/// callee classified by `classify_input_validator_callee` (e.g.
/// `validateUrlSsrf`, `verifyToken`, `isValidUrl`), the validator's
/// argument is treated as validated on the success branch.
///
/// This pins the SSA-level
/// `apply_input_validator_branch_narrowing` regardless of whether
/// downstream consumers (sink-arg taint, cfg-unguarded-sink) honor
/// `validated_must`.  Test asserts the symbol-keyed validation flag
/// is set on the analysis exit state.
///
/// Direct-flow shape (no helper indirection); the helper-summary
/// case still has open architectural gaps (validated_must doesn't
/// propagate through `param_to_sink` summaries, same gap blocks
/// AllowlistCheck-in-helper, see CVE_DEFERRED.md GHSA-4x48-cgf9-q33f).
///
/// Motivated by Novu CVE GHSA-4x48-cgf9-q33f
/// (`const ssrfError = await validateUrlSsrf(child.webhookUrl); if (ssrfError) throw …;`).
#[test]
fn indirect_validator_narrowing_marks_arg_validated() {
    let src = br#"
async function handler(req) {
  const target = req.query.url;
  const ssrfError = await validateUrlSsrf(target);
  if (ssrfError) {
    throw new Error('blocked');
  }
  await axios.get(target);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    // Direct-flow: validator narrowing should clear axios.get's taint event.
    assert!(
        findings.is_empty(),
        "validator narrowing should suppress direct-flow SSRF; got {} finding(s)",
        findings.len()
    );
}

/// Regex-allowlist `<X>.test(value)` is recognised as a ValidationCall
/// targeting the call's first argument (not the regex receiver).
///
/// Shape:
///
/// ```js
/// const v = req.body.x;
/// if (!SAFE_REGEX.test(v)) { throw }
/// db.execute(v);  // direct flow: should be silent
/// ```
///
/// `classify_condition` returns ValidationCall for the `*regex*.test()`
/// receiver shape (see `target_regex_test_first_arg` in path_state) and
/// `extract_validation_target` overrides the default receiver-as-target
/// rule to extract the call's first argument.  Together with the
/// existing CFG-level negation handling in `compute_succ_states` the
/// false branch (continue) marks `v` as validated.
///
/// Motivated by Payload CVE-2026-25544
/// (`if (!SAFE_STRING_REGEX.test(value)) throw`).  Note: this test pins
/// the direct-flow case; transitive validation through SSA-derived
/// values (e.g. template-literal concat of `v` into `sql`) is a deeper
/// gap tracked separately and not closed here.
#[test]
fn regex_test_allowlist_narrowing_clears_direct_flow() {
    let src = br#"
const SAFE_REGEX = /^[\w]+$/;

async function handler(req) {
    const userValue = req.body.filter;
    if (!SAFE_REGEX.test(userValue)) {
        throw new Error('bad');
    }
    return await db.execute(userValue);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "regex.test allowlist narrowing should suppress direct-flow finding; got {} finding(s): {findings:?}",
        findings.len()
    );
}

/// Regression: `extract_ssa_func_summary` must skip `all_validated`
/// events when populating `param_to_sink` / `param_to_sink_param`.
///
/// Helper bodies whose validator-call branch narrowing fired produce
/// per-param probe events flagged `all_validated=true`.  Without
/// summary-extract suppression, callers would still see the helper
/// in their summary's sink set and refire on `helper(taintedArg)`
/// even though the validator inside the helper proved the path
/// safe.  The caller can't see the validator (it's behind the
/// summary), so the gap manifests as a precision miss only when
/// helper + caller are in the same file.
///
/// Closes the helper-summary half of Novu CVE GHSA-4x48-cgf9-q33f.
#[test]
fn helper_with_validator_does_not_propagate_to_caller_via_summary() {
    let src = br#"
async function getWebhookResponse(child) {
    const ssrfError = await validateUrlSsrf(child.webhookUrl);
    if (ssrfError) {
        throw new Error('blocked');
    }
    return await axios.post(child.webhookUrl, {});
}

async function handler(req) {
    const child = req.body.filter;
    const r = await getWebhookResponse(child);
    return r;
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "helper-with-validator should not propagate sink via summary; got {} finding(s)",
        findings.len()
    );
}

/// Companion: same shape WITHOUT the validator inside the helper
/// must still fire so the precision gain is targeted.  Asserts
/// `all_validated` skip doesn't accidentally suppress unsafe helpers.
#[test]
fn helper_without_validator_still_propagates_to_caller_via_summary() {
    let src = br#"
async function getWebhookResponse(child) {
    return await axios.post(child.webhookUrl, {});
}

async function handler(req) {
    const child = req.body.filter;
    const r = await getWebhookResponse(child);
    return r;
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "helper-without-validator must still flag the cross-fn SSRF path",
    );
}

/// Regression for CVE-2026-25544 deep fix
/// (`validated_params_to_return` summary field): a helper that
/// validates its parameter via a regex `.test(...)` allowlist and
/// returns a string derived from the validated parameter must
/// suppress the caller's downstream sink even when:
///   * the caller binds the call result to a fresh variable
///     (`const sql = sanitize(userValue)`), and
///   * the helper's return is a *derived* template literal, not a
///     pass-through of the parameter itself.
///
/// Sound because the helper only returns normally on the validating
/// arm — control could not reach the post-call instruction unless
/// the regex accepted the argument.  Pinned by
/// `propagate_validated_params_to_return` marking both the arg and
/// the call result `validated_must` / `validated_may` so the sink's
/// `all_validated` check fires.
#[test]
fn validated_params_to_return_suppresses_one_hop_helper_validator() {
    let src = br#"
const SAFE_REGEX = /^[\w]+$/;

const sanitize = (value) => {
    if (!SAFE_REGEX.test(value)) throw new Error('bad');
    return `safe:${value}`;
};

async function handler(req) {
    const userValue = req.body.filter;
    const sql = sanitize(userValue);
    db.execute(sql);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "regex.test allowlist inside helper must suppress caller sink; got {} finding(s)",
        findings.len()
    );
}

/// Two-hop variant of
/// `validated_params_to_return_suppresses_one_hop_helper_validator`:
/// when the validator helper is itself wrapped by another helper
/// that interpolates the validator's return into a template literal,
/// summary extraction must still surface
/// `validated_params_to_return` on the *outer* helper.  This pins
/// the second-pass re-extraction (via
/// `re_extract_summaries_with_augment_view`) plus the OR-merge of
/// `validated_params_to_return` in `merge_sink_fields`.
#[test]
fn validated_params_to_return_suppresses_two_hop_helper_validator() {
    let src = br#"
const SAFE_REGEX = /^[\w]+$/;

const sanitize = (value) => {
    if (!SAFE_REGEX.test(value)) throw new Error('bad');
    return value;
};

const buildQuery = (value) => {
    const s = sanitize(value);
    return s + '!';
};

async function handler(req) {
    const userValue = req.body.filter;
    const sql = buildQuery(userValue);
    db.execute(sql);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "two-hop helper-validator must propagate validated_params_to_return through both helpers; got {} finding(s)",
        findings.len()
    );
}

/// Companion to
/// `validated_params_to_return_suppresses_one_hop_helper_validator`:
/// same shape WITHOUT the regex.test guard inside the helper must
/// still fire.  Asserts the validated-flow propagation does not
/// over-suppress when the helper does not actually validate.
#[test]
fn validated_params_to_return_does_not_suppress_unvalidated_helper() {
    let src = br#"
const sanitize = (value) => {
    return `safe:${value}`;
};

async function handler(req) {
    const userValue = req.body.filter;
    const sql = sanitize(userValue);
    db.execute(sql);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "helper without regex guard must still flag the caller sink",
    );
}

/// Regression: per-parameter summary probe must seed every
/// destructured object-pattern sibling sharing a slot, not only the
/// primary name picked by `extract_param_meta`.  Without this, a
/// helper that destructures its single argument as
/// `({ value }) => …` cannot have `validated_params_to_return = [0]`
/// proven, because the validator inside the body operates on the
/// `value` binding while the probe only seeded the primary `value`
/// (or any earlier sibling) of the object pattern.  Closes the
/// residual blocker for CVE-2026-25544 (PayloadCMS Drizzle SQLi).
#[test]
fn validated_params_to_return_suppresses_destructured_object_arg_helper() {
    let src = br#"
const SAFE_REGEX = /^[\w]+$/;

const sanitize = (value) => {
    if (!SAFE_REGEX.test(value)) throw new Error('bad');
    return value;
};

const buildQuery = ({ value }) => {
    const s = sanitize(value);
    return s + '!';
};

async function handler(req) {
    const userValue = req.body.filter;
    const sql = buildQuery({ value: userValue });
    db.execute(sql);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "destructured object-pattern arg with regex.test allowlist inside the helper must suppress caller sink; got {} finding(s)",
        findings.len()
    );
}

/// Regression: same coverage for TypeScript object-pattern formals
/// (`required_parameter > pattern: object_pattern`).  TS exposes the
/// destructure under a wrapper required_parameter; JS exposes it as a
/// direct child of formal_parameters.  Both paths must surface
/// destructured siblings to the per-parameter probe.
#[test]
fn validated_params_to_return_suppresses_destructured_object_arg_helper_ts() {
    let src = br#"
const SAFE_REGEX = /^[\w]+$/;

const sanitize = (value: string): string => {
    if (!SAFE_REGEX.test(value)) throw new Error('bad');
    return value;
};

const buildQuery = ({ value }: { value: string }): string => {
    const s = sanitize(value);
    return s + '!';
};

async function handler(req: any) {
    const userValue = req.body.filter;
    const sql = buildQuery({ value: userValue });
    db.execute(sql);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_lang(src, "typescript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::TypeScript,
        "test.ts",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "TS destructured object-pattern arg with regex.test allowlist must suppress caller sink; got {} finding(s)",
        findings.len()
    );
}

/// Regression: a destructured object-pattern formal with multiple
/// fields must still propagate validated_params_to_return when the
/// validation lives behind a sibling that is NOT the primary name
/// returned by `extract_param_meta`.  In CVE-2026-25544 the primary
/// is `column` (first ident in `{ column, operator, pathSegments,
/// value }`) but the validator gates `value` — without sibling
/// seeding the probe never sees the validation.
#[test]
fn destructured_sibling_validation_propagates_through_summary() {
    let src = br#"
const SAFE_REGEX = /^[\w]+$/;

const sanitize = (value) => {
    if (!SAFE_REGEX.test(value)) throw new Error('bad');
    return value;
};

const buildQuery = ({ column, operator, value }) => {
    return `${column} ${operator} ${sanitize(value)}`;
};

async function handler(req) {
    const userValue = req.body.filter;
    const sql = buildQuery({ column: 'col', operator: '=', value: userValue });
    db.execute(sql);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "destructured-sibling validation (validator binds non-primary slot binding) must propagate through summary; got {} finding(s)",
        findings.len()
    );
}

/// Regression: `validate*`-named callees match
/// `InputValidatorPolarity::ErrorReturning`, bare `if (err) throw`
/// guards the success branch (false branch).  `is_valid*`/`is_safe*`
/// callees match `InputValidatorPolarity::BooleanTrueIsValid`, bare
/// `if (!ok) throw` guards the success branch (true branch via
/// `condition_negated`).
#[test]
fn classify_input_validator_callee_polarity_buckets() {
    use crate::ssa::type_facts::{InputValidatorPolarity, classify_input_validator_callee};

    // ErrorReturning bucket
    assert_eq!(
        classify_input_validator_callee("validateUrlSsrf"),
        Some(InputValidatorPolarity::ErrorReturning)
    );
    assert_eq!(
        classify_input_validator_callee("verifyToken"),
        Some(InputValidatorPolarity::ErrorReturning)
    );
    assert_eq!(
        classify_input_validator_callee("validate_url"),
        Some(InputValidatorPolarity::ErrorReturning)
    );

    // BooleanTrueIsValid bucket
    assert_eq!(
        classify_input_validator_callee("isValidUrl"),
        Some(InputValidatorPolarity::BooleanTrueIsValid)
    );
    assert_eq!(
        classify_input_validator_callee("is_valid_email"),
        Some(InputValidatorPolarity::BooleanTrueIsValid)
    );
    assert_eq!(
        classify_input_validator_callee("isSafe"),
        Some(InputValidatorPolarity::BooleanTrueIsValid)
    );

    // Negative, names that look like validators but are auth-flavored
    // (`checkPermissions`, `is_authorized`) are intentionally not
    // matched here; they have separate semantics in the auth pipeline.
    assert_eq!(classify_input_validator_callee("checkPermissions"), None);
    assert_eq!(classify_input_validator_callee("is_authorized"), None);
    assert_eq!(classify_input_validator_callee("randomThing"), None);

    // Path-prefix peeling: `obj.validateXxx` should classify the same
    // as the bare callee.
    assert_eq!(
        classify_input_validator_callee("validator.validateUrlSsrf"),
        Some(InputValidatorPolarity::ErrorReturning)
    );
}

/// Behaviour-based open-redirect confiner (CVE-2026-42259, Saltcorn).  A
/// helper whose name is NOT a recognised validator (`normalize_relative_url`)
/// but whose body normalises the input and rejects protocol-relative (`//`)
/// and `scheme:` URLs is recognised by behaviour: redirecting to its non-null
/// result is same-origin, so the flow is silent even though the source is
/// nested directly in the confining call.
#[test]
fn js_open_redirect_normalizer_confines_return() {
    let src = br#"const normalize_relative_url = (url) => {
  if (typeof url !== "string") return null;
  const normalised = url.replace(/\\/g, "/").trimStart();
  if (normalised.startsWith("//")) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+\-.]*:/.test(normalised)) return null;
  return normalised;
};
function handler(req, res) {
  const dest = normalize_relative_url(decodeURIComponent(req.body.dest));
  if (dest !== null) res.redirect(dest);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "relative-URL confiner must clear OPEN_REDIRECT on its return; got {findings:?}"
    );
}

/// Precision guard for the open-redirect confiner: a redirect gated only by
/// the *weak* `is_relative_url` (substring `.includes("//")`, no backslash
/// normalisation) must still fire — the weak form is not a sound confiner.
#[test]
fn js_open_redirect_weak_relative_check_still_fires() {
    let src = br#"const is_relative_url = (url) => {
  return typeof url === "string" && !url.includes(":/") && !url.includes("//");
};
function handler(req, res) {
  if (is_relative_url(decodeURIComponent(req.body.dest))) {
    res.redirect(decodeURIComponent(req.body.dest));
  }
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert_eq!(
        findings.len(),
        1,
        "weak is_relative_url gate must not suppress the redirect; got {findings:?}"
    );
}

/// Pins the summary-extraction invariant: the confiner's `SsaFuncSummary`
/// sets `sanitizes_open_redirect_return`, while the weak substring form does
/// not.
#[test]
fn ssa_summary_records_open_redirect_normalizer() {
    let src = br#"const normalize_relative_url = (url) => {
  if (typeof url !== "string") return null;
  const normalised = url.replace(/\\/g, "/").trimStart();
  if (normalised.startsWith("//")) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+\-.]*:/.test(normalised)) return null;
  return normalised;
};
const is_relative_url = (url) => {
  return typeof url === "string" && !url.includes(":/") && !url.includes("//");
};
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let (ssa_summaries, _) = crate::taint::lower_all_functions_from_bodies(
        &file_cfg,
        Lang::JavaScript,
        "test.js",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );
    let confiner = ssa_summaries
        .iter()
        .find(|(k, _)| k.name == "normalize_relative_url")
        .map(|(_, v)| v)
        .expect("normalize_relative_url summary must exist");
    assert!(
        confiner.sanitizes_open_redirect_return,
        "normalize_relative_url must be recognised as an OPEN_REDIRECT confiner"
    );
    let weak = ssa_summaries
        .iter()
        .find(|(k, _)| k.name == "is_relative_url")
        .map(|(_, v)| v)
        .expect("is_relative_url summary must exist");
    assert!(
        !weak.sanitizes_open_redirect_return,
        "weak is_relative_url (.includes substring form) must not be recognised as a confiner"
    );
}

/// Extract `compose_path`'s `confines_path_return` flag for a given body.
/// Shared by the uftpd CVE-2020-5221 return-confinement tests.
#[cfg(test)]
fn compose_path_confines_return(src: &[u8]) -> bool {
    use crate::state::symbol::SymbolInterner;
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let the_cfg = &file_cfg.first_body().graph;
    let summaries = &file_cfg.summaries;
    let interner = SymbolInterner::from_cfg(the_cfg);
    let func_entries = super::find_function_entries(the_cfg);
    for (name, entry) in &func_entries {
        if name != "compose_path" {
            continue;
        }
        let ssa = crate::ssa::lower_to_ssa(the_cfg, *entry, Some(name), false).unwrap();
        let param_count = ssa
            .blocks
            .iter()
            .flat_map(|b| b.phis.iter().chain(b.body.iter()))
            .filter(|i| matches!(i.op, crate::ssa::ir::SsaOp::Param { .. }))
            .count();
        let summary = ssa_transfer::extract_ssa_func_summary(
            &ssa,
            the_cfg,
            summaries,
            None,
            Lang::C,
            "test.c",
            &interner,
            param_count,
            None,
            None,
            None,
            None,
            None,
        );
        return summary.confines_path_return;
    }
    panic!("compose_path not found");
}

/// CVE-2020-5221 (uftpd): the *patched* `compose_path` confines the
/// `realpath()`-resolved `rpath` with `strncmp(rpath, home, strlen(home))`
/// before `return rpath`, so `confines_path_return` is set — the summary
/// post-condition consumed at the `fopen(compose_abspath(...))` call site.
#[test]
fn uftpd_patched_compose_path_confines_return() {
    let patched = br#"
static char *home = "/srv/ftp";
typedef struct { int sd; char cwd[4096]; } ctrl_t;
char *compose_path(ctrl_t *ctrl, char *path)
{
	static char rpath[4096];
	char dir[4096] = { 0 };
	strlcpy(dir, ctrl->cwd, sizeof(dir));
	strlcat(dir, path, sizeof(dir));
	if (!realpath(dir, rpath))
		return NULL;
	if (strncmp(rpath, home, strlen(home))) {
		return NULL;
	}
	return rpath;
}
"#;
    assert!(
        compose_path_confines_return(patched),
        "strncmp(rpath, ...) on the returned rpath must set confines_path_return"
    );
}

/// The *vulnerable* `compose_path` confines the unresolved `dir`
/// (`strncmp(dir, home, ...)`), a different var than the returned `rpath`, so
/// `confines_path_return` stays false — the flow to `fopen` still fires.  This
/// pins the bug/fix discriminator: the confinement subject must match the
/// returned value's name.
#[test]
fn uftpd_vulnerable_compose_path_does_not_confine_return() {
    let vulnerable = br#"
static char *home = "/srv/ftp";
typedef struct { int sd; char cwd[4096]; } ctrl_t;
char *compose_path(ctrl_t *ctrl, char *path)
{
	static char rpath[4096];
	char dir[4096] = { 0 };
	strlcpy(dir, ctrl->cwd, sizeof(dir));
	strlcat(dir, path, sizeof(dir));
	if (!realpath(dir, rpath))
		return NULL;
	if (strncmp(dir, home, strlen(home))) {
		return NULL;
	}
	return rpath;
}
"#;
    assert!(
        !compose_path_confines_return(vulnerable),
        "strncmp(dir, ...) confines a different var than the returned rpath — must not confine"
    );
}

/// CVE-2022-24776 (Flask-AppBuilder): the patched `get_safe_redirect` returns
/// its URL parameter only on the validated branch of a URL-safety guard
/// (`is_safe_redirect_url`), so its SSA summary must record
/// `sanitizes_open_redirect_return` (the guarded-passthrough confiner shape).
#[test]
fn ssa_summary_records_open_redirect_guarded_passthrough() {
    let src = br#"
from urllib.parse import urljoin, urlparse
def is_safe_redirect_url(url):
    host_url = urlparse(request.host_url)
    redirect_url = urlparse(urljoin(request.host_url, url))
    return redirect_url.scheme in ("http", "https") and host_url.netloc == redirect_url.netloc
def get_safe_redirect(url):
    if url and is_safe_redirect_url(url):
        return url
    return "/"
def unguarded_passthrough(url):
    log(url)
    return url
"#;
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_lang(src, "python", lang);
    let (ssa_summaries, _) = crate::taint::lower_all_functions_from_bodies(
        &file_cfg,
        Lang::Python,
        "test.py",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );
    let confiner = ssa_summaries
        .iter()
        .find(|(k, _)| k.name == "get_safe_redirect")
        .map(|(_, v)| v)
        .expect("get_safe_redirect summary must exist");
    assert!(
        confiner.sanitizes_open_redirect_return,
        "get_safe_redirect (validated-branch passthrough) must be an OPEN_REDIRECT confiner"
    );
    // An unguarded passthrough (returns the param with no URL-safety guard) must
    // NOT be recognised — it does not confine.
    let weak = ssa_summaries
        .iter()
        .find(|(k, _)| k.name == "unguarded_passthrough")
        .map(|(_, v)| v)
        .expect("unguarded_passthrough summary must exist");
    assert!(
        !weak.sanitizes_open_redirect_return,
        "an unguarded param passthrough must not be recognised as an OPEN_REDIRECT confiner"
    );
}

/// CVE-2022-24776 end-to-end: `return redirect(get_safe_redirect(next_url))`
/// (the confiner collapses out of the SSA and the tainted URL reaches the sink
/// directly) must NOT fire — the `arg_uses` wrapper recovery strips
/// OPEN_REDIRECT/SSRF for both the standalone and the `return`-duplicate node.
#[test]
fn python_nested_get_safe_redirect_suppresses_open_redirect() {
    let src = br#"
from urllib.parse import urljoin, urlparse
from flask import Flask, redirect, request
def is_safe_redirect_url(url):
    host_url = urlparse(request.host_url)
    redirect_url = urlparse(urljoin(request.host_url, url))
    return redirect_url.scheme in ("http", "https") and host_url.netloc == redirect_url.netloc
def get_safe_redirect(url):
    if url and is_safe_redirect_url(url):
        return url
    return "/"
def login():
    next_url = request.args.get("next", "")
    return redirect(get_safe_redirect(next_url))
"#;
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_lang(src, "python", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Python,
        "test.py",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "get_safe_redirect confiner must clear OPEN_REDIRECT on the nested redirect; got {findings:?}"
    );
}

/// Recall guard for the guarded-passthrough confiner: a redirect wrapped by a
/// helper that does NOT validate the URL (a plain string transform) must still
/// fire `taint-open-redirect`.
#[test]
fn python_weak_redirect_wrapper_still_fires() {
    let src = br#"
from flask import Flask, redirect, request
def make_upper(url):
    return url.upper()
def login():
    next_url = request.args.get("next", "")
    return redirect(make_upper(next_url))
"#;
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_lang(src, "python", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Python,
        "test.py",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "a non-validating wrapper must not confine the redirect; got {findings:?}"
    );
}

// Go host allowlists on a parsed URL.  The request value is the source and
// `http.Get` or `http.Redirect` the sink.

fn go_host_fixture(before: &str, body: &str) -> String {
    format!(
        "package main\n\nimport (\n\t\"io\"\n\t\"net/http\"\n\t\"net/url\"\n\t\"slices\"\n\t\"strings\"\n)\n\nvar _ = io.WriteString\nvar _ = slices.Contains[[]string]\nvar _ = strings.EqualFold\n\n{before}func serve(w http.ResponseWriter, r *http.Request) {{\n\tallowed := map[string]bool{{\"api.example.com\": true, \"cdn.example.com\": true}}\n\thosts := []string{{\"api.example.com\", \"cdn.example.com\"}}\n\t_ = hosts\n\traw := r.URL.Query().Get(\"url\")\n\tu, err := url.Parse(raw)\n\tif err != nil {{\n\t\treturn\n\t}}\n{body}}}\n"
    )
}

#[test]
fn go_listed_url_host_clears_request_and_redirect() {
    for body in [
        "\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        "\tif u.Scheme != \"https\" || !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(u.String())\n",
        "\tif !slices.Contains(hosts, u.Hostname()) {\n\t\treturn\n\t}\n\treq, _ := http.NewRequest(\"GET\", u.String(), nil)\n\thttp.DefaultClient.Do(req)\n",
        "\tif u.Hostname() != \"api.example.com\" {\n\t\treturn\n\t}\n\thttp.Get(u.String())\n",
        "\tif u.Host == \"api.example.com:8443\" {\n\t\thttp.Get(raw)\n\t}\n",
        "\tif strings.EqualFold(u.Hostname(), \"app.example.com\") {\n\t\thttp.Redirect(w, r, u.String(), http.StatusFound)\n\t}\n",
        "\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Redirect(w, r, raw, http.StatusFound)\n",
    ] {
        assert_taint_clean("go", &go_host_fixture("", body));
    }
}

#[test]
fn go_url_host_test_without_a_literal_proof_keeps_taint() {
    for body in [
        // Suffix, prefix and substring tests admit other hosts
        // (`[::1%25.example.com]` ends in `.example.com`).
        "\tif !strings.HasSuffix(u.Hostname(), \".example.com\") {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        "\tif !strings.HasPrefix(u.Host, \"api.example.com\") {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        "\tif !strings.Contains(u.Hostname(), \"example.com\") {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        // The listed branch returns.
        "\tif allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        // The compared value is not a literal.
        "\tif !strings.EqualFold(u.Hostname(), r.URL.Query().Get(\"want\")) {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        // An empty host is a relative reference.
        "\tif u.Host != \"\" {\n\t\treturn\n\t}\n\thttp.Redirect(w, r, raw, http.StatusFound)\n",
        // The set takes request keys, directly, through an alias or a callee.
        "\tallowed[r.URL.Query().Get(\"add\")] = true\n\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        "\tmore := allowed\n\tmore[r.URL.Query().Get(\"add\")] = true\n\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        "\tgrow(allowed, r.URL.Query().Get(\"add\"))\n\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        "\thosts = append(hosts, r.URL.Query().Get(\"add\"))\n\tif !slices.Contains(hosts, u.Hostname()) {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        // The URL is changed or rebuilt after the check.
        "\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\tu.Host = r.URL.Query().Get(\"host\")\n\thttp.Get(u.String())\n",
        "\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\tretarget(u, r.URL.Query().Get(\"host\"))\n\thttp.Get(u.String())\n",
        "\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(\"https:\" + u.Path)\n",
        "\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\tref, _ := url.Parse(r.URL.Query().Get(\"ref\"))\n\thttp.Get(u.ResolveReference(ref).String())\n",
        // A different parse is checked.
        "\tv, _ := url.Parse(r.URL.Query().Get(\"check\"))\n\tif !allowed[v.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        // The checked name is a fixed URL; an inner block or an `if` header
        // declares another variable of the same name for the request text.
        "\tv, _ := url.Parse(\"https://api.example.com/\")\n\t{\n\t\tv, _ := url.Parse(raw)\n\t\tprintln(v.Hostname())\n\t}\n\tif !allowed[v.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
        "\tv, _ := url.Parse(\"https://api.example.com/\")\n\tif v, err := url.Parse(raw); err == nil {\n\t\tprintln(v.Hostname())\n\t}\n\tif !allowed[v.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n",
    ] {
        let src = go_host_fixture(
            "func grow(m map[string]bool, k string) { m[k] = true }\n\nfunc retarget(u *url.URL, h string) { u.Host = h }\n\n",
            body,
        );
        assert_taint_fires("go", &src);
    }
    // A set a call returns, and a literal set holding a key that is no plain
    // host (an empty host is a relative reference).
    let before =
        "func pick(r *http.Request) map[string]bool { return map[string]bool{r.Host: true} }\n\n";
    let body = "\tif !pick(r)[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n";
    assert_taint_fires("go", &go_host_fixture(before, body));
    let body = "\tlisted := map[string]bool{\"\": true, \"api.example.com\": true}\n\tif !listed[u.Host] {\n\t\treturn\n\t}\n\thttp.Redirect(w, r, raw, http.StatusFound)\n";
    assert_taint_fires("go", &go_host_fixture("", body));
}

#[test]
fn go_url_host_allowlist_keeps_other_sink_classes() {
    let body = "\tif !allowed[u.Hostname()] {\n\t\treturn\n\t}\n\tio.WriteString(w, raw)\n";
    assert_taint_fires("go", &go_host_fixture("", body));
}

#[test]
fn go_package_level_host_set_needs_the_package_view() {
    // A single-file analysis cannot see the rest of the package, so a
    // package-level set is not proven fixed there; the scan's project pass
    // proves it (see the real-world fixture `safe_url_host_allowlist.go`).
    let before = "var listed = map[string]bool{\"api.example.com\": true}\n\n";
    let body = "\tif !listed[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(raw)\n";
    assert_taint_fires("go", &go_host_fixture(before, body));
}

// Go keyed-MAC checks on a request value.  `next` is the request value the
// handler authenticates, `sig` the code the client sent, `key` a fixed
// non-empty key, and `http.Redirect` or `http.Get` the sink.

fn go_mac_fixture(before: &str, body: &str) -> String {
    format!(
        "package main\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\t\"crypto/subtle\"\n\t\"encoding/base64\"\n\t\"encoding/hex\"\n\t\"io\"\n\t\"net/http\"\n\t\"net/url\"\n\t\"os\"\n)\n\nvar _ = base64.StdEncoding\nvar _ = subtle.ConstantTimeCompare\nvar _ = io.WriteString\nvar _ = url.QueryUnescape\nvar _ = os.Getenv\n\n{before}func serve(w http.ResponseWriter, r *http.Request) {{\n\tkey := []byte(\"link-signing-key\")\n\tnext := r.URL.Query().Get(\"next\")\n\tsig := r.URL.Query().Get(\"sig\")\n{body}}}\n"
    )
}

/// The MAC over `next` under `key`, hex encoded into `want`.
const GO_MAC_WANT: &str = "\tmac := hmac.New(sha256.New, key)\n\tmac.Write([]byte(next))\n\twant := hex.EncodeToString(mac.Sum(nil))\n";

#[test]
fn go_mac_verified_value_clears_request_and_redirect() {
    let rejected = "\tif !hmac.Equal([]byte(sig), []byte(want)) {\n\t\treturn\n\t}\n";
    for body in [
        format!("{GO_MAC_WANT}{rejected}\thttp.Redirect(w, r, next, http.StatusFound)\n"),
        format!("{GO_MAC_WANT}{rejected}\thttp.Get(next)\n"),
        format!(
            "{GO_MAC_WANT}\tif hmac.Equal([]byte(sig), []byte(want)) {{\n\t\thttp.Redirect(w, r, next, http.StatusFound)\n\t}}\n"
        ),
        format!(
            "{GO_MAC_WANT}\tif subtle.ConstantTimeCompare([]byte(want), []byte(sig)) == 0 {{\n\t\treturn\n\t}}\n\thttp.Redirect(w, r, next, http.StatusFound)\n"
        ),
        "\tgot, err := hex.DecodeString(sig)\n\tif err != nil {\n\t\treturn\n\t}\n\tmac := hmac.New(sha256.New, []byte(\"fetch-signing-key\"))\n\tmac.Write([]byte(next))\n\tif subtle.ConstantTimeCompare(got, mac.Sum(nil)) != 1 {\n\t\treturn\n\t}\n\thttp.Get(next)\n".to_string(),
        "\tmac := hmac.New(sha256.New, key)\n\tmac.Write([]byte(next))\n\tif !hmac.Equal([]byte(sig), []byte(base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))) {\n\t\treturn\n\t}\n\thttp.Redirect(w, r, next, http.StatusFound)\n".to_string(),
    ] {
        assert_taint_clean("go", &go_mac_fixture("", &body));
    }
}

#[test]
fn go_mac_check_without_a_proof_keeps_taint() {
    let rejected = "\tif !hmac.Equal([]byte(sig), []byte(want)) {\n\t\treturn\n\t}\n";
    let redirect = "\thttp.Redirect(w, r, next, http.StatusFound)\n";
    let with_mac = |mac: &str| {
        format!("{mac}\twant := hex.EncodeToString(mac.Sum(nil))\n{rejected}{redirect}")
    };
    for body in [
        // The MAC covers another value, a concatenation, or two writes.
        with_mac(
            "\tother := r.URL.Query().Get(\"other\")\n\tmac := hmac.New(sha256.New, key)\n\tmac.Write([]byte(other))\n",
        ),
        with_mac(
            "\texp := r.URL.Query().Get(\"exp\")\n\tmac := hmac.New(sha256.New, key)\n\tmac.Write([]byte(next + exp))\n",
        ),
        with_mac(
            "\texp := r.URL.Query().Get(\"exp\")\n\tmac := hmac.New(sha256.New, key)\n\tmac.Write([]byte(next))\n\tmac.Write([]byte(exp))\n",
        ),
        // `next` is assigned between the write and the check.
        format!(
            "\tmac := hmac.New(sha256.New, key)\n\tmac.Write([]byte(next))\n\tnext = r.URL.Query().Get(\"other\")\n\twant := hex.EncodeToString(mac.Sum(nil))\n{rejected}{redirect}"
        ),
        // The value reaching the sink is decoded or extended after the check.
        format!(
            "{GO_MAC_WANT}{rejected}\tdest, _ := url.QueryUnescape(next)\n\thttp.Redirect(w, r, dest, http.StatusFound)\n"
        ),
        format!("{GO_MAC_WANT}{rejected}\thttp.Get(next + \"/@evil.example\")\n"),
        // A closure rewrites `next` where SSA cannot see it.
        format!(
            "{GO_MAC_WANT}{rejected}\trewrite := func() {{ next = next + \".evil.example\" }}\n\trewrite()\n{redirect}"
        ),
        // Keys a client can know: from the request, empty, from an
        // environment variable nothing checks.
        with_mac(
            "\tmac := hmac.New(sha256.New, []byte(r.URL.Query().Get(\"k\")))\n\tmac.Write([]byte(next))\n",
        ),
        with_mac("\tmac := hmac.New(sha256.New, []byte(\"\"))\n\tmac.Write([]byte(next))\n"),
        with_mac(
            "\tmac := hmac.New(sha256.New, []byte(os.Getenv(\"LINK_KEY\")))\n\tmac.Write([]byte(next))\n",
        ),
        // A hash without a key is no MAC.
        format!(
            "\tsum := sha256.Sum256([]byte(next))\n\twant := hex.EncodeToString(sum[:])\n{rejected}{redirect}"
        ),
        // Ordinary equality leaks the code byte by byte through timing.
        format!("{GO_MAC_WANT}\tif sig != want {{\n\t\treturn\n\t}}\n{redirect}"),
        // The MAC is compared with itself, a literal, or a fixed local.
        format!(
            "{GO_MAC_WANT}\tif !hmac.Equal([]byte(want), []byte(want)) {{\n\t\treturn\n\t}}\n{redirect}"
        ),
        format!(
            "{GO_MAC_WANT}\tif !hmac.Equal([]byte(\"0f\"), []byte(want)) {{\n\t\treturn\n\t}}\n{redirect}"
        ),
        format!(
            "{GO_MAC_WANT}\tfixed := \"0f\"\n\tif !hmac.Equal([]byte(fixed), []byte(want)) {{\n\t\treturn\n\t}}\n{redirect}"
        ),
        // The check runs on one path only.
        format!("\tif r.Method == http.MethodPost {{\n{GO_MAC_WANT}{rejected}\t}}\n{redirect}"),
        // An inner block checks another variable of the same name.
        format!(
            "\t{{\n\t\tnext := r.URL.Query().Get(\"other\")\n{GO_MAC_WANT}{rejected}\t\tprintln(next)\n\t}}\n{redirect}"
        ),
        // The failing branch does not leave the handler.
        format!(
            "{GO_MAC_WANT}\tif !hmac.Equal([]byte(sig), []byte(want)) {{\n\t\tprintln(\"bad signature\")\n\t}}\n{redirect}"
        ),
        // The matching branch returns.
        format!(
            "{GO_MAC_WANT}\tif hmac.Equal([]byte(sig), []byte(want)) {{\n\t\treturn\n\t}}\n{redirect}"
        ),
    ] {
        assert_taint_fires("go", &go_mac_fixture("", &body));
    }
}

#[test]
fn go_mac_verified_value_derived_into_a_helper_keeps_taint() {
    // Text built from the authenticated value is not what the MAC covers,
    // also when a project helper, not a labelled sink, sends it on.
    let before = "func forward(w http.ResponseWriter, r *http.Request, to string) {\n\thttp.Redirect(w, r, to, http.StatusFound)\n}\n\nfunc fetch(to string) {\n\thttp.Get(to)\n}\n\n";
    let rejected = "\tif !hmac.Equal([]byte(sig), []byte(want)) {\n\t\treturn\n\t}\n";
    for tail in [
        "\tforward(w, r, next+\"@elsewhere.example\")\n",
        "\tdest, _ := url.QueryUnescape(next)\n\tfetch(dest)\n",
    ] {
        let body = format!("{GO_MAC_WANT}{rejected}{tail}");
        assert_taint_fires("go", &go_mac_fixture(before, &body));
    }
    // The authenticated value itself may go through the helper.
    let body = format!("{GO_MAC_WANT}{rejected}\tforward(w, r, next)\n");
    assert_taint_clean("go", &go_mac_fixture(before, &body));
}

#[test]
fn go_mac_verified_value_keeps_other_sink_classes() {
    let body = format!(
        "{GO_MAC_WANT}\tif !hmac.Equal([]byte(sig), []byte(want)) {{\n\t\treturn\n\t}}\n\tio.WriteString(w, next)\n"
    );
    assert_taint_fires("go", &go_mac_fixture("", &body));
}

#[test]
fn go_package_level_mac_key_needs_the_package_view() {
    // A single-file analysis cannot see the rest of the package, so a
    // package-level key is not proven fixed there; the scan's project pass
    // proves it (see the real-world fixture `safe_mac_verified_destination.go`).
    let before = "var linkKey = []byte(\"link-signing-key\")\n\n";
    let body = "\tmac := hmac.New(sha256.New, linkKey)\n\tmac.Write([]byte(next))\n\twant := hex.EncodeToString(mac.Sum(nil))\n\tif !hmac.Equal([]byte(sig), []byte(want)) {\n\t\treturn\n\t}\n\thttp.Redirect(w, r, next, http.StatusFound)\n";
    assert_taint_fires("go", &go_mac_fixture(before, body));
}
