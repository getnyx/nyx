//! Go `crypto/tls` configurations that turn off certificate checks or allow
//! protocol versions below TLS 1.2.
//!
//! * `go.transport.insecure_skip_verify`: `InsecureSkipVerify` is `true`.
//! * `go.transport.weak_tls_version`: `MinVersion` or `MaxVersion` is
//!   `tls.VersionSSL30`, `tls.VersionTLS10`, `tls.VersionTLS11` or the
//!   same number written as a literal.  `MinVersion: 0` is the library
//!   default, TLS 1.2 for clients and servers alike, and is not reported.
//!
//! Both rules read a field of a `tls.Config` literal (`&tls.Config{..}`)
//! or a later write to a field of a config (`cfg.MinVersion = ..`).  The
//! value must be a constant: a literal, a `const`, or a field of a local
//! struct literal that nothing writes.  A flag, a setting or an
//! environment value wired to the field is the operator's choice and stays
//! silent, and so does a write made under an `if` or a `switch` case
//! (`if opts.Insecure { cfg.InsecureSkipVerify = true }`), which is how
//! programs wire such a choice.  `tls` must name the `crypto/tls` import.
//!
//! A config held in a local is reported only when the local is used after
//! the setting (passed, returned, stored, captured by a closure, or the
//! weak field read) and no later write to the same field, in the same
//! statement list and before that use, replaces the value on every path:
//! a `return` or jump in between, or a loop around the setting, keeps the
//! finding.  A field write, or a `tls.Config` value assigned to the local,
//! changes the config every earlier holder of its address or closure over
//! it sees, possibly from another goroutine, so such a holder keeps the
//! finding however the value is replaced later.  A config used straight
//! away (`TLSClientConfig: &tls.Config{..}`, `tls.Dial(.., &tls.Config{..})`,
//! `return &tls.Config{..}`), stored outside the function, or held by a
//! named result is reported, and so is a write through a `*tls.Config`
//! parameter or a `TLSClientConfig` or `TLSConfig` field, which reaches a
//! config other code holds.
//!
//! The literal `InsecureSkipVerify: true` keeps its older reach: it is
//! reported in any struct literal, under a condition too, unless the
//! literal is a `tls.Config` that is never used or whose field is replaced
//! before use.

use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use smallvec::SmallVec;
use tree_sitter::Node;

use super::go_cookie::{
    MAX_SCOPE_BYTES, assigned_value, binding, const_initializer, declared_value, descendants,
    is_assignment_target, is_field_read, is_function, is_unary, list_items, literal_field,
    outermost, same, unparen, uses_of,
};

pub(crate) const SKIP_VERIFY: &str = "go.transport.insecure_skip_verify";
pub(crate) const WEAK_VERSION: &str = "go.transport.weak_tls_version";

/// The first capture of every pattern is `@k`, the field name reported.
pub(super) const SKIP_VERIFY_PATTERN: Pattern = Pattern {
    id: SKIP_VERIFY,
    description: "InsecureSkipVerify: true disables TLS certificate validation",
    query: r#"
((keyed_element
   (literal_element (identifier) @k)
   (literal_element (true))) @vuln
  (#eq? @k "InsecureSkipVerify"))
((keyed_element
   (literal_element (identifier) @k)
   (literal_element [(identifier) (selector_expression) (parenthesized_expression)])) @vuln
  (#eq? @k "InsecureSkipVerify"))
((assignment_statement
   left: (expression_list (selector_expression field: (field_identifier) @k))) @vuln
  (#eq? @k "InsecureSkipVerify"))
"#,
    severity: Severity::High,
    tier: PatternTier::A,
    category: PatternCategory::InsecureTransport,
    confidence: Confidence::High,
};

pub(super) const WEAK_VERSION_PATTERN: Pattern = Pattern {
    id: WEAK_VERSION,
    description: "tls.Config allows protocol versions below TLS 1.2",
    query: r#"
((keyed_element
   (literal_element (identifier) @k)
   (literal_element)) @vuln
  (#match? @k "^M(in|ax)Version$"))
((assignment_statement
   left: (expression_list (selector_expression field: (field_identifier) @k))) @vuln
  (#match? @k "^M(in|ax)Version$"))
"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::InsecureTransport,
    confidence: Confidence::High,
};

/// How deep `const` and struct field references are followed.
const MAX_RESOLVE_DEPTH: u8 = 4;

/// Whether `rule_id` is one of the rules gated by [`confirms`].
pub(crate) fn is_rule(rule_id: &str) -> bool {
    matches!(rule_id, SKIP_VERIFY | WEAK_VERSION)
}

/// Whether the match of `rule_id` with field name `key` and `@vuln` node
/// `vuln` sets a weak value that a used config keeps (see the module docs).
pub(crate) fn confirms(rule_id: &str, key: Node, vuln: Node, code: &[u8]) -> bool {
    let Some(root) = std::iter::successors(Some(vuln), |n| n.parent()).last() else {
        return false;
    };
    if innermost_function(vuln).is_some_and(|f| f.end_byte() - f.start_byte() > MAX_SCOPE_BYTES) {
        // Too large to follow: only the literal `InsecureSkipVerify: true`
        // is reported, as it always was.
        return rule_id == SKIP_VERIFY
            && vuln.kind() == "keyed_element"
            && vuln
                .child_by_field_name("value")
                .and_then(|v| v.named_child(0))
                .is_some_and(|v| v.kind() == "true");
    }
    let tls: SmallVec<[String; 1]> = crate::cfg::go_imports(root, code)
        .into_iter()
        .filter(|import| import.path == "crypto/tls")
        .map(|import| import.name)
        .collect();
    let ctx = Ctx {
        code,
        root,
        tls: &tls,
    };
    let field = ctx.text(key);
    match vuln.kind() {
        "keyed_element" => ctx.keyed(rule_id, field, vuln),
        "assignment_statement" => ctx.write(rule_id, field, key, vuln),
        _ => None,
    }
    .unwrap_or(false)
}

/// The protocol version a `tls.Version*` constant names.
fn named_version(name: &str) -> Option<u16> {
    match name {
        "VersionSSL30" => Some(0x0300),
        "VersionTLS10" => Some(0x0301),
        "VersionTLS11" => Some(0x0302),
        "VersionTLS12" => Some(0x0303),
        "VersionTLS13" => Some(0x0304),
        _ => None,
    }
}

/// Value of a Go integer literal.
fn int_value(text: &str) -> Option<u64> {
    let digits: String = text.chars().filter(|c| *c != '_').collect();
    let lower = digits.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = lower.strip_prefix("0b") {
        u64::from_str_radix(bin, 2).ok()
    } else if let Some(oct) = lower.strip_prefix("0o") {
        u64::from_str_radix(oct, 8).ok()
    } else if lower.len() > 1 && lower.starts_with('0') {
        u64::from_str_radix(&lower[1..], 8).ok()
    } else {
        lower.parse().ok()
    }
}

/// SSL 3.0, TLS 1.0 and TLS 1.1.
fn is_weak_version(v: u64) -> bool {
    (0x0300..0x0303).contains(&v)
}

fn innermost_function(n: Node) -> Option<Node> {
    std::iter::successors(n.parent(), |p| p.parent()).find(|p| is_function(*p))
}

/// Whether climbing from `from` to its ancestor `limit` enters the branch
/// of an `if` or a case of a `switch` or `select`, or, when `closures`, a
/// function literal.
fn conditional(from: Node, limit: Node, closures: bool) -> bool {
    let mut child = from;
    while let Some(parent) = child.parent() {
        if same(parent, limit) {
            return false;
        }
        let branch = match parent.kind() {
            "if_statement" => ["consequence", "alternative"].iter().any(|f| {
                parent
                    .child_by_field_name(f)
                    .is_some_and(|b| same(b, child))
            }),
            "expression_case" | "type_case" | "default_case" | "communication_case" => true,
            "func_literal" => closures,
            _ => false,
        };
        if branch {
            return true;
        }
        if is_function(parent) {
            return false;
        }
        child = parent;
    }
    false
}

/// Whether `n` lies inside `outer`.
fn inside(n: Node, outer: Node) -> bool {
    outer.start_byte() <= n.start_byte() && n.end_byte() <= outer.end_byte()
}

/// Whether running the statement `s` may skip the statements after it: a
/// `return` or `goto`, or a `break` or `continue` whose loop, `switch` or
/// `select` is outside `s`.  Jumps inside function literals do not count.
fn may_leave(s: Node) -> bool {
    descendants(s, s.start_byte()).any(|d| {
        let targets: &[&str] = match d.kind() {
            "return_statement" | "goto_statement" => &[],
            "break_statement" if d.named_child(0).is_none() => &[
                "for_statement",
                "expression_switch_statement",
                "type_switch_statement",
                "select_statement",
            ],
            "continue_statement" if d.named_child(0).is_none() => &["for_statement"],
            // A labelled `break` or `continue` may name a statement
            // around `s`.
            "break_statement" | "continue_statement" => &[],
            _ => return false,
        };
        if same(d, s) {
            return true;
        }
        for p in std::iter::successors(d.parent(), |p| p.parent()) {
            if p.kind() == "func_literal" || targets.contains(&p.kind()) {
                return false;
            }
            if same(p, s) {
                break;
            }
        }
        true
    })
}

/// The statements strictly between `from` and `to` in one statement list.
fn between<'t>(from: Node<'t>, to: Node<'t>) -> impl Iterator<Item = Node<'t>> {
    std::iter::successors(from.next_named_sibling(), |s| s.next_named_sibling())
        .take_while(move |s| !same(*s, to))
}

/// Whether the parameter declared by `decl` is a named result, which every
/// `return` hands to the caller.
fn is_result(decl: Node) -> bool {
    decl.parent()
        .filter(|p| p.kind() == "parameter_declaration")
        .and_then(|p| p.parent())
        .is_some_and(|list| {
            list.parent()
                .and_then(|f| f.child_by_field_name("result"))
                .is_some_and(|r| same(r, list))
        })
}

/// Whether the reference `r` to a variable reaches the variable itself
/// rather than a copy of its value: `&cfg`, or a method or field of it.
fn shares_variable(r: Node) -> bool {
    let outer = std::iter::successors(Some(r), |n| n.parent())
        .take_while(|n| same(*n, r) || n.kind() == "parenthesized_expression")
        .last()
        .unwrap_or(r);
    outer
        .parent()
        .is_some_and(|p| is_unary(p, "&") || p.kind() == "selector_expression")
}

/// `n` or its ancestor that is a statement of a statement list.
fn statement_of(n: Node) -> Option<Node> {
    std::iter::successors(Some(n), |p| p.parent())
        .take_while(|p| !is_function(*p))
        .find(|p| p.parent().is_some_and(|l| l.kind() == "statement_list"))
}

/// Who holds a config after the weak setting.
enum Holder<'t> {
    /// Thrown away (`_ = &tls.Config{..}`).
    Unused,
    /// Used where it is built, held by code this function cannot follow
    /// (a caller, a named result, a field), or stored there.
    Used,
    /// A local of the function; the identifier that declares it.
    Local(Node<'t>),
}

/// How a reference to a local is used.
enum Ref<'t> {
    /// The named field is read (`""` when the value is discarded).
    Read(&'t str),
    /// The field is written by the assignment statement.
    Write(&'t str, Node<'t>),
    /// The local itself is assigned by the assignment statement.
    Reassign(Node<'t>),
    /// Anything else: passed, returned, stored, addressed, method call.
    Use,
}

struct Ctx<'a, 't> {
    code: &'t [u8],
    root: Node<'t>,
    tls: &'a [String],
}

impl<'t> Ctx<'_, 't> {
    fn text(&self, n: Node<'t>) -> &'t str {
        n.utf8_text(self.code).unwrap_or("")
    }

    /// Whether `pkg` names the `crypto/tls` import where it is written.
    fn is_tls_package(&self, pkg: Node<'t>) -> bool {
        self.tls.iter().any(|name| name.as_str() == self.text(pkg))
            && binding(pkg, self.code).is_none()
    }

    /// Whether the type node `t` is `tls.Config`.
    fn is_config_type(&self, t: Node<'t>) -> bool {
        let (pkg, name) = match t.kind() {
            "qualified_type" => (
                t.child_by_field_name("package"),
                t.child_by_field_name("name"),
            ),
            // `new(tls.Config)` may parse its argument as a selector.
            "selector_expression" => (
                t.child_by_field_name("operand"),
                t.child_by_field_name("field"),
            ),
            _ => return false,
        };
        pkg.zip(name)
            .is_some_and(|(p, n)| self.text(n) == "Config" && self.is_tls_package(p))
    }

    /// Whether `e` builds a `tls.Config`: a literal, `&` of one, or
    /// `new(tls.Config)`.
    fn is_construction(&self, e: Node<'t>) -> bool {
        let mut e = unparen(e);
        if e.kind() == "unary_expression"
            && e.child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "&")
        {
            match e.child_by_field_name("operand") {
                Some(o) => e = unparen(o),
                None => return false,
            }
        }
        match e.kind() {
            "composite_literal" => e
                .child_by_field_name("type")
                .is_some_and(|t| self.is_config_type(t)),
            "call_expression" => {
                let args = e
                    .child_by_field_name("arguments")
                    .map(list_items)
                    .unwrap_or_default();
                self.is_new_call(e) && matches!(args.as_slice(), [t] if self.is_config_type(*t))
            }
            _ => false,
        }
    }

    /// The node a value stands for once `const` names, `uint16(..)`
    /// conversions and fields of read-only local struct literals are
    /// followed.
    fn leaf(&self, v: Node<'t>, depth: u8) -> Option<Node<'t>> {
        if depth > MAX_RESOLVE_DEPTH {
            return None;
        }
        let v = unparen(v);
        match v.kind() {
            "identifier" => self.leaf(const_initializer(v, self.root, self.code)?, depth + 1),
            "selector_expression" => {
                let operand = v.child_by_field_name("operand")?;
                if operand.kind() == "identifier" && self.is_tls_package(operand) {
                    Some(v)
                } else {
                    self.leaf(literal_field(v, self.code)?, depth + 1)
                }
            }
            "call_expression" => {
                let function = v.child_by_field_name("function")?;
                let args = list_items(v.child_by_field_name("arguments")?);
                match args.as_slice() {
                    [arg]
                        if function.kind() == "identifier"
                            && self.text(function) == "uint16"
                            && binding(function, self.code).is_none() =>
                    {
                        self.leaf(*arg, depth + 1)
                    }
                    _ => None,
                }
            }
            _ => Some(v),
        }
    }

    /// Whether `v` sets the field `field` to a weak value for the rule.
    fn weak(&self, rule_id: &str, field: &str, v: Node<'t>) -> bool {
        let Some(leaf) = self.leaf(v, 0) else {
            return false;
        };
        match (rule_id, field) {
            (SKIP_VERIFY, "InsecureSkipVerify") => leaf.kind() == "true",
            (WEAK_VERSION, "MinVersion" | "MaxVersion") => {
                let version = match leaf.kind() {
                    "int_literal" => int_value(self.text(leaf)),
                    "selector_expression" => leaf
                        .child_by_field_name("field")
                        .and_then(|f| named_version(self.text(f)))
                        .map(u64::from),
                    _ => None,
                };
                version.is_some_and(is_weak_version)
            }
            _ => false,
        }
    }

    /// `Field: value` in a struct literal.
    fn keyed(&self, rule_id: &str, field: &str, element: Node<'t>) -> Option<bool> {
        let value = element.child_by_field_name("value")?.named_child(0)?;
        let lit = element
            .parent()
            .filter(|b| b.kind() == "literal_value")?
            .parent()
            .filter(|l| l.kind() == "composite_literal");
        let config = lit.filter(|l| {
            l.child_by_field_name("type")
                .is_some_and(|t| self.is_config_type(t))
        });
        if rule_id == SKIP_VERIFY && value.kind() == "true" {
            // The long-standing form, reported in any struct literal.
            return Some(config.is_none_or(|lit| self.literal_reports(lit, field)));
        }
        let lit = config?;
        if !self.weak(rule_id, field, value)
            || innermost_function(lit).is_some_and(|f| conditional(lit, f, false))
        {
            return Some(false);
        }
        Some(self.literal_reports(lit, field))
    }

    /// Who holds the config literal `lit` after it is built.
    fn literal_holder(&self, lit: Node<'t>) -> Holder<'t> {
        let e = outermost(lit);
        let Some(list) = e.parent().filter(|p| p.kind() == "expression_list") else {
            return Holder::Used;
        };
        let Some(stmt) = list.parent() else {
            return Holder::Used;
        };
        let targets: SmallVec<[Node; 4]> = match stmt.kind() {
            "short_var_declaration" | "assignment_statement"
                if stmt
                    .child_by_field_name("right")
                    .is_some_and(|r| same(r, list)) =>
            {
                if stmt.kind() == "assignment_statement"
                    && stmt
                        .child_by_field_name("operator")
                        .is_none_or(|o| o.kind() != "=")
                {
                    return Holder::Used;
                }
                stmt.child_by_field_name("left")
                    .map(list_items)
                    .unwrap_or_default()
            }
            "var_spec" => {
                let mut cursor = stmt.walk();
                stmt.children_by_field_name("name", &mut cursor).collect()
            }
            _ => return Holder::Used,
        };
        let values = list_items(list);
        let Some(target) = values
            .iter()
            .position(|v| same(*v, e))
            .filter(|_| values.len() == targets.len())
            .and_then(|i| targets.get(i).copied())
        else {
            return Holder::Used;
        };
        if target.kind() != "identifier" {
            return Holder::Used;
        }
        if self.text(target) == "_" {
            return Holder::Unused;
        }
        if innermost_function(stmt).is_none() {
            // A package-level variable.
            return Holder::Used;
        }
        let decl = if stmt.kind() == "assignment_statement" {
            match binding(target, self.code) {
                Some(decl) => decl,
                None => return Holder::Used,
            }
        } else {
            target
        };
        // `cfg, err := ..` may assign a variable declared before it.
        let declared = binding(decl, self.code).unwrap_or(decl);
        if is_result(decl) || is_result(declared) {
            return Holder::Used;
        }
        Holder::Local(decl)
    }

    /// Whether the weak `field` of the config literal `lit` is used.
    fn literal_reports(&self, lit: Node<'t>, field: &str) -> bool {
        match self.literal_holder(lit) {
            Holder::Unused => false,
            Holder::Local(decl) => {
                let Some(stmt) = statement_of(lit) else {
                    return true;
                };
                // Assigning a `tls.Config` value, not a pointer, rewrites
                // the variable in place, which every `&cfg` taken before
                // sees, as with a field write.
                let in_place = !is_unary(unparen(outermost(lit)), "&");
                self.local_reaches_use(decl, stmt, outermost(lit).end_byte(), field, in_place)
            }
            _ => true,
        }
    }

    /// `R.Field = value` after the config is built.
    fn write(&self, rule_id: &str, field: &str, key: Node<'t>, stmt: Node<'t>) -> Option<bool> {
        if stmt.child_by_field_name("operator")?.kind() != "=" {
            return Some(false);
        }
        let target = key.parent()?;
        let value = assigned_value(target)?;
        if !self.weak(rule_id, field, value) {
            return Some(false);
        }
        let receiver = unparen(target.child_by_field_name("operand")?);
        let holder = match receiver.kind() {
            "identifier" => {
                let decl = binding(receiver, self.code)?;
                self.declared_holder(decl)?
            }
            "selector_expression"
                if receiver
                    .child_by_field_name("field")
                    .is_some_and(|f| matches!(self.text(f), "TLSClientConfig" | "TLSConfig")) =>
            {
                Holder::Used
            }
            _ => return Some(false),
        };
        let function = innermost_function(stmt)?;
        let limit = match holder {
            Holder::Local(decl) => super::go_cookie::decl_scope(decl)?,
            _ => function,
        };
        if conditional(stmt, limit, true) {
            return Some(false);
        }
        let stmt = statement_of(stmt)?;
        Some(match holder {
            Holder::Local(decl) => self.local_reaches_use(decl, stmt, stmt.end_byte(), field, true),
            Holder::Unused | Holder::Used => true,
        })
    }

    /// The holder a field write through the local declared by `decl`
    /// reaches: a local config built in the function or a `tls.Config`
    /// value parameter, or the config of the caller behind a `*tls.Config`
    /// parameter or a named result.
    fn declared_holder(&self, decl: Node<'t>) -> Option<Holder<'t>> {
        let parent = decl.parent()?;
        if parent.kind() == "parameter_declaration" {
            let ty = parent.child_by_field_name("type")?;
            let pointer = ty.kind() == "pointer_type";
            let ty = if pointer { ty.named_child(0)? } else { ty };
            if !self.is_config_type(ty) {
                return None;
            }
            return Some(if pointer || is_result(decl) {
                Holder::Used
            } else {
                Holder::Local(decl)
            });
        }
        if let Some(value) = declared_value(decl) {
            return self.is_construction(value).then_some(Holder::Local(decl));
        }
        // `var cfg tls.Config`.
        (parent.kind() == "var_spec"
            && parent.child_by_field_name("value").is_none()
            && parent
                .child_by_field_name("type")
                .is_some_and(|t| self.is_config_type(t)))
        .then_some(Holder::Local(decl))
    }

    /// Whether the local declared by `decl`, which [`Self::declared_holder`]
    /// accepted, holds a `tls.Config` value rather than a pointer to one.
    fn holds_value(&self, decl: Node<'t>) -> bool {
        let Some(parent) = decl.parent() else {
            return false;
        };
        if matches!(parent.kind(), "parameter_declaration" | "var_spec")
            && let Some(ty) = parent.child_by_field_name("type")
        {
            return self.is_config_type(ty);
        }
        declared_value(decl).is_some_and(|v| !is_unary(unparen(v), "&") && !self.is_new_call(v))
    }

    /// Whether `e` is `new(..)` of the builtin.
    fn is_new_call(&self, e: Node<'t>) -> bool {
        let e = unparen(e);
        e.kind() == "call_expression"
            && e.child_by_field_name("function").is_some_and(|f| {
                f.kind() == "identifier" && self.text(f) == "new" && binding(f, self.code).is_none()
            })
    }

    fn classify(&self, r: Node<'t>) -> Ref<'t> {
        let Some(parent) = r.parent() else {
            return Ref::Use;
        };
        if parent.kind() == "selector_expression"
            && parent
                .child_by_field_name("operand")
                .is_some_and(|o| same(o, r))
        {
            let field = parent
                .child_by_field_name("field")
                .map_or("", |f| self.text(f));
            if let Some(list) = parent.parent().filter(|l| is_assignment_target(*l)) {
                return match list.parent() {
                    Some(stmt) => Ref::Write(field, stmt),
                    None => Ref::Use,
                };
            }
            // The method value `cfg.Clone` carries the config with it.
            return if is_field_read(r) && field != "Clone" {
                Ref::Read(field)
            } else {
                Ref::Use
            };
        }
        // `*cfg = ..` replaces the config the pointer holds.
        let target = if parent.kind() == "unary_expression"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "*")
        {
            parent.parent().filter(|l| is_assignment_target(*l))
        } else {
            Some(parent).filter(|l| is_assignment_target(*l))
        };
        if let Some(list) = target {
            return match list.parent() {
                Some(stmt) => Ref::Reassign(stmt),
                None => Ref::Use,
            };
        }
        // `_ = cfg` discards the value.
        if parent.kind() == "expression_list"
            && let Some(stmt) = parent.parent().filter(|s| {
                s.kind() == "assignment_statement"
                    && s.child_by_field_name("right")
                        .is_some_and(|r| same(r, parent))
            })
            && let Some(left) = stmt.child_by_field_name("left")
        {
            let targets = list_items(left);
            let values = list_items(parent);
            if targets.len() == values.len()
                && values
                    .iter()
                    .position(|v| same(*v, r))
                    .and_then(|i| targets.get(i))
                    .is_some_and(|t| t.kind() == "identifier" && self.text(*t) == "_")
            {
                return Ref::Read("");
            }
        }
        Ref::Use
    }

    /// The first statement after `stmt` in its statement list that writes
    /// `field` of the variable referenced by `refs`, or replaces the
    /// variable, with a plain `=`.
    fn kill(&self, refs: &[Node<'t>], stmt: Node<'t>, field: &str) -> Option<Node<'t>> {
        let list = stmt.parent().filter(|l| l.kind() == "statement_list")?;
        refs.iter()
            .filter_map(|r| match self.classify(*r) {
                Ref::Write(f, s) if f == field => Some(s),
                Ref::Reassign(s) => Some(s),
                _ => None,
            })
            .filter(|k| {
                k.start_byte() >= stmt.end_byte()
                    && k.parent().is_some_and(|p| same(p, list))
                    && k.child_by_field_name("operator")
                        .is_some_and(|o| o.kind() == "=")
            })
            .min_by_key(|k| k.start_byte())
    }

    /// Whether the reference `r` may see the config's `field`: it hands
    /// the config on, or reads that field.
    fn observes(&self, r: Node<'t>, field: &str) -> bool {
        match self.classify(r) {
            Ref::Use => true,
            Ref::Read(f) => f == field,
            Ref::Write(..) | Ref::Reassign(_) => false,
        }
    }

    /// Whether the local declared by `decl` is used after the weak setting
    /// in `stmt` (which ends at `after`) before a later write replaces
    /// `field` on every path.  `write` is set when the setting changes the
    /// config in place, so that what earlier uses took also sees it.
    fn local_reaches_use(
        &self,
        decl: Node<'t>,
        stmt: Node<'t>,
        after: usize,
        field: &str,
        write: bool,
    ) -> bool {
        let Some(refs) = uses_of(decl, self.code) else {
            return true;
        };
        let Some(scope) = super::go_cookie::decl_scope(decl) else {
            return true;
        };
        let in_loop = std::iter::successors(stmt.parent(), |p| p.parent())
            .take_while(|p| !same(*p, scope))
            .any(|p| p.kind() == "for_statement");
        // A return or jump between the setting and the replacing write may
        // reach a use without running the write.
        let kill = if in_loop {
            None
        } else {
            self.kill(&refs, stmt, field)
                .filter(|k| !between(stmt, *k).any(may_leave))
        };
        let before_kill = |at: usize| kill.is_none_or(|k| at < k.end_byte());
        // A copy of a `tls.Config` value taken before the setting keeps the
        // old value; the address of the variable or a method on it does not.
        let value = self.holds_value(decl);
        refs.iter().any(|r| {
            if !self.observes(*r, field) {
                return false;
            }
            // A closure may run whenever it is called, in this goroutine
            // or another.
            let closure = std::iter::successors(r.parent(), |p| p.parent())
                .take_while(|p| !same(*p, scope))
                .find(|p| p.kind() == "func_literal" && !inside(stmt, *p));
            in_loop
                || closure.is_some_and(|f| before_kill(f.start_byte()))
                || (r.start_byte() >= after && before_kill(r.start_byte()))
                || (write && r.end_byte() <= stmt.start_byte() && (!value || shares_variable(*r)))
        })
    }
}
