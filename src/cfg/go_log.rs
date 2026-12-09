//! Plain-text records written by the Go standard logger.
//!
//! The `log` package writes each record as text followed by a newline. A
//! request value with CR or LF can start a forged record. Payload positions
//! skip operands that cannot carry a line break: `%q` and `%x` of a plain
//! string, `%T`, quoted or encoded strings, and complete CR and LF removal.
use crate::cfg::{go_import_binding, node_str};
use tree_sitter::Node;

fn imported(operand: Node<'_>, code: &[u8], path: &str) -> bool {
    operand.kind() == "identifier"
        && node_str(operand, code)
            .and_then(go_import_binding)
            .is_some_and(|import| import.path == path)
}

fn member<'a, 'c>(expr: Node<'a>, code: &'c [u8]) -> Option<(Node<'a>, &'c str)> {
    if expr.kind() != "selector_expression" {
        return None;
    }
    Some((
        expr.child_by_field_name("operand")?,
        node_str(expr.child_by_field_name("field")?, code)?,
    ))
}

fn called<'a, 'c>(call: Node<'a>, code: &'c [u8]) -> Option<(Node<'a>, &'c str)> {
    if call.kind() != "call_expression" {
        return None;
    }
    member(call.child_by_field_name("function")?, code)
}

fn args_of(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    args.named_children(&mut args.walk())
        .filter(|arg| !arg.is_extra())
        .collect()
}

fn qualified(ty: Node<'_>, code: &[u8], path: &str, name: &str) -> bool {
    ty.kind() == "qualified_type"
        && ty
            .child_by_field_name("name")
            .and_then(|n| node_str(n, code))
            == Some(name)
        && ty
            .child_by_field_name("package")
            .and_then(|n| node_str(n, code))
            .and_then(go_import_binding)
            .is_some_and(|i| i.path == path)
}

fn pointer_to(ty: Node<'_>, code: &[u8], path: &str, name: &str) -> bool {
    ty.kind() == "pointer_type"
        && ty
            .named_child(0)
            .is_some_and(|t| qualified(t, code, path, name))
}

fn request_value(expr: Node<'_>, code: &[u8]) -> bool {
    expr.kind() == "identifier"
        && node_str(expr, code)
            .and_then(|name| crate::labels::go_local_binding(expr, name, code))
            .and_then(|b| b.parent()?.child_by_field_name("type"))
            .is_some_and(|ty| pointer_to(ty, code, "net/http", "Request"))
}

/// A standard process stream in a request handler is a plain-text record
/// destination. An ordinary console write in a CLI may be user-facing output.
fn in_request_handler(mut expr: Node<'_>, code: &[u8]) -> bool {
    while let Some(parent) = expr.parent() {
        if matches!(
            parent.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) && let Some(params) = parent.child_by_field_name("parameters")
            && params.named_children(&mut params.walk()).any(|p| {
                p.child_by_field_name("type")
                    .is_some_and(|ty| pointer_to(ty, code, "net/http", "Request"))
            })
        {
            return true;
        }
        expr = parent;
    }
    false
}

/// Initializer of an inferred short-declaration local. A value with a
/// concrete Go type cannot acquire a different type through reassignment.
fn inferred_initializer<'a>(ident: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    if ident.kind() != "identifier" {
        return None;
    }
    let binding = crate::labels::go_local_binding(ident, node_str(ident, code)?, code)?;
    let left = binding.parent()?;
    let stmt = left
        .parent()
        .filter(|s| s.kind() == "short_var_declaration")?;
    if crate::labels::go_local_binding(stmt, node_str(binding, code)?, code).is_some() {
        // A short declaration can also assign a previously declared interface.
        return None;
    }
    let right = stmt.child_by_field_name("right")?;
    if left.named_child_count() != right.named_child_count() {
        return None;
    }
    let pos = left
        .named_children(&mut left.walk())
        .position(|n| n == binding)?;
    right.named_child(pos.try_into().ok()?)
}

/// The predeclared `string` type, unless a local or a declaration in this
/// file binds the name to something else.
fn builtin_string(ty: Node<'_>, code: &[u8]) -> bool {
    ty.kind() == "type_identifier" && predeclared(ty, "string", code)
}

/// `name` at `node` refers to Go's predeclared identifier: nothing in an
/// enclosing scope or at the top level of this file declares it.
fn predeclared(node: Node<'_>, name: &str, code: &[u8]) -> bool {
    if node_str(node, code) != Some(name) || crate::labels::go_name_bound_locally(node, name, code)
    {
        return false;
    }
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    !root
        .named_children(&mut root.walk())
        .any(|decl| match decl.kind() {
            "function_declaration" => decl
                .child_by_field_name("name")
                .is_some_and(|n| node_str(n, code) == Some(name)),
            "type_declaration" | "var_declaration" | "const_declaration" => {
                decl.named_children(&mut decl.walk()).any(|spec| {
                    spec.children_by_field_name("name", &mut spec.walk())
                        .any(|n| node_str(n, code) == Some(name))
                })
            }
            _ => false,
        })
}

/// A call of the predeclared `len` or `cap`, whose result is an int.
fn builtin_length(expr: Node<'_>, code: &[u8]) -> bool {
    expr.kind() == "call_expression"
        && expr.child_by_field_name("function").is_some_and(|f| {
            f.kind() == "identifier" && (predeclared(f, "len", code) || predeclared(f, "cap", code))
        })
}

/// A named Go type can implement fmt.Formatter and emit arbitrary bytes even
/// for %q. Limit quoting proofs to expressions with a known plain string type.
fn plain_string(mut value: Node<'_>, code: &[u8]) -> bool {
    for _ in 0..4 {
        if value.kind() == "parenthesized_expression"
            && let Some(inner) = value.named_child(0)
        {
            value = inner;
            continue;
        }
        if value.kind() == "identifier"
            && let Some(binding) =
                node_str(value, code).and_then(|n| crate::labels::go_local_binding(value, n, code))
            && let Some(ty) = binding.parent().and_then(|p| p.child_by_field_name("type"))
        {
            return builtin_string(ty, code);
        }
        match inferred_initializer(value, code) {
            Some(initial) => value = initial,
            None => break,
        }
    }
    match value.kind() {
        "interpreted_string_literal" | "raw_string_literal" => return true,
        "binary_expression" => {
            return value
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "+")
                && ["left", "right"].iter().all(|f| {
                    value
                        .child_by_field_name(f)
                        .is_some_and(|side| plain_string(side, code))
                });
        }
        _ => {}
    }
    if let Some((recv, field)) = member(value, code) {
        // String fields of `net/http.Request` and of its `url.URL`.
        return match field {
            "Method" | "Host" | "RemoteAddr" | "RequestURI" | "Proto" | "Pattern" => {
                request_value(recv, code)
            }
            "Path" | "RawPath" | "RawQuery" | "Fragment" | "RawFragment" | "Scheme" | "Opaque" => {
                member(recv, code)
                    .is_some_and(|(req, url)| url == "URL" && request_value(req, code))
            }
            _ => false,
        };
    }
    let Some((recv, name)) = called(value, code) else {
        return false;
    };
    if matches!(
        name,
        "FormValue" | "PostFormValue" | "UserAgent" | "Referer" | "PathValue"
    ) && request_value(recv, code)
    {
        return true;
    }
    if name == "Get" {
        if let Some((req, "Header" | "Form" | "PostForm")) = member(recv, code) {
            return request_value(req, code);
        }
        if let Some((url, "Query")) = called(recv, code)
            && let Some((req, "URL")) = member(url, code)
        {
            return request_value(req, code);
        }
    }
    (name == "Getenv" && imported(recv, code, "os"))
        || (name == "Sprintf" && imported(recv, code, "fmt"))
}

fn digest_array(value: Node<'_>, code: &[u8]) -> bool {
    let call = inferred_initializer(value, code).unwrap_or(value);
    let Some((recv, name)) = called(call, code) else {
        return false;
    };
    match name {
        "Sum" => imported(recv, code, "crypto/sha1") || imported(recv, code, "crypto/md5"),
        "Sum224" | "Sum256" => imported(recv, code, "crypto/sha256"),
        "Sum384" | "Sum512" | "Sum512_224" | "Sum512_256" => imported(recv, code, "crypto/sha512"),
        _ => false,
    }
}

fn is_discard(expr: Node<'_>, code: &[u8]) -> bool {
    member(expr, code).is_some_and(|(pkg, field)| field == "Discard" && imported(pkg, code, "io"))
}

/// A `log.New(io.Discard, ...)` local whose every use is a print call on it
/// never writes a record. Any other use can replace its output.
fn discarded_logger(recv: Node<'_>, init: Node<'_>, code: &[u8]) -> bool {
    if !args_of(init).first().is_some_and(|w| is_discard(*w, code)) {
        return false;
    }
    let Some(name) = node_str(recv, code) else {
        return false;
    };
    let Some(binding) = crate::labels::go_local_binding(recv, name, code) else {
        return false;
    };
    let mut scope = binding;
    while let Some(parent) = scope.parent() {
        scope = parent;
        if matches!(
            scope.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            break;
        }
    }
    let mut work = vec![scope];
    let mut budget = 4096usize;
    while let Some(n) = work.pop() {
        let Some(left) = budget.checked_sub(1) else {
            return false;
        };
        budget = left;
        if n.kind() == "identifier"
            && n != binding
            && node_str(n, code) == Some(name)
            && crate::labels::go_local_binding(n, name, code) == Some(binding)
        {
            let printed = n
                .parent()
                .filter(|s| s.child_by_field_name("operand") == Some(n))
                .and_then(|s| Some((s, node_str(s.child_by_field_name("field")?, code)?)))
                .is_some_and(|(s, method)| {
                    is_print(method)
                        && s.parent()
                            .is_some_and(|c| c.child_by_field_name("function") == Some(s))
                });
            if !printed {
                return false;
            }
        }
        work.extend(n.named_children(&mut n.walk()));
    }
    true
}

fn is_print(name: &str) -> bool {
    matches!(
        name,
        "Printf"
            | "Print"
            | "Println"
            | "Fatalf"
            | "Fatal"
            | "Fatalln"
            | "Panicf"
            | "Panic"
            | "Panicln"
    )
}

/// The `log` package, `log.Default()`, or a `*log.Logger` from `log.New`,
/// a declared type, or a package variable of this file.
fn standard_logger(recv: Node<'_>, code: &[u8]) -> bool {
    if imported(recv, code, "log") {
        return true;
    }
    let constructed = |value: Node<'_>| {
        called(value, code).and_then(|(pkg, name)| {
            (matches!(name, "New" | "Default") && imported(pkg, code, "log")).then_some(name)
        })
    };
    if constructed(recv).is_some() {
        return !args_of(recv).first().is_some_and(|w| is_discard(*w, code));
    }
    if recv.kind() != "identifier" {
        return false;
    }
    let Some(name) = node_str(recv, code) else {
        return false;
    };
    if let Some(binding) = crate::labels::go_local_binding(recv, name, code) {
        if let Some(ty) = binding.parent().and_then(|p| p.child_by_field_name("type")) {
            return pointer_to(ty, code, "log", "Logger");
        }
        let Some(init) = inferred_initializer(recv, code) else {
            return false;
        };
        return match constructed(init) {
            Some("Default") => true,
            Some(_) => !discarded_logger(recv, init, code),
            None => false,
        };
    }
    package_logger(recv, name, code)
}

fn package_logger(recv: Node<'_>, name: &str, code: &[u8]) -> bool {
    let mut root = recv;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut found = false;
    for decl in root
        .named_children(&mut root.walk())
        .filter(|d| d.kind() == "var_declaration")
    {
        let mut specs = vec![decl];
        while let Some(n) = specs.pop() {
            if n.kind() != "var_spec" {
                specs.extend(n.named_children(&mut n.walk()));
                continue;
            }
            let names: Vec<_> = n.children_by_field_name("name", &mut n.walk()).collect();
            let Some(pos) = names
                .iter()
                .position(|id| node_str(*id, code) == Some(name))
            else {
                continue;
            };
            let typed = n
                .child_by_field_name("type")
                .is_some_and(|ty| pointer_to(ty, code, "log", "Logger"));
            let init = n
                .child_by_field_name("value")
                .and_then(|v| v.named_child(pos.try_into().ok()?));
            let logger = init.and_then(|v| called(v, code)).is_some_and(|(pkg, f)| {
                matches!(f, "New" | "Default") && imported(pkg, code, "log")
            }) && !init
                .is_some_and(|v| args_of(v).first().is_some_and(|w| is_discard(*w, code)));
            found = typed && init.is_none() || logger;
        }
    }
    found
}

/// The writer of a plain-text record: `log.Writer()`, or a standard stream
/// inside a request handler.
fn log_writer(expr: Node<'_>, code: &[u8]) -> bool {
    if let Some((recv, name)) = member(expr, code) {
        return matches!(name, "Stdout" | "Stderr")
            && imported(recv, code, "os")
            && in_request_handler(expr, code);
    }
    called(expr, code).is_some_and(|(recv, name)| name == "Writer" && imported(recv, code, "log"))
}

/// Resolve literal verb positions, including an explicit value index. Width
/// or precision taken from another operand needs separate argument tracking.
fn quoted_positions(format: Node<'_>, code: &[u8], values: &[Node<'_>]) -> Vec<bool> {
    let argument_count = values.len();
    let unproven = || vec![false; argument_count];
    if !matches!(
        format.kind(),
        "raw_string_literal" | "interpreted_string_literal"
    ) {
        return unproven();
    }
    let Some(literal) = node_str(format, code) else {
        return unproven();
    };
    if format.kind() == "interpreted_string_literal"
        && literal
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0] == b'\\' && matches!(pair[1], b'0'..=b'7' | b'x' | b'u' | b'U'))
    {
        return unproven();
    }
    let mut quoted = vec![true; argument_count];
    let mut operand = 0usize;
    let mut indexed = false;
    let mut chars = literal.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            continue;
        }
        if chars.next_if_eq(&'%').is_some() {
            continue;
        }
        while chars
            .next_if(|c| matches!(c, '#' | '0' | '+' | '-' | ' ') || c.is_ascii_digit())
            .is_some()
        {}
        if chars.next_if_eq(&'.').is_some() {
            while chars.next_if(char::is_ascii_digit).is_some() {}
        }
        if chars.next_if_eq(&'[').is_some() {
            let mut index = 0usize;
            while let Some(digit) = chars.next_if(char::is_ascii_digit) {
                let Some(next) = index
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(digit as usize - '0' as usize))
                else {
                    return unproven();
                };
                index = next;
            }
            if chars.next_if_eq(&']').is_none() || !(1..=argument_count).contains(&index) {
                return unproven();
            }
            indexed = true;
            operand = index - 1;
        }
        let Some(verb) = chars.next() else {
            return unproven();
        };
        if !verb.is_ascii_alphabetic() || operand >= argument_count {
            return unproven();
        }
        let value = values[operand];
        let safe = match verb {
            // fmt handles %T before consulting Formatter or Stringer.
            'T' => true,
            'q' => plain_string(value, code),
            'x' | 'X' => digest_array(value, code) || plain_string(value, code),
            _ => false,
        };
        // A second verb can render the same operand without quoting.
        quoted[operand] &= safe;
        operand += 1;
    }
    if !indexed {
        // fmt appends a diagnostic with the value of each unused operand.
        quoted[operand.min(argument_count)..].fill(false);
    }
    quoted
}

fn line_break(text: &str) -> u8 {
    match text {
        r#""\r""# | r#""\x0d""# | r#""\x0D""# | r#""\015""# => 1,
        r#""\n""# | r#""\x0a""# | r#""\x0A""# | r#""\012""# => 2,
        _ => 0,
    }
}

/// Literal replacement text must not reintroduce either record delimiter.
fn single_line_literal(node: Node<'_>, code: &[u8]) -> bool {
    let Some(text) = node_str(node, code) else {
        return false;
    };
    match node.kind() {
        "raw_string_literal" => !text.contains(['\r', '\n']),
        "interpreted_string_literal" => {
            let mut chars = text.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\'
                    && !matches!(chars.next(), Some('\\' | '"' | 't' | 'a' | 'b' | 'v' | 'f'))
                {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

/// Whether `ident` is a read-only use: not an assignment target, not an
/// increment or decrement, and not the operand of `&`.
fn read_only_use(ident: Node<'_>) -> bool {
    let mut child = ident;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            "parenthesized_expression" => child = parent,
            "expression_list" => {
                return !parent.parent().is_some_and(|stmt| {
                    stmt.kind() == "assignment_statement"
                        && stmt.child_by_field_name("left") == Some(parent)
                });
            }
            "inc_statement" | "dec_statement" => return false,
            "unary_expression" => {
                return !parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&");
            }
            _ => return true,
        }
    }
    true
}

/// The line breaks a `strings.NewReplacer` call removes. Every old string
/// must be a non-empty literal and every replacement a single-line literal,
/// so no replacement can reintroduce a delimiter and an empty pattern cannot
/// win over a delimiter at the same position.
fn replacer_breaks(call: Node<'_>, code: &[u8]) -> u8 {
    if !called(call, code)
        .is_some_and(|(pkg, name)| name == "NewReplacer" && imported(pkg, code, "strings"))
    {
        return 0;
    }
    let args = args_of(call);
    if args.is_empty() || !args.len().is_multiple_of(2) {
        return 0;
    }
    let mut removed = 0;
    for pair in args.chunks(2) {
        let literal_old = matches!(
            pair[0].kind(),
            "interpreted_string_literal" | "raw_string_literal"
        ) && node_str(pair[0], code).is_some_and(|t| t.len() > 2);
        if !literal_old || !single_line_literal(pair[1], code) {
            return 0;
        }
        removed |= node_str(pair[0], code).map_or(0, line_break);
    }
    removed
}

/// The `strings.NewReplacer` value of a replacer receiver: the call itself,
/// a local declared with `:=`, or a package variable of this file, when no
/// statement in the function or file assigns the name or takes its address.
fn replacer_value<'a>(recv: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    if recv.kind() == "call_expression" {
        return Some(recv);
    }
    if recv.kind() != "identifier" {
        return None;
    }
    let name = node_str(recv, code)?;
    let binding = crate::labels::go_local_binding(recv, name, code);
    let (value, mut scope) = match binding {
        Some(_) => (inferred_initializer(recv, code)?, recv),
        None => {
            let mut root = recv;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            (package_value(root, name, code)?, root)
        }
    };
    if binding.is_some() {
        while let Some(parent) = scope.parent() {
            scope = parent;
            if matches!(scope.kind(), "function_declaration" | "method_declaration") {
                break;
            }
        }
    }
    let mut work = vec![scope];
    let mut budget = 1usize << 16;
    while let Some(n) = work.pop() {
        budget = budget.checked_sub(1)?;
        if n.kind() == "identifier"
            && node_str(n, code) == Some(name)
            && crate::labels::go_local_binding(n, name, code) == binding
            && !read_only_use(n)
        {
            return None;
        }
        work.extend(n.named_children(&mut n.walk()));
    }
    Some(value)
}

/// The initializer of the single-name package variable `name` of this file.
fn package_value<'a>(root: Node<'a>, name: &str, code: &[u8]) -> Option<Node<'a>> {
    let mut found = None;
    for decl in root
        .named_children(&mut root.walk())
        .filter(|d| d.kind() == "var_declaration")
    {
        let mut specs = vec![decl];
        while let Some(n) = specs.pop() {
            if n.kind() != "var_spec" {
                specs.extend(n.named_children(&mut n.walk()));
                continue;
            }
            let names: Vec<_> = n.children_by_field_name("name", &mut n.walk()).collect();
            if names.len() == 1 && node_str(names[0], code) == Some(name) {
                found = n
                    .child_by_field_name("value")
                    .filter(|v| v.named_child_count() == 1)
                    .and_then(|v| v.named_child(0));
            }
        }
    }
    found
}

/// Return the unreplaced input and the set of delimiters removed from it.
fn removed_breaks<'a>(mut expr: Node<'a>, code: &'a [u8]) -> (Node<'a>, u8) {
    let mut removed = 0;
    for _ in 0..8 {
        let Some((recv, name)) = called(expr, code) else {
            break;
        };
        if name == "Replace" && !imported(recv, code, "strings") {
            let args = args_of(expr);
            let bits = replacer_value(recv, code).map_or(0, |v| replacer_breaks(v, code));
            if args.len() != 1 || bits == 0 {
                break;
            }
            removed |= bits;
            expr = args[0];
            continue;
        }
        if !matches!(name, "Replace" | "ReplaceAll") || !imported(recv, code, "strings") {
            break;
        }
        let args = args_of(expr);
        if !(name == "ReplaceAll" && args.len() == 3
            || name == "Replace" && args.len() == 4 && node_str(args[3], code) == Some("-1"))
        {
            break;
        }
        if !single_line_literal(args[2], code) {
            break;
        }
        removed |= node_str(args[1], code).map_or(0, line_break);
        expr = args[0];
    }
    (expr, removed)
}

fn single_rhs(stmt: Node<'_>) -> Option<Node<'_>> {
    let rhs = match stmt.kind() {
        "return_statement" => stmt.named_child(0)?,
        _ => stmt
            .child_by_field_name("right")
            .or_else(|| stmt.child_by_field_name("value"))?,
    };
    (rhs.named_child_count() == 1)
        .then(|| rhs.named_child(0))
        .flatten()
}

/// The single identifier a plain `=` assignment or a `:=` declaration
/// defines.
fn single_target<'a>(stmt: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    match stmt.kind() {
        "short_var_declaration" => {}
        "assignment_statement"
            if stmt
                .child_by_field_name("operator")
                .and_then(|op| node_str(op, code))
                == Some("=") => {}
        _ => return None,
    }
    stmt.child_by_field_name("left")
        .filter(|l| l.named_child_count() == 1)
        .and_then(|l| l.named_child(0))
        .filter(|t| t.kind() == "identifier")
}

/// Replacements in the statements directly before `stmt` that write the
/// local `ident` reads. Each earlier statement assigns that same local, so
/// no statement in between can replace or expose it. The walk follows
/// `name = replace(name, ...)` back to the declaration of the local.
fn previous_removed(stmt: Node<'_>, ident: Node<'_>, code: &[u8]) -> u8 {
    if ident.kind() != "identifier" || stmt.kind() == "return_statement" {
        return 0;
    }
    let Some(name) = node_str(ident, code) else {
        return 0;
    };
    let Some(binding) = crate::labels::go_local_binding(ident, name, code) else {
        return 0;
    };
    let mut removed = 0;
    let mut current = stmt;
    for _ in 0..8 {
        let mut previous = current.prev_named_sibling();
        while let Some(p) = previous
            && p.is_extra()
        {
            previous = p.prev_named_sibling();
        }
        let Some(previous) = previous else {
            break;
        };
        let Some(target) = single_target(previous, code) else {
            break;
        };
        if node_str(target, code) != Some(name) {
            break;
        }
        let Some((input, bits)) = single_rhs(previous).map(|rhs| removed_breaks(rhs, code)) else {
            break;
        };
        if previous.kind() == "short_var_declaration" {
            if target == binding {
                removed |= bits;
            }
            break;
        }
        if crate::labels::go_local_binding(target, name, code) != Some(binding) || bits == 0 {
            break;
        }
        removed |= bits;
        let same_local = input.kind() == "identifier"
            && node_str(input, code) == Some(name)
            && crate::labels::go_local_binding(input, name, code) == Some(binding);
        if !same_local {
            break;
        }
        current = previous;
    }
    removed
}

/// Attach a sanitizer to a definition or a return only when the whole value
/// is a recognized line-safe expression. A sibling operand may still carry
/// untrusted bytes.
pub(in crate::cfg) fn clean_definition(stmt: Node<'_>, code: &[u8]) -> bool {
    if !matches!(
        stmt.kind(),
        "assignment_statement" | "short_var_declaration" | "var_spec" | "return_statement"
    ) {
        return false;
    }
    if stmt.kind() == "assignment_statement"
        && stmt
            .child_by_field_name("operator")
            .and_then(|op| node_str(op, code))
            != Some("=")
    {
        return false;
    }
    let Some(value) = single_rhs(stmt) else {
        return false;
    };
    // A literal carries no taint, so there is nothing to clean.
    if matches!(
        value.kind(),
        "int_literal" | "float_literal" | "true" | "false" | "nil"
    ) {
        return false;
    }
    if line_safe(value, code) {
        return true;
    }
    let (input, removed) = removed_breaks(value, code);
    removed != 0 && removed | previous_removed(stmt, input, code) == 3
}

fn binary_parts<'a>(node: Node<'a>, code: &[u8], operator: &str) -> Option<(Node<'a>, Node<'a>)> {
    if node.kind() != "binary_expression"
        || node_str(node.child_by_field_name("operator")?, code)? != operator
    {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

fn return_value(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() != "return_statement" {
        return None;
    }
    let values = statement.named_child(0)?;
    (values.named_child_count() == 1)
        .then(|| values.named_child(0))
        .flatten()
}

fn delimiter_test(test: Node<'_>, parameter: &str, code: &[u8]) -> u8 {
    let Some((a, b)) = binary_parts(test, code, "==") else {
        return 0;
    };
    let rune = if node_str(a, code) == Some(parameter) {
        b
    } else if node_str(b, code) == Some(parameter) {
        a
    } else {
        return 0;
    };
    match node_str(rune, code) {
        Some(r"'\r'") => 1,
        Some(r"'\n'") => 2,
        _ => 0,
    }
}

/// A two-branch rune transform can drop or replace the delimiters while
/// returning each other rune unchanged. Reject additional paths or writes.
fn mapped_to_line(mapper: Node<'_>, code: &[u8]) -> Option<bool> {
    if mapper.kind() != "func_literal" {
        return None;
    }
    let params = mapper.child_by_field_name("parameters")?;
    if params.named_child_count() != 1 {
        return None;
    }
    let param = node_str(params.named_child(0)?.child_by_field_name("name")?, code)?;
    let body = mapper.child_by_field_name("body")?.named_child(0)?;
    if body.kind() != "statement_list" || body.named_child_count() != 2 {
        return None;
    }
    let guard = body.named_child(0)?;
    if guard.kind() != "if_statement"
        || guard.child_by_field_name("alternative").is_some()
        || guard.child_by_field_name("initializer").is_some()
    {
        return None;
    }
    let (a, b) = binary_parts(guard.child_by_field_name("condition")?, code, "||")?;
    if delimiter_test(a, param, code) | delimiter_test(b, param, code) != 3 {
        return None;
    }
    if node_str(return_value(body.named_child(1)?)?, code) != Some(param) {
        return None;
    }
    let branch = guard.child_by_field_name("consequence")?.named_child(0)?;
    if branch.named_child_count() != 1 {
        return None;
    }
    let value = return_value(branch.named_child(0)?)?;
    let replacement = node_str(value, code)?;
    let single = value.kind() == "rune_literal"
        && !matches!(replacement, r"'\r'" | r"'\n'")
        && replacement
            .strip_prefix('\'')?
            .strip_suffix('\'')?
            .chars()
            .count()
            == 1;
    Some(single || replacement == "-1")
}

/// The error of a template execution describes the template and the writer.
/// The data value is written to the destination, not formatted into the
/// error. A writer or a template method that returns an error built from its
/// input is not modelled.
fn template_execution(expr: Node<'_>, code: &[u8]) -> bool {
    let Some((_, method)) = called(expr, code) else {
        return false;
    };
    let arity = match method {
        "Execute" => 2,
        "ExecuteTemplate" => 3,
        _ => return false,
    };
    args_of(expr).len() == arity
        && ["html/template", "text/template"]
            .iter()
            .any(|path| crate::cfg::imports::go_file_imports(path))
}

/// A known quoted string, numeric value or encoded digest cannot supply CR or LF.
fn line_safe(expr: Node<'_>, code: &[u8]) -> bool {
    if removed_breaks(expr, code).1 == 3 {
        return true;
    }
    if matches!(
        expr.kind(),
        "int_literal" | "float_literal" | "true" | "false" | "nil"
    ) {
        return true;
    }
    if template_execution(expr, code) || builtin_length(expr, code) {
        return true;
    }
    let Some((recv, name)) = called(expr, code) else {
        return false;
    };
    if name == "Map" && imported(recv, code, "strings") {
        let args = args_of(expr);
        return args.len() == 2 && mapped_to_line(args[0], code) == Some(true);
    }
    if name == "Sprintf" && imported(recv, code, "fmt") {
        let args = args_of(expr);
        return args.split_first().is_some_and(|(format, values)| {
            matches!(
                format.kind(),
                "interpreted_string_literal" | "raw_string_literal"
            ) && quoted_positions(*format, code, values)
                .into_iter()
                .all(|safe| safe)
        });
    }
    (imported(recv, code, "strconv")
        && matches!(
            name,
            "Quote"
                | "QuoteToASCII"
                | "QuoteToGraphic"
                | "Itoa"
                | "FormatInt"
                | "FormatUint"
                | "FormatBool"
        ))
        || (imported(recv, code, "encoding/hex") && name == "EncodeToString")
        || (imported(recv, code, "net/url") && matches!(name, "QueryEscape" | "PathEscape"))
}

/// Payload positions of a plain-text log record written at `call`. `None`
/// when the call does not write a standard log record.
pub(in crate::cfg) fn payload(call: Node<'_>, code: &[u8]) -> Option<Vec<usize>> {
    let (recv, name) = called(call, code)?;
    let first = match name {
        _ if is_print(name) && standard_logger(recv, code) => 0,
        "Fprint" | "Fprintln" | "Fprintf" if imported(recv, code, "fmt") => 1,
        "WriteString" if imported(recv, code, "io") => 1,
        "WriteString" | "Write" if log_writer(recv, code) => 0,
        _ => return None,
    };
    let args = args_of(call);
    if args.len() <= first || (first == 1 && !log_writer(args[0], code)) {
        return None;
    }
    let mut positions = Vec::new();
    if name.ends_with('f') {
        let format = args[first];
        if !matches!(
            format.kind(),
            "interpreted_string_literal" | "raw_string_literal"
        ) && !line_safe(format, code)
        {
            positions.push(first);
        }
        let quoted = quoted_positions(format, code, &args[first + 1..]);
        for (offset, (arg, &is_quoted)) in args[first + 1..].iter().zip(&quoted).enumerate() {
            if !is_quoted && !line_safe(*arg, code) {
                positions.push(first + 1 + offset);
            }
        }
    } else {
        positions.extend((first..args.len()).filter(|&pos| !line_safe(args[pos], code)));
    }
    Some(positions)
}

/// A `fmt.Fprint*` or `io.WriteString` call whose writer is a log stream,
/// not an HTTP response.
pub(in crate::cfg) fn writes_log_stream(call: Node<'_>, code: &[u8]) -> bool {
    called(call, code).is_some_and(|(recv, name)| {
        (matches!(name, "Fprint" | "Fprintln" | "Fprintf") && imported(recv, code, "fmt")
            || name == "WriteString" && imported(recv, code, "io"))
            && args_of(call).first().is_some_and(|w| log_writer(*w, code))
    })
}
