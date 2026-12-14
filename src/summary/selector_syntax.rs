//! Recognize the complete declaration and body before projecting return edges.
//! A single SSA use can be a name, a computed expression, or a closure capture.

use super::{Selector, TRUE};
use crate::cfg::{BodyCfg, CalleeNesting};
use crate::summary::SinkSiteLocator;
use crate::symbol::Lang;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Returns the exact support of each returned formal, or declines the whole
/// proof if a statement, binding, or exit falls outside the selector grammar.
pub(crate) fn extract(
    locator: &SinkSiteLocator<'_>,
    span: (usize, usize),
    params: &[String],
    lang: Lang,
) -> Option<Selector> {
    if !(1..=64).contains(&params.len()) || span.0 >= span.1 || span.1 > locator.bytes.len() {
        return None;
    }
    let function = locator
        .tree
        .root_node()
        .named_descendant_for_byte_range(span.0, span.1)?;
    if function.has_error() || function.byte_range() != (span.0..span.1) {
        return None;
    }
    let (name, selector) = prove(function, locator.bytes, params, lang)?;
    stable_binding(locator.tree.root_node(), locator.bytes, name, lang)?;
    Some(selector)
}

/// The caller has already checked the exact local binding and the primitive
/// types. Reuse the body proof without depending on adaptive return narrowing.
pub(crate) fn reads_cpp_pointer_parameters(
    function: Node<'_>,
    source: &[u8],
    params: &[String],
    pointer_params: &[bool],
) -> bool {
    (1..=64).contains(&params.len())
        && prove(function, source, params, Lang::Cpp).is_some_and(|(_, selector)| {
            selector
                .returns
                .iter()
                .all(|&(position, _)| pointer_params.get(position) == Some(&true))
        })
}

fn prove<'tree>(
    function: Node<'tree>,
    source: &[u8],
    params: &[String],
    lang: Lang,
) -> Option<(Node<'tree>, Selector)> {
    let mut proof = Proof {
        params,
        lang,
        bytes: source,
        allowed: 0,
        guards: Vec::new(),
        tested: [0; 3],
        returned: [0; 64],
    };
    let (name, list) = declaration(function, lang)?;
    proof.signature(function, list)?;
    let tail = matches!(lang, Lang::Rust | Lang::Ruby);
    let remaining = proof.walk(function.child_by_field_name("body")?, u8::MAX, 32, tail)?;
    if remaining != 0 || proof.guards.is_empty() {
        return None;
    }
    Some((
        name,
        Selector {
            arity: params.len(),
            guards: proof.guards,
            returns: proof
                .returned
                .into_iter()
                .enumerate()
                .filter(|&(_, bits)| bits != 0)
                .collect(),
        },
    ))
}

struct Proof<'a> {
    params: &'a [String],
    bytes: &'a [u8],
    lang: Lang,
    /// Formal positions eligible for truth tests.
    allowed: u64,
    guards: Vec<usize>,
    /// Valuations that have already tested each guard, including at joins.
    tested: [u8; 3],
    returned: [u8; 64],
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    (node.named_child_count() == 1)
        .then(|| node.named_child(0))
        .flatten()
}

fn unparen(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(
        node.kind(),
        "parenthesized_expression" | "parenthesized_statements"
    ) {
        node = only_child(node)?;
    }
    Some(node)
}

fn direct_child(node: Node<'_>, kind: &str) -> bool {
    let mut c = node.walk();
    node.children(&mut c).any(|n| n.kind() == kind)
}

fn c_declarator(mut node: Node<'_>) -> Option<Node<'_>> {
    // C/C++ pointer and reference declarators can wrap both the function
    // name and parameter names. No arrays, packs or nested function types.
    for _ in 0..8 {
        node = match node.kind() {
            "pointer_declarator" => node.child_by_field_name("declarator")?,
            "reference_declarator" => only_child(node)?,
            _ => return Some(node),
        };
    }
    None
}

fn declaration(function: Node<'_>, lang: Lang) -> Option<(Node<'_>, Node<'_>)> {
    let parent = function.parent()?;
    match (lang, function.kind(), parent.kind()) {
        (Lang::Python, "function_definition", "module") if function.child(0)?.kind() == "def" => {}
        (
            Lang::JavaScript | Lang::TypeScript,
            "function_declaration",
            "program" | "export_statement",
        ) if function.child(0)?.kind() == "function"
            && (parent.kind() == "program" || parent.parent()?.kind() == "program") => {}
        (Lang::Rust, "function_item", "source_file")
            if !direct_child(function, "function_modifiers")
                && !function
                    .prev_named_sibling()
                    .is_some_and(|n| n.kind() == "attribute_item") => {}
        (Lang::Go, "function_declaration", "source_file") => {}
        (Lang::Ruby, "method", "program") => {}
        (Lang::Php, "function_definition", "program")
            if !direct_child(function, "reference_modifier")
                && !direct_child(function, "attribute_list") => {}
        (Lang::Java, "method_declaration", "class_body") => {
            let modifiers = function.named_child(0)?;
            if modifiers.kind() != "modifiers"
                || !direct_child(modifiers, "static")
                || parent.parent()?.kind() != "class_declaration"
                || parent.parent()?.parent()?.kind() != "program"
            {
                return None;
            }
            let mut c = modifiers.walk();
            if modifiers.children(&mut c).any(|n| {
                !matches!(
                    n.kind(),
                    "static" | "private" | "protected" | "public" | "final"
                )
            }) {
                return None;
            }
        }
        (Lang::C | Lang::Cpp, "function_definition", "translation_unit") => {
            let d = c_declarator(function.child_by_field_name("declarator")?)?;
            let name = d.child_by_field_name("declarator")?;
            if d.kind() != "function_declarator" || name.kind() != "identifier" {
                return None;
            }
            return Some((name, d.child_by_field_name("parameters")?));
        }
        _ => return None,
    }
    Some((
        function.child_by_field_name("name")?,
        function.child_by_field_name("parameters")?,
    ))
}

fn bare_call(name: Node<'_>, lang: Lang) -> bool {
    let Some(parent) = name.parent() else {
        return false;
    };
    let (kind, field) = match lang {
        Lang::Java => ("method_invocation", "name"),
        Lang::Ruby => ("call", "method"),
        Lang::Python => ("call", "function"),
        Lang::Php => ("function_call_expression", "function"),
        _ => ("call_expression", "function"),
    };
    parent.kind() == kind
        && parent.child_by_field_name(field) == Some(name)
        && parent.child_by_field_name("receiver").is_none()
        && parent.child_by_field_name("object").is_none()
}

/// A second binding anywhere in the file is enough to withhold the proof.
/// This includes bindings in an enclosing scope whose definition is absent
/// from the caller's SSA, and import globs that can introduce unstated names.
fn stable_binding(root: Node<'_>, bytes: &[u8], name: Node<'_>, lang: Lang) -> Option<()> {
    if root.has_error() {
        return None;
    }
    let source = std::str::from_utf8(bytes).ok()?;
    let wildcard = match lang {
        Lang::Python => "wildcard_import",
        Lang::Rust => "use_wildcard",
        _ => "",
    };
    if !wildcard.is_empty()
        && source.match_indices('*').any(|(i, _)| {
            root.named_descendant_for_byte_range(i, i + 1)
                .is_some_and(|n| n.kind() == wildcard)
        })
    {
        return None;
    }
    if matches!(lang, Lang::JavaScript | Lang::TypeScript)
        && (source.match_indices('\\').any(|(start, _)| {
            root.named_descendant_for_byte_range(start, start + 1)
                .is_some_and(|n| n.kind() == "identifier")
        }) || source.match_indices("with").any(|(start, _)| {
            root.named_descendant_for_byte_range(start, start + "with".len())
                .is_some_and(|n| n.kind() == "with_statement")
        }))
    {
        return None;
    }
    // Ruby aliases can use quoted or interpolated symbols, so checking
    // identifier spellings cannot establish that an alias leaves this name alone.
    if lang == Lang::Ruby
        && ["alias", "undef"].into_iter().any(|keyword| {
            source.match_indices(keyword).any(|(start, _)| {
                root.named_descendant_for_byte_range(start, start + keyword.len())
                    .is_some_and(|node| node.kind() == keyword)
            })
        })
    {
        return None;
    }
    // PHP function names are case-insensitive, and lowering can discard the
    // namespace context of a bare call.
    if lang == Lang::Php {
        let mut cursor = root.walk();
        if root
            .named_children(&mut cursor)
            .any(|n| n.kind() == "namespace_definition")
        {
            return None;
        }
    }
    let folded;
    let source = if lang == Lang::Php {
        folded = source.to_ascii_lowercase();
        &folded
    } else {
        source
    };
    let word = source.get(name.byte_range())?;
    let word = word
        .strip_prefix("r#")
        .filter(|_| lang == Lang::Rust)
        .unwrap_or(word);
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    for (start, _) in source.match_indices(word) {
        let end = start + word.len();
        if source[..start].ends_with(ident) || source[end..].starts_with(ident) {
            continue;
        }
        let node = root.named_descendant_for_byte_range(start, end)?;
        if node == name {
            continue;
        }
        let is_spelling = node.byte_range() == (start..end)
            || (lang == Lang::Rust
                && node.end_byte() == end
                && source.get(node.start_byte()..start) == Some("r#"))
            || (lang == Lang::Ruby
                && node.kind() == "simple_symbol"
                && node.end_byte() == end
                && source.get(node.start_byte()..start) == Some(":"));
        if is_spelling
            && matches!(
                node.kind(),
                "identifier"
                    | "shorthand_property_identifier_pattern"
                    | "type_identifier"
                    | "property_identifier"
                    | "field_identifier"
                    | "package_identifier"
                    | "name"
                    | "simple_symbol"
            )
            && !bare_call(node, lang)
        {
            return None;
        }
    }
    Some(())
}

/// Mark calls for which the caller independently proves a single module-level
/// binding. File-wide import resolution alone does not account for captures.
pub(crate) fn mark_direct_import_calls(
    bodies: &mut [BodyCfg],
    root: Node<'_>,
    bytes: &[u8],
    lang: Lang,
    local_imports: &HashMap<String, String>,
) {
    if !matches!(lang, Lang::Python | Lang::JavaScript | Lang::TypeScript)
        || local_imports.is_empty()
    {
        return;
    }
    let candidates: HashSet<_> = bodies
        .iter()
        .flat_map(|body| body.graph.node_weights())
        .filter(|info| {
            (2..=8).contains(&info.call.arg_bool_literals.len())
                && info.call.receiver.is_none()
                && info.call.callee_nesting == CalleeNesting::Own
                && info.call.outer_callee.is_none()
        })
        .filter_map(|info| info.call.callee.as_deref())
        .filter(|name| local_imports.contains_key(*name))
        .collect();
    if candidates.is_empty() {
        return;
    }
    let mut imports = HashSet::new();
    let mut cursor = root.walk();
    for node in root.named_children(&mut cursor) {
        let mut cursor = node.walk();
        let sites = match (lang, node.kind()) {
            (Lang::Python, "import_from_statement")
                if node
                    .child_by_field_name("module_name")
                    .is_some_and(|n| n.kind() == "dotted_name") =>
            {
                node.children_by_field_name("name", &mut cursor)
                    .filter_map(|n| (n.kind() == "dotted_name").then(|| only_child(n)).flatten())
                    .collect::<Vec<_>>()
            }
            (Lang::JavaScript | Lang::TypeScript, "import_statement")
                if !direct_child(node, "type") =>
            {
                let Some(clause) = node
                    .named_children(&mut cursor)
                    .find(|n| n.kind() == "import_clause")
                else {
                    continue;
                };
                let mut cursor = clause.walk();
                let Some(specifiers) = clause
                    .named_children(&mut cursor)
                    .find(|n| n.kind() == "named_imports")
                else {
                    continue;
                };
                let mut cursor = specifiers.walk();
                specifiers
                    .named_children(&mut cursor)
                    .filter(|n| {
                        n.kind() == "import_specifier"
                            && !direct_child(*n, "type")
                            && n.child_by_field_name("alias").is_none()
                    })
                    .filter_map(|n| n.child_by_field_name("name"))
                    .collect::<Vec<_>>()
            }
            _ => continue,
        };
        for site in sites {
            if site.kind() == "identifier"
                && let Ok(name) = site.utf8_text(bytes)
                && candidates.contains(name)
                && stable_binding(root, bytes, site, lang).is_some()
            {
                imports.insert(name);
            }
        }
    }
    if imports.is_empty() {
        return;
    }
    for body in bodies {
        for info in body.graph.node_weights_mut() {
            info.selector_direct_import = info
                .call
                .callee
                .as_deref()
                .is_some_and(|name| imports.contains(name));
        }
    }
}

impl Proof<'_> {
    fn name(&self, node: Node<'_>) -> Option<&str> {
        let text = node.utf8_text(self.bytes).ok()?;
        match (self.lang, node.kind()) {
            (Lang::Php, "variable_name") => text.strip_prefix('$'),
            (Lang::Php, _) => None,
            (_, "identifier") => Some(text),
            _ => None,
        }
    }

    fn formal(&self, node: Node<'_>) -> Option<usize> {
        let name = self.name(node)?;
        self.params.iter().position(|p| p == name)
    }

    // C++ can invoke a copying constructor or conversion even on a bare
    // return. Restrict object types to standard strings. Volatile reads and
    // parameter attributes may carry effects in either C language.
    fn plain_c_type(&self, decl: Node<'_>) -> Option<()> {
        let mut c = decl.walk();
        for n in decl.named_children(&mut c) {
            match n.kind() {
                "attribute_specifier" | "attribute_declaration" => return None,
                "type_qualifier" if n.utf8_text(self.bytes).ok()? != "const" => return None,
                _ => {}
            }
        }
        if self.lang == Lang::Cpp {
            let ty = decl.child_by_field_name("type")?;
            if !matches!(ty.kind(), "primitive_type" | "sized_type_specifier")
                && !matches!(
                    ty.utf8_text(self.bytes).ok()?,
                    "std::string" | "std::string_view"
                )
            {
                return None;
            }
        }
        Some(())
    }

    /// Validate flattened formal positions against their original binding
    /// syntax. Defaults, rest arguments and destructuring change that mapping.
    fn signature(&mut self, function: Node<'_>, list: Node<'_>) -> Option<()> {
        if matches!(self.lang, Lang::C | Lang::Cpp) {
            self.plain_c_type(function)?;
        }
        if direct_child(list, "...") {
            return None;
        }
        let mut position = 0;
        let mut cursor = list.walk();
        for param in list.named_children(&mut cursor) {
            let ty = param
                .child_by_field_name("type")
                .and_then(|n| n.utf8_text(self.bytes).ok());
            let (name, guard) = match (self.lang, param.kind()) {
                (Lang::Go, "parameter_declaration") => {
                    // A single Go declaration can bind several positions.
                    let mut c = param.walk();
                    let first = position;
                    for n in param.children_by_field_name("name", &mut c) {
                        self.bind(position, n, ty == Some("bool"))?;
                        position += 1;
                    }
                    if first == position {
                        return None;
                    }
                    continue;
                }
                (Lang::C | Lang::Cpp, "parameter_declaration") => {
                    self.plain_c_type(param)?;
                    let d = param.child_by_field_name("declarator")?;
                    let guard =
                        d.kind() == "identifier" && matches!(ty, Some("bool" | "_Bool" | "int"));
                    (c_declarator(d)?, guard)
                }
                (Lang::Java, "formal_parameter") => {
                    (param.child_by_field_name("name")?, ty == Some("boolean"))
                }
                (Lang::Rust, "parameter") => {
                    (param.child_by_field_name("pattern")?, ty == Some("bool"))
                }
                (Lang::Php, "simple_parameter")
                    if param.child_by_field_name("default_value").is_none()
                        && !direct_child(param, "reference_modifier")
                        && !direct_child(param, "attribute_list") =>
                {
                    (param.child_by_field_name("name")?, true)
                }
                (Lang::TypeScript, "required_parameter")
                    if param.child_by_field_name("value").is_none()
                        && !direct_child(param, "decorator") =>
                {
                    (param.child_by_field_name("pattern")?, true)
                }
                (Lang::Python, "typed_parameter") => (param.named_child(0)?, true),
                (Lang::Python | Lang::JavaScript | Lang::Ruby, "identifier") => (param, true),
                _ => return None,
            };
            self.bind(position, name, guard)?;
            position += 1;
        }
        (position == self.params.len()).then_some(())
    }

    fn bind(&mut self, position: usize, name: Node<'_>, guard: bool) -> Option<()> {
        // Checking the first matching index also excludes duplicate names.
        if self.formal(name)? != position {
            return None;
        }
        if guard {
            self.allowed |= 1 << position;
        }
        Some(())
    }

    fn branch_mask(&mut self, mut condition: Node<'_>, active: u8) -> Option<u8> {
        if condition.kind() == "condition_clause" {
            condition = only_child(condition)?;
        }
        condition = unparen(condition)?;
        let negated = matches!(
            condition.kind(),
            "unary" | "unary_expression" | "unary_op_expression" | "not_operator"
        );
        if negated {
            if !matches!(condition.child(0)?.kind(), "!" | "not") {
                return None;
            }
            condition = unparen(only_child(condition)?)?;
        }
        let index = self.formal(condition)?;
        if self.allowed & (1 << index) == 0 {
            return None;
        }
        let slot = self
            .guards
            .iter()
            .position(|&p| p == index)
            .unwrap_or_else(|| {
                self.guards.push(index);
                self.guards.len() - 1
            });
        let mask = *TRUE.get(slot)?;
        if self.tested[slot] & active != 0 {
            return None;
        }
        self.tested[slot] |= active;
        Some(if negated { !mask } else { mask })
    }

    fn value(&mut self, node: Node<'_>, active: u8, depth: u8) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        let node = unparen(node)?;
        match node.kind() {
            "ternary_expression" | "conditional_expression" | "conditional"
                if node.named_child_count() == 3 =>
            {
                // Python puts the selected value before the condition.
                let (test, yes) = if self.lang == Lang::Python {
                    (1, 0)
                } else {
                    (0, 1)
                };
                let mask = self.branch_mask(node.named_child(test)?, active)?;
                self.value(node.named_child(yes)?, active & mask, depth)?;
                self.value(node.named_child(2)?, active & !mask, depth)?;
            }
            "if_expression" | "if" | "unless" => {
                // An explicit return of an if-expression cannot fall through.
                if self.walk(node, active, depth, true)? != 0 {
                    return None;
                }
            }
            _ => self.returned[self.formal(node)?] |= active,
        }
        Some(())
    }

    /// Return the valuations that fall through the statement. Only a final
    /// expression in a Rust or Ruby return position contributes a value.
    fn walk(&mut self, node: Node<'_>, mut active: u8, depth: u8, tail: bool) -> Option<u8> {
        let depth = depth.checked_sub(1)?;
        if active == 0 {
            return None;
        }
        match node.kind() {
            "block" | "statement_block" | "compound_statement" | "statement_list"
            | "body_statement" | "then" | "else" | "else_clause" | "colon_block" => {
                let mut c = node.walk();
                let mut statements = node
                    .named_children(&mut c)
                    .filter(|n| !matches!(n.kind(), "comment" | "line_comment" | "block_comment"))
                    .peekable();
                while let Some(stmt) = statements.next() {
                    active = self.walk(stmt, active, depth, tail && statements.peek().is_none())?;
                }
                Some(active)
            }
            "expression_statement" if self.lang == Lang::Rust => self.walk(
                only_child(node)?,
                active,
                depth,
                tail && !direct_child(node, ";"),
            ),
            "if_statement" | "if_expression" | "if" | "elsif" | "unless" | "if_modifier"
            | "unless_modifier" => {
                // Python elif and PHP elseif are siblings of the final else.
                // A taken arm falls through to the next statement, never to
                // the next test in this chain.
                let mut left = 0;
                let mut expected = 1;
                let mut c = node.walk();
                let alternatives = node.children_by_field_name("alternative", &mut c);
                for arm in std::iter::once(node).chain(alternatives) {
                    expected += 1;
                    if arm != node && !matches!(arm.kind(), "elif_clause" | "else_if_clause") {
                        left |= self.walk(arm, active, depth, tail)?;
                        active = 0;
                        continue;
                    }
                    if arm != node && arm.named_child_count() != 2 {
                        return None;
                    }
                    let cond = arm.child_by_field_name("condition")?;
                    let yes = arm
                        .child_by_field_name("consequence")
                        .or_else(|| arm.child_by_field_name("body"))?;
                    let mut mask = self.branch_mask(cond, active)?;
                    if matches!(arm.kind(), "unless" | "unless_modifier") {
                        mask = !mask;
                    }
                    left |= self.walk(yes, active & mask, depth, tail)?;
                    active &= !mask;
                }
                // Reject unaccounted statements such as Go initializers.
                (node.named_child_count() == expected).then_some(left | active)
            }
            "return_statement" | "return_expression" | "return" => {
                let mut value = only_child(node)?;
                // A Go/Ruby return wraps even a single value in a list.
                // In Python a trailing comma means a one-element tuple.
                if matches!(
                    (self.lang, value.kind()),
                    (Lang::Go, "expression_list") | (Lang::Ruby, "argument_list")
                ) && value.child_count() == 1
                {
                    value = only_child(value)?;
                }
                self.value(value, active, depth)?;
                Some(0)
            }
            _ if tail => {
                self.value(node, active, depth)?;
                Some(0)
            }
            _ => None,
        }
    }
}

#[test]
fn selector_requires_an_unambiguous_declaration() {
    let js = "function pick(a,x,y){if(a) return x; return y;}";
    let py = "def pick(a,x,y):\n    if a: return x\n    return y";
    let c = "int pick(int a,int x,int y){if(a) return x; return y;}";
    for (lang, decl, tail, accepted) in [
        (Lang::Python, py, "pick = other", false),
        (Lang::Python, py, "from helpers import other as pick", false),
        (Lang::Python, py, "from helpers import *", false),
        (
            Lang::Python,
            py,
            "def reset():\n    global pick\n    pick = other",
            false,
        ),
        (
            Lang::Python,
            py,
            "picked = pick(False, x, y) # pick = other",
            true,
        ),
        (
            Lang::JavaScript,
            js,
            "function reset(){ pick = other; }",
            false,
        ),
        (Lang::JavaScript, js, "({pick} = helpers);", false),
        (Lang::TypeScript, js, "pick = other;", false),
        (
            Lang::JavaScript,
            js,
            "const picked = pick(true, x, y);",
            true,
        ),
        (Lang::C, c, "#define pick other", false),
        (Lang::Cpp, c, "#define pick(a,x,y) (x)", false),
        (Lang::Cpp, c, "#define picked other", true),
    ] {
        let grammar = match lang {
            Lang::Python => tree_sitter_python::LANGUAGE,
            Lang::JavaScript => tree_sitter_javascript::LANGUAGE,
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
            Lang::C => tree_sitter_c::LANGUAGE,
            Lang::Cpp => tree_sitter_cpp::LANGUAGE,
            _ => unreachable!(),
        };
        let code = format!("{decl}\n{tail}\n");
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar.into()).unwrap();
        let tree = parser.parse(&code, None).unwrap();
        assert!(!tree.root_node().has_error(), "{code}");
        let locator = SinkSiteLocator {
            tree: &tree,
            bytes: code.as_bytes(),
            file_rel: "test",
            package_prefix_len: 0,
        };
        let params = ["a", "x", "y"].map(String::from);
        assert_eq!(
            extract(&locator, (0, decl.len()), &params, lang).is_some(),
            accepted,
            "{code}"
        );
    }
}
