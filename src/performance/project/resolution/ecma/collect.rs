use super::*;

pub(super) fn bindings(root: Node<'_>, bytes: &[u8]) -> Option<EcmaBindings> {
    if root.kind() != "program" || root.has_error() || root.descendant_count() > 131_072 {
        return None;
    }
    let mut index = Collector {
        bytes,
        names: EcmaBindings::default(),
        writes: Vec::new(),
    };
    index.visit(root, root, root, 96)?;
    // Resolve writes only after collecting declarations. A later declaration
    // can shadow a helper throughout a block, even inside an earlier closure.
    let writes = std::mem::take(&mut index.writes);
    for &write in &writes {
        if matches!(write.kind(), "member_expression" | "subscript_expression") {
            index.member_write(write)?;
        }
    }
    for write in writes {
        if !matches!(
            write.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        ) {
            continue;
        }
        let binding = index.names.lookup(write, text(write, bytes));
        let scope = binding.map_or(root, |(s, _)| s);
        index.bind(scope, write, Binding::Unknown)?;
    }
    index.names.complete = true;
    index.names.collect_exports(root, bytes);
    Some(index.names)
}

struct Collector<'s, 't> {
    bytes: &'s [u8],
    names: EcmaBindings,
    writes: Vec<Node<'t>>,
}

impl<'t> Collector<'_, 't> {
    fn bind(&mut self, scope: Node<'t>, name: Node<'t>, binding: Binding) -> Option<()> {
        let name = text(name, self.bytes);
        if name.is_empty() || name.contains('\\') || name.len() > 256 {
            return None;
        }
        self.names
            .scopes
            .entry(scope.id())
            .or_default()
            .entry(name.into())
            .and_modify(|old| *old = Binding::Unknown)
            .or_insert(binding);
        Some(())
    }

    // Destructured names can mask an import but do not identify a unique
    // argument. None denotes assignment to an existing binding.
    fn pattern(&mut self, scope: Option<Node<'t>>, pattern: Node<'t>) -> Option<()> {
        let mut stack = vec![pattern];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "identifier" | "shorthand_property_identifier_pattern" => {
                    if let Some(scope) = scope {
                        self.bind(scope, node, Binding::Unknown)?;
                    } else {
                        self.writes.push(node);
                    }
                }
                "assignment_pattern" | "object_assignment_pattern" => {
                    stack.push(node.child_by_field_name("left")?)
                }
                "pair_pattern" => stack.push(node.child_by_field_name("value")?),
                "array_pattern"
                | "object_pattern"
                | "rest_pattern"
                | "parenthesized_expression" => stack.extend(children(node)),
                "member_expression" | "subscript_expression" => self.writes.push(node),
                "as_expression" | "non_null_expression" => stack.push(children(node).next()?),
                _ => {}
            }
        }
        Some(())
    }

    // Follow const aliases at their own declaration sites. Keep the original
    // parameter or const binding so the effect walk can attribute the write.
    fn member_write(&mut self, mut node: Node<'t>) -> Option<()> {
        let mut member = None;
        for _ in 0..24 {
            node = peel(node);
            match node.kind() {
                "member_expression" | "subscript_expression" => {
                    member = node
                        .child_by_field_name("property")
                        .map(|n| text(n, self.bytes))
                        .or_else(|| literal(node.child_by_field_name("index")?, self.bytes));
                    node = node.child_by_field_name("object")?;
                }
                "identifier" => {
                    let name = text(node, self.bytes);
                    if let Some(decl) = self.names.declaration(node, self.bytes, name) {
                        self.names.modified.insert(decl.start_byte());
                        if decl.kind() == "variable_declarator"
                            && let Some(value) = decl.child_by_field_name("value")
                        {
                            node = value;
                            continue;
                        }
                    } else if let Some((scope, Binding::Import { .. })) =
                        self.names.lookup(node, name)
                    {
                        self.bind(scope, node, Binding::Unknown)?;
                    } else if self.names.lookup(node, name).is_none() && name.len() <= 256 {
                        let changed = &mut self.names.modified_globals;
                        if matches!(name, "globalThis" | "window" | "global") {
                            if let Some(member) = member.filter(|s| s.len() <= 256) {
                                changed.insert(member.into());
                            }
                            if member.is_none() || member == Some("fetch") {
                                changed.extend(["window", "globalThis", "fetch"].map(String::from));
                            }
                        } else {
                            changed.insert(name.into());
                        }
                    }
                    return Some(());
                }
                _ => return Some(()),
            }
        }
        None
    }

    fn declare(&mut self, scope: Node<'t>, pattern: Node<'t>, decl: Node<'t>) -> Option<()> {
        if pattern.kind() == "identifier" {
            self.bind(scope, pattern, Binding::Declaration(span(decl)))
        } else {
            self.pattern(Some(scope), pattern)
        }
    }

    fn visit(
        &mut self,
        node: Node<'t>,
        mut block: Node<'t>,
        mut function: Node<'t>,
        depth: u8,
    ) -> Option<()> {
        let next = depth.checked_sub(1)?;
        match node.kind() {
            "import_statement" => return self.imports(block, node),
            "statement_block" | "switch_body" | "for_statement" => block = node,
            "catch_clause" => {
                block = node;
                if let Some(pattern) = node.child_by_field_name("parameter") {
                    self.pattern(Some(block), pattern)?;
                }
            }
            "for_in_statement" => {
                block = node;
                let left = node.child_by_field_name("left")?;
                match node.child_by_field_name("kind").map(|k| k.kind()) {
                    Some("const") => self.declare(block, left, node)?,
                    Some("var") => self.pattern(Some(function), left)?,
                    Some(_) => self.pattern(Some(block), left)?,
                    None => self.pattern(None, left)?,
                }
            }
            "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "generator_function"
            | "method_definition"
            | "arrow_function" => {
                if let Some(name) = node.child_by_field_name("name") {
                    match node.kind() {
                        "function_declaration" | "generator_function_declaration" => {
                            self.declare(block, name, node)?
                        }
                        "function_expression" | "generator_function" => {
                            self.declare(node, name, node)?
                        }
                        _ => {}
                    }
                }
                function = node;
                block = node;
                for param in node
                    .child_by_field_name("parameters")
                    .into_iter()
                    .flat_map(children)
                    .chain(node.child_by_field_name("parameter"))
                {
                    let pattern = param.child_by_field_name("pattern").unwrap_or(param);
                    self.declare(node, pattern, param)?;
                }
            }
            "variable_declarator" => {
                let decl = node.parent()?;
                let name = node.child_by_field_name("name")?;
                if decl
                    .child_by_field_name("kind")
                    .is_some_and(|k| k.kind() == "const")
                {
                    if block.kind() == "program"
                        && let Some(module) = require(node, self.bytes)
                    {
                        self.require(block, name, module)?;
                    } else {
                        self.declare(block, name, node)?;
                    }
                } else {
                    let owner = if decl.kind() == "variable_declaration" {
                        function
                    } else {
                        block
                    };
                    self.pattern(Some(owner), name)?;
                }
            }
            "class_declaration"
            | "abstract_class_declaration"
            | "function_signature"
            | "type_alias_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "internal_module" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.bind(block, name, Binding::Unknown)?;
                }
            }
            "type_parameter" => {
                if let Some(name) = node.child_by_field_name("name")
                    && matches!(text(name, self.bytes), "Array" | "ReadonlyArray")
                {
                    let owner = node.parent()?.parent()?;
                    self.bind(owner, name, Binding::Unknown)?;
                }
            }
            "class" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.bind(node, name, Binding::Unknown)?;
                }
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                self.pattern(None, node.child_by_field_name("left")?)?
            }
            "update_expression" => self.pattern(None, node.child_by_field_name("argument")?)?,
            "unary_expression" if has(node, "delete") => {
                self.pattern(None, node.child_by_field_name("argument")?)?
            }
            "with_statement" => return None,
            "call_expression"
                if node
                    .child_by_field_name("function")
                    .is_some_and(|f| text(f, self.bytes) == "eval") =>
            {
                return None;
            }
            _ => {}
        }
        for child in children(node) {
            self.visit(child, block, function, next)?;
        }
        Some(())
    }

    fn imports(&mut self, scope: Node<'t>, stmt: Node<'t>) -> Option<()> {
        let bytes = self.bytes;
        let source = stmt
            .child_by_field_name("source")
            .and_then(|s| literal(s, bytes));
        let type_statement = has(stmt, "type") || has(stmt, "typeof");
        for clause in children(stmt) {
            if clause.kind() == "import_require_clause" {
                self.bind(scope, children(clause).next()?, Binding::Unknown)?;
            }
            if clause.kind() != "import_clause" {
                continue;
            }
            let mut add = |local, export: &str, type_only: bool| {
                let binding = if let Some(module) = source
                    && !type_only
                    && !type_statement
                    && export.len() <= 256
                {
                    Binding::Import {
                        module: module.into(),
                        exported: export.into(),
                        common_js: false,
                    }
                } else {
                    Binding::Unknown
                };
                self.bind(scope, local, binding)
            };
            for item in children(clause) {
                match item.kind() {
                    "identifier" => add(item, "default", false)?,
                    "namespace_import" => add(children(item).next()?, "*", false)?,
                    "named_imports" => {
                        for spec in children(item) {
                            let original = spec.child_by_field_name("name")?;
                            let local = spec.child_by_field_name("alias").unwrap_or(original);
                            add(
                                local,
                                text(original, bytes),
                                has(spec, "type") || has(spec, "typeof"),
                            )?;
                        }
                    }
                    _ => return None,
                }
            }
        }
        Some(())
    }

    fn require(&mut self, scope: Node<'t>, pattern: Node<'t>, module: &str) -> Option<()> {
        let binding = |name: &str| Binding::Import {
            module: module.into(),
            exported: name.into(),
            common_js: true,
        };
        if pattern.kind() == "identifier" {
            return self.bind(scope, pattern, binding("*"));
        }
        if pattern.kind() != "object_pattern" {
            return self.pattern(Some(scope), pattern);
        }
        for item in children(pattern) {
            match item.kind() {
                "shorthand_property_identifier_pattern" => {
                    self.bind(scope, item, binding(text(item, self.bytes)))?
                }
                "pair_pattern" if item.child_by_field_name("value")?.kind() == "identifier" => {
                    let field = item.child_by_field_name("key")?;
                    self.bind(
                        scope,
                        item.child_by_field_name("value")?,
                        binding(text(field, self.bytes)),
                    )?;
                }
                _ => self.pattern(Some(scope), item)?,
            }
        }
        Some(())
    }
}

fn require<'s>(node: Node<'_>, bytes: &'s [u8]) -> Option<&'s str> {
    let call = syntax::call(node.child_by_field_name("value")?, bytes)?;
    if call.function.kind() != "identifier"
        || call.leaf != "require"
        || call.args.kind() != "arguments"
    {
        return None;
    }
    let mut args = children(call.args);
    let module = literal(args.next()?, bytes)?;
    args.next().is_none().then_some(module)
}

fn literal<'s>(node: Node<'_>, bytes: &'s [u8]) -> Option<&'s str> {
    if node.kind() != "string"
        || node.byte_range().len() > 514
        || children(node).any(|c| c.kind() != "string_fragment")
    {
        return None;
    }
    let raw = text(node, bytes);
    raw.get(1..raw.len().checked_sub(1)?)
}

fn has(node: Node<'_>, token: &str) -> bool {
    node.children(&mut node.walk()).any(|n| n.kind() == token)
}

impl EcmaBindings {
    fn collect_exports(&mut self, root: Node<'_>, bytes: &[u8]) {
        let mut targets = HashMap::new();
        let mut add = |exported: &str, target| {
            if exported.len() <= 256 {
                targets
                    .entry(exported.to_owned())
                    .and_modify(|old| *old = None)
                    .or_insert(target);
            }
        };
        let target = |ident| self.local(root, bytes, text(ident, bytes));
        for stmt in children(root).filter(|s| s.kind() == "export_statement" && !has(*s, "type")) {
            if let Some(decl) = stmt.child_by_field_name("declaration") {
                if let Some(name) = decl.child_by_field_name("name") {
                    let export = if has(stmt, "default") {
                        "default"
                    } else {
                        text(name, bytes)
                    };
                    add(export, target(name));
                } else if decl.kind() == "lexical_declaration" {
                    for item in children(decl) {
                        if let Some(name) = item.child_by_field_name("name") {
                            add(text(name, bytes), target(name));
                        }
                    }
                }
            } else if has(stmt, "default")
                && let Some(value) = stmt.child_by_field_name("value")
            {
                add(
                    "default",
                    match value.kind() {
                        "identifier" => target(value),
                        "function_expression" | "arrow_function" => Some(value.start_byte() as u32),
                        _ => None,
                    },
                );
            } else if let Some(clause) = children(stmt).find(|c| c.kind() == "export_clause") {
                for spec in children(clause).filter(|s| !has(*s, "type") && !has(*s, "typeof")) {
                    if let Some(name) = spec.child_by_field_name("name") {
                        let export = spec.child_by_field_name("alias").unwrap_or(name);
                        let local = stmt.child_by_field_name("source").is_none();
                        add(text(export, bytes), if local { target(name) } else { None });
                    }
                }
            }
        }
        for (name, offset) in targets {
            if let Some(offset) = offset {
                self.exports.entry(offset).or_default().push(name);
            }
        }
        for aliases in self.exports.values_mut() {
            aliases.sort_unstable();
        }
    }
}
