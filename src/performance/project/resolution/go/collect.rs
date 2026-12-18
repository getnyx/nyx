use super::*;

pub(super) fn bindings(root: Node<'_>, bytes: &[u8]) -> Option<GoBindings> {
    if root.kind() != "source_file" || root.has_error() || root.descendant_count() > 131_072 {
        return None;
    }
    let mut file = Collector {
        bytes,
        names: GoBindings::default(),
        writes: Vec::new(),
    };
    file.visit(root, root, 96)?;
    file.names.package.as_ref()?;
    for write in file.writes {
        let name = text(write, bytes);
        if name == "_" {
            continue;
        }
        if let Some((scope, _)) = file.names.lookup(write, name) {
            file.names
                .scopes
                .get_mut(&scope.id())?
                .get_mut(name)?
                .written = true;
        } else {
            file.names.writes.insert(name.into());
        }
    }
    Some(file.names)
}

struct Collector<'a, 't> {
    bytes: &'a [u8],
    names: GoBindings,
    writes: Vec<Node<'t>>,
}

fn function(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "function_declaration" | "method_declaration" | "func_literal"
    )
}

impl<'t> Collector<'_, 't> {
    fn bind(
        &mut self,
        scope: Node<'t>,
        name: &str,
        visible: usize,
        binding: Binding,
    ) -> Option<()> {
        if name == "_" {
            return Some(());
        }
        if name.is_empty() || name.len() > 256 {
            return None;
        }
        // A short declaration can also reassign an existing name in
        // the same block. Keep its identity, discard its initial value.
        self.names
            .scopes
            .entry(scope.id())
            .or_default()
            .entry(name.into())
            .and_modify(|old| old.written = true)
            .or_insert(Entry {
                binding,
                visible,
                written: false,
            });
        Some(())
    }

    fn declare(
        &mut self,
        scope: Node<'t>,
        visible: usize,
        names: impl Iterator<Item = Node<'t>>,
        values: Option<Node<'t>>,
    ) -> Option<()> {
        let names: Vec<_> = names.collect();
        let values: Vec<_> = values.into_iter().flat_map(children).collect();
        let positional = names.len() == values.len();
        for (index, id) in names.into_iter().enumerate() {
            if !matches!(id.kind(), "identifier" | "type_identifier") {
                return None;
            }
            self.bind(
                scope,
                text(id, self.bytes),
                visible,
                Binding::Declaration {
                    name: span(id),
                    value: positional.then(|| span(values[index])),
                },
            )?;
        }
        Some(())
    }

    fn import(&mut self, scope: Node<'t>, spec: Node<'t>) -> Option<()> {
        let raw = text(spec.child_by_field_name("path")?, self.bytes);
        let path = raw.get(1..raw.len().checked_sub(1)?)?;
        if path.is_empty() || path.len() > 512 || path.contains('\\') {
            return None;
        }
        let name = match spec.child_by_field_name("name") {
            Some(alias) if alias.kind() == "dot" => {
                self.names.dot_import = true;
                return Some(());
            }
            Some(alias) => text(alias, self.bytes),
            None => path.rsplit('/').next()?,
        };
        self.bind(scope, name, 0, Binding::Import(path.into()))
    }

    fn write(&mut self, node: Node<'t>) {
        let mut target = peel(node);
        // A field or element that was overwritten may no longer depend
        // on the original range item. Invalidate its root conservatively.
        while matches!(target.kind(), "selector_expression" | "index_expression") {
            let Some(base) = target.child_by_field_name("operand") else {
                return;
            };
            target = peel(base);
        }
        if target.kind() == "identifier" {
            self.writes.push(target);
        }
    }

    fn visit(&mut self, node: Node<'t>, mut scope: Node<'t>, depth: u8) -> Option<()> {
        let next = depth.checked_sub(1)?;
        match node.kind() {
            "package_clause" => {
                let name = text(children(node).next()?, self.bytes);
                if name.is_empty()
                    || name.len() > 256
                    || name == "_"
                    || self.names.package.is_some()
                {
                    return None;
                }
                self.names.package = Some(name.to_owned());
            }
            "import_spec" => return self.import(scope, node),
            "function_declaration" | "method_declaration" | "func_literal" => {
                if node.kind() == "function_declaration" {
                    self.declare(scope, 0, node.child_by_field_name("name").into_iter(), None)?;
                }
                scope = node;
            }
            // The outermost function block shares the parameter scope for
            // short redeclarations. Each nested block has its own bindings.
            "block" if !node.parent().is_some_and(function) => scope = node,
            "if_statement"
            | "for_statement"
            | "expression_switch_statement"
            | "expression_case"
            | "type_case"
            | "communication_case"
            | "default_case" => scope = node,
            "type_switch_statement" => {
                scope = node;
                if let Some(alias) = node.child_by_field_name("alias") {
                    self.declare(
                        scope,
                        node.child_by_field_name("value")?.end_byte(),
                        children(alias),
                        None,
                    )?;
                }
            }
            // A receiver such as Set[int] introduces a type parameter
            // named int, which also shadows the builtin in the signature.
            "type_arguments"
                if scope.child_by_field_name("receiver").is_some_and(|r| {
                    r.start_byte() <= node.start_byte() && node.end_byte() <= r.end_byte()
                }) =>
            {
                self.declare(scope, 0, children(node).flat_map(children), None)?;
            }
            "parameter_declaration"
            | "variadic_parameter_declaration"
            | "type_parameter_declaration"
                if function(scope) && node.parent()?.parent() == Some(scope) =>
            {
                let visible = if node.kind() == "type_parameter_declaration" {
                    0
                } else {
                    scope
                        .child_by_field_name("body")
                        .map_or(scope.end_byte(), |body| body.start_byte())
                };
                self.declare(
                    scope,
                    visible,
                    node.children_by_field_name("name", &mut node.walk()),
                    None,
                )?;
            }
            "var_spec" | "const_spec" | "type_spec" | "type_alias" => {
                let visible = if scope.kind() == "source_file" {
                    0
                } else {
                    node.end_byte()
                };
                self.declare(
                    scope,
                    visible,
                    node.children_by_field_name("name", &mut node.walk()),
                    node.child_by_field_name("value"),
                )?;
            }
            "short_var_declaration"
            | "range_clause"
            | "receive_statement"
            | "assignment_statement" => {
                if let Some(lhs) = node.child_by_field_name("left") {
                    if node.children(&mut node.walk()).any(|c| c.kind() == ":=") {
                        let rhs = node
                            .child_by_field_name("right")
                            .filter(|_| node.kind() == "short_var_declaration");
                        self.declare(scope, node.end_byte(), children(lhs), rhs)?;
                    } else {
                        for target in children(lhs) {
                            self.write(target);
                        }
                    }
                }
            }
            "inc_statement" | "dec_statement" => self.write(children(node).next()?),
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|n| n.kind() == "&") =>
            {
                self.write(node.child_by_field_name("operand")?);
            }
            _ => {}
        }
        for child in children(node) {
            self.visit(child, scope, next)?;
        }
        Some(())
    }
}
