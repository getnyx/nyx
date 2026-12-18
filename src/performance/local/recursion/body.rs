//! Restrict the witness to an eager computation with no unrelated effects.
//! A branch is accepted only if the other arm is a scalar base result.
use super::*;

pub(super) fn one(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node);
    let single = parts.next()?;
    parts.next().is_none().then_some(single)
}

fn statement(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "expression_statement" {
        one(node)
    } else {
        Some(node)
    }
}

fn result(node: Node<'_>, explicit: bool) -> Option<Node<'_>> {
    let node = statement(node)?;
    match node.kind() {
        // Go and Ruby wrap even a single return value in a list.
        "return" => one(one(node)?).map(peel),
        "return_statement" if node.parent()?.kind() == "statement_list" => {
            one(one(node)?).map(peel)
        }
        "return_statement" | "return_expression" => one(node).map(peel),
        _ if !explicit => Some(peel(node)),
        _ => None,
    }
}

impl<'a> Recurrence<'a> {
    pub(super) fn scalar(
        &self,
        node: Node<'_>,
        locals: &[&str],
        calls: bool,
        depth: usize,
    ) -> bool {
        if depth >= MAX_DEPTH {
            return false;
        }
        let node = peel(node);
        match node.kind() {
            "integer" if matches!(self.lang, "php" | "ruby") => self.number(node).is_some(),
            "integer" | "integer_literal" | "int_literal" => true,
            "number" | "number_literal" | "decimal_integer_literal" => self.number(node).is_some(),
            "identifier" | "variable_name" => {
                self.parameter(node).is_some() || locals.contains(&self.text(node))
            }
            "unary_operator" | "unary_expression" | "unary" if self.text(node).starts_with('-') => {
                one(node).is_some_and(|n| self.scalar(n, locals, calls, depth + 1))
            }
            "binary_expression" | "binary_operator" | "binary" => {
                operands(node).is_some_and(|(left, op, right)| {
                    matches!(self.text(op), "+" | "-" | "*" | "^" | "&" | "|")
                        && self.scalar(left, locals, calls, depth + 1)
                        && self.scalar(right, locals, calls, depth + 1)
                })
            }
            "call"
            | "call_expression"
            | "method_invocation"
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
                if calls =>
            {
                self.branches
                    .iter()
                    .any(|branch| branch.span == Span::from(node))
            }
            _ => false,
        }
    }

    fn statements<'t>(&self, block: Node<'t>) -> Option<Node<'t>> {
        if self.lang == "go" && block.kind() == "block" {
            one(block).filter(|n| n.kind() == "statement_list")
        } else {
            Some(block)
        }
    }

    pub(super) fn base(&self, node: Node<'_>, explicit: bool) -> Option<()> {
        let node = self.statements(node)?;
        let expr = match node.kind() {
            "block" | "statement_block" | "statement_list" | "compound_statement" | "then"
            | "else" => result(one(node)?, explicit)?,
            "return_statement" | "return" => result(node, true)?,
            _ => node,
        };
        self.scalar(expr, &[], false, 0).then_some(())
    }

    fn contains_all(&self, node: Node<'_>) -> bool {
        self.branches.iter().all(|b| {
            node.start_byte() <= b.span.start as usize && b.span.end as usize <= node.end_byte()
        })
    }

    pub(super) fn local(&self, lhs: Node<'_>, rhs: Node<'_>, locals: &[&str]) -> Option<&'a str> {
        let name = self.text(lhs);
        if !matches!(lhs.kind(), "identifier" | "variable_name")
            || (self.lang == "php" && !php::ordinary_variable(name))
            || name.starts_with("r#")
            || name.contains('\\')
            || self.parameter(lhs).is_some()
            || name == self.name.trim_start_matches("r#")
            || locals.len() >= MAX_BRANCHES
            || locals.contains(&name)
            || !self.scalar(rhs, locals, true, 0)
        {
            return None;
        }
        Some(name)
    }

    pub(super) fn check_body(&mut self, body: Node<'_>, depth: usize) -> Option<()> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let body = self.statements(body)?;
        // An arrow with an expression body returns the expression directly.
        if !matches!(
            body.kind(),
            "block" | "statement_block" | "statement_list" | "compound_statement" | "then" | "else"
        ) {
            let expr = peel(body);
            if expr.kind() != "ternary_expression" {
                return None;
            }
            return self.fork(expr, depth);
        }
        self.check_statements(children(body), depth)
    }

    pub(super) fn check_statements<'t>(
        &mut self,
        statements: impl Iterator<Item = Node<'t>>,
        depth: usize,
    ) -> Option<()> {
        let mut items = statements.peekable();
        // A Python docstring does not introduce a second execution path.
        if self.lang == "python"
            && items.peek().is_some_and(|&n| {
                statement(n).is_some_and(|s| {
                    s.kind() == "string" && !children(s).any(|p| p.kind() == "interpolation")
                })
            })
        {
            items.next();
        }
        let mut locals = Vec::new();
        while let Some(item) = items.next() {
            let stmt = statement(item)?;
            if stmt.kind() == "expression_switch_statement" && locals.is_empty() {
                let last = items.peek().is_none();
                self.go_switch(stmt, last, depth)?;
                if last {
                    return Some(());
                }
                continue;
            }
            if stmt.kind() == "switch_expression" && self.lang == "java" && locals.is_empty() {
                let last = items.peek().is_none();
                self.java_switch(stmt, last, false)?;
                if last {
                    return Some(());
                }
                continue;
            }
            if stmt.kind() == "switch_statement"
                && matches!(self.lang, "c" | "cpp")
                && locals.is_empty()
            {
                let last = items.peek().is_none();
                self.c_switch(stmt, last, depth)?;
                if last {
                    return Some(());
                }
                continue;
            }
            if items.peek().is_none() {
                let expr = result(
                    stmt,
                    !matches!(self.lang, "rust" | "ruby")
                        && !matches!(stmt.kind(), "if_statement" | "match_statement"),
                )?;
                return match expr.kind() {
                    "if_statement"
                    | "if_expression"
                    | "conditional_expression"
                    | "ternary_expression"
                    | "conditional"
                    | "if"
                    | "unless"
                        if locals.is_empty() =>
                    {
                        self.fork(expr, depth)
                    }
                    "match_expression" if self.lang == "php" && locals.is_empty() => {
                        self.php_match(expr)
                    }
                    "case" if self.lang == "ruby" && locals.is_empty() => {
                        self.ruby_case(expr, depth)
                    }
                    "match_expression" | "match_statement" if locals.is_empty() => {
                        self.match_arms(expr, depth)
                    }
                    "switch_expression" if self.lang == "java" && locals.is_empty() => {
                        self.java_switch(expr, true, true)
                    }
                    _ => self.scalar(expr, &locals, true, 0).then_some(()),
                };
            }
            match stmt.kind() {
                "if_modifier" | "unless_modifier" | "if" | "unless" if locals.is_empty() => {
                    let (test, action, stop) = ruby::guard(stmt)?;
                    self.scalar(result(action, true)?, &[], false, 0)
                        .then_some(())?;
                    self.boundary(test, stop, 0)?;
                }
                "if_statement" | "if_expression" if locals.is_empty() => {
                    if matches!(self.lang, "go" | "java" | "php")
                        && (stmt.child_by_field_name("initializer").is_some()
                            || stmt.child_by_field_name("alternative").is_some())
                    {
                        return None;
                    }
                    let field = if self.lang == "php" {
                        "body"
                    } else {
                        "consequence"
                    };
                    self.base(stmt.child_by_field_name(field)?, true)?;
                    self.boundary(stmt.child_by_field_name("condition")?, true, 0)?;
                    for arm in
                        children(stmt).filter(|a| matches!(a.kind(), "else_clause" | "elif_clause"))
                    {
                        if arm.kind() != "elif_clause" {
                            return None;
                        }
                        self.base(arm.child_by_field_name("consequence")?, true)?;
                        self.boundary(arm.child_by_field_name("condition")?, true, 0)?;
                    }
                }
                "assignment_expression" if self.lang == "php" => {
                    locals.push(self.local(
                        stmt.child_by_field_name("left")?,
                        stmt.child_by_field_name("right")?,
                        &locals,
                    )?);
                }
                "assignment" | "let_declaration" => {
                    let lhs = stmt
                        .child_by_field_name("left")
                        .or_else(|| stmt.child_by_field_name("pattern"))?;
                    let rhs = stmt
                        .child_by_field_name("right")
                        .or_else(|| stmt.child_by_field_name("value"))?;
                    locals.push(self.local(lhs, rhs, &locals)?);
                }
                "short_var_declaration" | "var_declaration" if self.lang == "go" => {
                    self.go_locals(stmt, &mut locals)?;
                }
                "local_variable_declaration" if self.lang == "java" => {
                    self.java_locals(stmt, &mut locals)?;
                }
                "declaration" if matches!(self.lang, "c" | "cpp") => {
                    self.c_locals(stmt, &mut locals)?;
                }
                "lexical_declaration" if ecma::constant(stmt) => {
                    for item in children(stmt) {
                        ecma::numeric(item, "type", self.bytes)?;
                        locals.push(self.local(
                            item.child_by_field_name("name")?,
                            item.child_by_field_name("value")?,
                            &locals,
                        )?);
                    }
                }
                _ => return None,
            }
        }
        None
    }

    fn fork(&mut self, node: Node<'_>, depth: usize) -> Option<()> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let (yes, test, no) = if self.lang == "php" {
            let mut no = node.child_by_field_name("alternative")?;
            if node.kind() == "if_statement" {
                // PHP may have multiple alternatives, starting with elseif.
                if no.kind() != "else_clause" {
                    return None;
                }
                no = no.child_by_field_name("body")?;
            }
            (
                node.child_by_field_name("body")?,
                node.child_by_field_name("condition")?,
                no,
            )
        } else if node.kind() == "conditional_expression" && self.lang == "python" {
            let mut parts = children(node);
            (parts.next()?, parts.next()?, parts.next()?)
        } else if matches!(node.kind(), "ternary_expression" | "conditional_expression")
            || matches!(self.lang, "go" | "java" | "ruby")
        {
            if node.child_by_field_name("initializer").is_some() {
                return None;
            }
            (
                node.child_by_field_name("consequence")?,
                node.child_by_field_name("condition")?,
                node.child_by_field_name("alternative")?,
            )
        } else {
            let mut primary = node;
            let mut arms = children(node)
                .filter(|a| matches!(a.kind(), "elif_clause" | "else_clause"))
                .peekable();
            while arms.peek().is_some_and(|n| n.kind() == "elif_clause") {
                self.base(primary.child_by_field_name("consequence")?, true)?;
                self.boundary(primary.child_by_field_name("condition")?, true, 0)?;
                primary = arms.next()?;
            }
            let alternative = arms.next()?;
            if alternative.kind() != "else_clause" {
                return None;
            }
            (
                primary.child_by_field_name("consequence")?,
                primary.child_by_field_name("condition")?,
                one(alternative)?,
            )
        };
        let (active, base, stop) = if self.contains_all(yes) {
            (yes, no, false)
        } else if self.contains_all(no) {
            (no, yes, true)
        } else {
            return None;
        };
        self.base(base, node.kind() == "if_statement")?;
        self.boundary(test, stop != (node.kind() == "unless"), 0)?;
        let active = if active.kind() == "return_statement" {
            result(active, true)?
        } else {
            peel(active)
        };
        match active.kind() {
            "block" | "statement_block" | "compound_statement" | "then" | "else" => {
                self.check_body(active, depth + 1)
            }
            "if_statement"
            | "if_expression"
            | "conditional_expression"
            | "ternary_expression"
            | "elsif"
            | "conditional" => self.fork(active, depth + 1),
            _ => self.scalar(active, &[], true, 0).then_some(()),
        }
    }

    fn match_arms(&mut self, node: Node<'_>, depth: usize) -> Option<()> {
        // Python represents the comma in a tuple subject as an anonymous
        // child, even for a single item. It changes what the patterns match.
        let python = self.lang == "python";
        if python && node.children(&mut node.walk()).any(|n| n.kind() == ",") {
            return None;
        }
        let index =
            self.parameter(node.child_by_field_name(if python { "subject" } else { "value" })?)?;
        let mut arms = children(node.child_by_field_name("body")?).peekable();
        while let Some(arm) = arms.next() {
            let (pattern, value) = if python {
                let mut parts = children(arm);
                let pattern = parts.next()?;
                let value = parts.next()?;
                if parts.next().is_some()
                    || pattern.kind() != "case_pattern"
                    || value.kind() != "block"
                {
                    return None;
                }
                (pattern, value)
            } else {
                if children(arm).any(|child| child.kind() == "attribute_item") {
                    return None;
                }
                (
                    arm.child_by_field_name("pattern")?,
                    arm.child_by_field_name("value")?,
                )
            };
            if self.text(pattern) == "_" {
                if arms.peek().is_some() || !self.contains_all(value) {
                    return None;
                }
                return if value.kind() == "block" {
                    self.check_body(value, depth + 1)
                } else {
                    self.scalar(value, &[], true, 0).then_some(())
                };
            }
            // Minus signs can be anonymous siblings of the integer. Do
            // not record a negative pattern as a positive stopping point.
            if self.text(pattern).contains('-') {
                return None;
            }
            self.base(value, python)?;
            self.pattern(index, one(pattern)?, 0)?;
        }
        None
    }

    fn pattern(&mut self, index: usize, node: Node<'_>, depth: usize) -> Option<()> {
        if depth >= MAX_DEPTH {
            return None;
        }
        match node.kind() {
            "or_pattern" | "union_pattern" => {
                for part in children(node) {
                    self.pattern(index, part, depth + 1)?;
                }
            }
            "range_pattern" if self.text(node).contains("..=") => {
                let start = self.number(node.child_by_field_name("left")?)?;
                let end = self.number(node.child_by_field_name("right")?)?;
                if end >= 64 || start > end {
                    return None;
                }
                for value in start..=end {
                    self.bounds.point(index, value)?;
                }
            }
            _ => self.bounds.point(index, self.number(node)?)?,
        }
        Some(())
    }
}
