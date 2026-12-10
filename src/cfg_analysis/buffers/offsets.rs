//! Offsets of writes from the beginning of the object their pointer was
//! derived from: a local array or a fresh allocation.
use super::*;

/// A write that starts at a proven element offset from its pointer.
pub(super) enum Write<'t> {
    /// `dest[i] = ..` directly in the counted loop `l`, first at its start.
    Loop {
        l: Node<'t>,
        store: Node<'t>,
        dest: Node<'t>,
    },
    /// A library call that writes from the first element of its destination:
    /// one with a length of at least one, or an unbounded string copy.
    Call {
        call: Node<'t>,
        dest: Node<'t>,
        bound: Option<Node<'t>>,
    },
    /// `dest[k] = ..` with a constant `k`, or `*dest = ..`.
    Store {
        store: Node<'t>,
        dest: Node<'t>,
        index: Option<Node<'t>>,
    },
}

impl<'t> Write<'t> {
    pub(super) fn site(&self) -> Node<'t> {
        match *self {
            Write::Loop { store, .. } | Write::Store { store, .. } => store,
            Write::Call { call, .. } => call,
        }
    }
}

/// Library calls whose write starts at the destination's first element:
/// the argument holding their length, or `None` for an unbounded copy that
/// always writes at least the terminator.  A concatenation starts at the end
/// of the existing string and is not one of them.
pub(super) fn writes_from_start(name: &str) -> Option<Option<usize>> {
    match name {
        "strcpy" | "wcscpy" => Some(None),
        _ => copy_fn(name)
            .filter(|spec| spec.kind == WriteKind::Exact && spec.name == name)
            .map(|spec| Some(spec.bound_arg)),
    }
}

/// A write whose first element lies before the start of its object on
/// every path that reaches it.  The pointer must lead back, through local
/// definitions only, to a local array or a fresh allocation, and nothing in
/// the function may compare it or the pointers it came from with another
/// address, since such a test can keep the write from running.
pub(super) fn underwrite<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    write: &Write<'t>,
) -> Option<CfgFinding> {
    let (site, dest) = match *write {
        Write::Loop { store, dest, .. } | Write::Store { store, dest, .. } => (store, dest),
        Write::Call { call, dest, .. } => (call, dest),
    };
    let node = facts.node_covering(site)?;
    let unit = facts.syn.element_unit(dest)?;
    let origin = upper_offset(facts, node, dest, &unit)?;
    if origin.offset >= 0 {
        return None;
    }
    let mut budget = 24;
    let start = match *write {
        Write::Loop { l, .. } => first_index(facts, &counted_loop(&facts.syn, l)?)?,
        Write::Call { call, bound, .. } => {
            // A local definition or macro can replace the library function.
            let name = callee_name(call, facts.syn.code)?;
            if !facts.lengths.library_call(facts.root, call, name) {
                return None;
            }
            if let Some(bound) = bound
                && facts.eval_at(bound, node)?.count.lo.is_none_or(|lo| lo < 1)
            {
                return None;
            }
            0
        }
        Write::Store { index, .. } => match index {
            Some(index) => constant(facts, index, &mut budget)?,
            None => 0,
        },
    };
    let first = origin.offset.checked_add(start)?;
    if first >= 0
        || facts
            .lengths
            .macro_can_precede(facts.root, facts.syn.body, site)
        || checked(&facts.syn, &origin.names, site)
    {
        return None;
    }
    let distance = first.unsigned_abs();
    let unit = if distance == 1 { "element" } else { "elements" };
    let object = if origin.allocated {
        "allocation"
    } else {
        "array"
    };
    let dest = facts.syn.text(strip(dest));
    let message = match *write {
        Write::Loop { .. } => format!(
            "The first indexed write through `{dest}` is at least {distance} {unit} before its {object}"
        ),
        Write::Call { call, .. } => format!(
            "{} writes through `{dest}`, which points at least {distance} {unit} before its {object}",
            callee_name(call, facts.syn.code)?
        ),
        Write::Store { .. } => {
            format!("The write through `{dest}` is at least {distance} {unit} before its {object}")
        }
    };
    Some(CfgFinding {
        rule_id: "cfg-buffer-underwrite".into(),
        ..finding(
            (site.start_byte(), site.end_byte()),
            node,
            Confidence::High,
            message,
        )
    })
}

/// Whether the function may test an address computed from one of `names`
/// before the write at `site`: an ordering comparison anywhere
/// (`if (p >= buf)`, but not `i < sizeof buf`), or a call that is not a
/// write and receives one of the pointers before the write ends.  Such a
/// call can be a range check (`if (inside(buf, n, p))`) or abort when the
/// pointer is out of range, and either keeps the write from running.
fn checked(syn: &FnSyntax, names: &[Node], site: Node) -> bool {
    let all: Vec<&str> = names.iter().map(|name| syn.text(*name)).collect();
    // A call that fills or reads the array itself (`memset(buf, ..)`) does
    // not test where the moved pointer is.
    let pointers: Vec<&str> = names
        .iter()
        .filter(|name| {
            syn.lookup(syn.text(**name), **name)
                .is_some_and(|d| matches!(syn.shape(d), LocalShape::Pointer { .. }))
        })
        .map(|name| syn.text(*name))
        .collect();
    let mut stack = vec![syn.body];
    while let Some(n) = stack.pop() {
        stack.extend(n.named_children(&mut n.walk()));
        let (mut operands, matched): (Vec<Node>, &[&str]) = if n.kind() == "binary_expression"
            && n.child_by_field_name("operator")
                .is_some_and(|op| matches!(op.kind(), "<" | "<=" | ">" | ">="))
        {
            (
                ["left", "right"]
                    .into_iter()
                    .filter_map(|side| n.child_by_field_name(side))
                    .collect(),
                &all,
            )
        } else if n.kind() == "call_expression"
            && n.id() != site.id()
            && n.start_byte() < site.end_byte()
            && !callee_name(n, syn.code).is_some_and(|name| {
                copy_fn(name).is_some()
                    || writes_from_start(name).is_some()
                    || matches!(name, "strcat" | "wcscat")
            })
        {
            (call_args(n), &pointers)
        } else {
            continue;
        };
        while let Some(e) = operands.pop() {
            let e = strip(e);
            match e.kind() {
                "identifier" => {
                    if matched.contains(&syn.text(e)) {
                        return true;
                    }
                }
                "binary_expression"
                    if e.child_by_field_name("operator")
                        .is_some_and(|op| matches!(op.kind(), "+" | "-")) =>
                {
                    operands.extend(e.child_by_field_name("left"));
                    operands.extend(e.child_by_field_name("right"));
                }
                "conditional_expression" => {
                    operands.extend(e.child_by_field_name("consequence"));
                    operands.extend(e.child_by_field_name("alternative"));
                }
                _ => {}
            }
        }
    }
    false
}

/// The index stored in the counter on entry, when the first comparison is
/// certainly true. A narrowing cast or implicit conversion can change either
/// operand before the loop runs.
pub(super) fn first_index<'t>(facts: &BodyFacts<'_, 't, '_>, cl: &CountedLoop<'t>) -> Option<i64> {
    let syn = &facts.syn;
    let counter = syn.lookup(&cl.var, cl.counter)?;
    let mut budget = 24;
    let start = converted(
        facts,
        integer_type(syn, counter)?,
        constant(facts, cl.initial, &mut budget)?,
    )?;
    let end = constant(facts, cl.bound, &mut budget)?;
    (start < end || (cl.inclusive && start == end)).then_some(start)
}

pub(super) fn integer_type<'t>(syn: &FnSyntax, counter: LocalDecl<'t>) -> Option<Node<'t>> {
    let id = if counter.declarator.kind() == "init_declarator" {
        counter.declarator.child_by_field_name("declarator")?
    } else {
        counter.declarator
    };
    if id.kind() != "identifier"
        || counter
            .decl
            .named_children(&mut counter.decl.walk())
            .any(|child| {
                child.kind() == "type_qualifier"
                    && matches!(syn.text(child), "volatile" | "_Atomic")
            })
    {
        return None;
    }
    counter.decl.child_by_field_name("type")
}

/// Nonnegative integer constant in its expression type. Keep arithmetic in
/// the range shared by all promoted integer types.
pub(super) fn constant<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    expr: Node<'t>,
    budget: &mut usize,
) -> Option<i64> {
    let syn = &facts.syn;
    *budget = budget.checked_sub(1)?;
    let expr = strip_parens(expr);
    match expr.kind() {
        "number_literal" => parse_c_int(syn.text(expr)),
        "cast_expression" => {
            let target = expr.child_by_field_name("type")?;
            if target.child_by_field_name("declarator").is_some() {
                return None;
            }
            let value = constant(facts, expr.child_by_field_name("value")?, budget)?;
            converted(facts, target.child_by_field_name("type")?, value)
        }
        "call_expression" => {
            let func = expr.child_by_field_name("function")?;
            if facts.hidden.lang == Lang::Cpp
                && let Some(ty) = cpp_conversion_type(syn, func)
            {
                let [arg] = call_args(expr)[..] else {
                    return None;
                };
                return converted(facts, ty, constant(facts, arg, budget)?);
            }
            let name = callee_name(expr, syn.code)?;
            if !matches!(name, "strlen" | "wcslen")
                || !facts.lengths.library_call(facts.root, expr, name)
            {
                return None;
            }
            facts
                .eval_leaf(expr, facts.node_covering(expr)?, 0)?
                .exact()
        }
        "identifier" => facts
            .fold_int(expr, facts.node_covering(expr)?, |rhs, _, decl| {
                let value = constant(facts, rhs, budget)?;
                converted(facts, integer_type(syn, decl)?, value).map(Quantity::number)
            })?
            .exact(),
        "binary_expression" => {
            let lhs = strip_parens(expr.child_by_field_name("left")?);
            let rhs = strip_parens(expr.child_by_field_name("right")?);
            let op = syn.text(expr.child_by_field_name("operator")?);
            if op == "/" && lhs.kind() == "sizeof_expression" && rhs.kind() == "sizeof_expression" {
                return array_count(facts, lhs, rhs, budget);
            }
            let left = constant(facts, lhs, budget)?;
            let right = constant(facts, rhs, budget)?;
            if left > i64::from(i16::MAX) || right > i64::from(i16::MAX) {
                return None;
            }
            let result = match op {
                "+" => left + right,
                "-" => left - right,
                "*" => left * right,
                "/" => left.checked_div(right)?,
                _ => return None,
            };
            (0..=i64::from(i16::MAX))
                .contains(&result)
                .then_some(result)
        }
        _ => None,
    }
}

/// The scalar target of an explicit C++ conversion; exclude reference and pointer casts.
fn cpp_conversion_type<'t>(syn: &FnSyntax, func: Node<'t>) -> Option<Node<'t>> {
    if func.kind() == "primitive_type" {
        return Some(func);
    }
    if func.kind() != "template_function"
        || syn.text(func.child_by_field_name("name")?) != "static_cast"
    {
        return None;
    }
    let args = func.child_by_field_name("arguments")?;
    let target = args.named_child(0)?;
    if args.named_child_count() != 1
        || target.kind() != "type_descriptor"
        || target.child_by_field_name("declarator").is_some()
    {
        return None;
    }
    target.child_by_field_name("type")
}

/// `sizeof a / sizeof a[0]` (or `sizeof *a`) counts elements of the same array.
fn array_count<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    lhs: Node<'t>,
    rhs: Node<'t>,
    budget: &mut usize,
) -> Option<i64> {
    let array = lhs
        .child_by_field_name("value")
        .map(strip_parens)
        .or_else(|| lhs.child_by_field_name("type")?.child_by_field_name("type"))?;
    if !matches!(array.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let element = strip_parens(rhs.child_by_field_name("value")?);
    let base = match element.kind() {
        "subscript_expression" => element.child_by_field_name("argument")?,
        "pointer_expression" if element.child_by_field_name("operator")?.kind() == "*" => {
            element.child_by_field_name("argument")?
        }
        _ => return None,
    };
    let base = strip_parens(base);
    if base.kind() != "identifier" || facts.syn.text(base) != facts.syn.text(array) {
        return None;
    }
    let decl = facts.syn.lookup(facts.syn.text(array), array)?;
    if facts.syn.has_storage_class(decl.decl, &["extern"]) {
        return None;
    }
    let declarator = if decl.declarator.kind() == "init_declarator" {
        decl.declarator.child_by_field_name("declarator")?
    } else {
        decl.declarator
    };
    if declarator.kind() != "array_declarator"
        || declarator.child_by_field_name("declarator")?.kind() != "identifier"
    {
        return None;
    }
    constant(facts, declarator.child_by_field_name("size")?, budget)
}

/// Fixed-width unsigned types wrap at their stated width. For native types
/// require a value representable on every supported data model.
pub(super) fn converted(facts: &BodyFacts, ty: Node, value: i64) -> Option<i64> {
    let ty = facts.syn.text(ty);
    if ty.ends_with("_t") && facts.lengths.declares_type(facts.root, ty) {
        return None;
    }
    let max = match ty {
        "bool" | "_Bool" => return Some(i64::from(value != 0)),
        "uint8_t" => return Some(value & 0xff),
        "uint16_t" => return Some(value & 0xffff),
        "uint32_t" => return Some(value & 0xffff_ffff),
        "char" | "signed char" | "int8_t" => i64::from(i8::MAX),
        "unsigned char" => i64::from(u8::MAX),
        "short" | "short int" | "signed short" | "signed short int" | "int" | "signed"
        | "signed int" | "int16_t" => i64::from(i16::MAX),
        "unsigned short" | "unsigned short int" | "unsigned" | "unsigned int" | "size_t" => {
            i64::from(u16::MAX)
        }
        "long" | "long int" | "signed long" | "signed long int" | "int32_t" => i64::from(i32::MAX),
        "unsigned long" | "unsigned long int" => i64::from(u32::MAX),
        "long long"
        | "long long int"
        | "signed long long"
        | "signed long long int"
        | "unsigned long long"
        | "unsigned long long int"
        | "int64_t"
        | "uint64_t" => i64::MAX,
        _ => return None,
    };
    (0..=max).contains(&value).then_some(value)
}

/// The largest element offset a pointer expression can hold from the start
/// of the object it points into, with the names the proof followed.
pub(super) struct Origin<'t> {
    pub(super) offset: i64,
    /// Some path starts at a fresh allocation rather than a local array.
    pub(super) allocated: bool,
    /// Pointers and arrays whose values the offset depends on.
    pub(super) names: Vec<Node<'t>>,
}

/// Largest element offset on any incoming path. Each input must lead back to
/// a local array with the same element unit, or to the result of an
/// allocation, which is the start of a fresh object. An unknown pointer may
/// already point inside a larger allocation.
pub(super) fn upper_offset<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    at: NodeIndex,
    base: Node<'t>,
    unit: &Unit,
) -> Option<Origin<'t>> {
    let mut budget = MAX_DEF_WALK;
    let mut origin = Origin {
        offset: 0,
        allocated: false,
        names: Vec::new(),
    };
    let offset = expression(facts, at, base, unit, &mut budget, 0, &mut origin)?;
    Some(Origin { offset, ..origin })
}

/// `malloc`, `calloc`, `realloc`, `alloca` or a `new` expression without
/// placement, possibly cast: a pointer to the start of a new object.
fn fresh_object<'t>(facts: &BodyFacts<'_, 't, '_>, value: Node<'t>) -> bool {
    let value = strip(value);
    match value.kind() {
        "call_expression" => callee_name(value, facts.syn.code).is_some_and(|name| {
            allocator_size_args(name).is_some()
                && facts.lengths.library_call(facts.root, value, name)
        }),
        "new_expression" => value.child_by_field_name("placement").is_none(),
        _ => false,
    }
}

fn expression<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    at: NodeIndex,
    expr: Node<'t>,
    unit: &Unit,
    budget: &mut usize,
    depth: usize,
    origin: &mut Origin<'t>,
) -> Option<i64> {
    *budget = budget.checked_sub(1)?;
    if depth > 24 {
        return None;
    }
    let expr = strip_parens(expr);
    if expr.kind() == "cast_expression" {
        let target = expr.child_by_field_name("type")?;
        let ptr = target.child_by_field_name("declarator")?;
        if ptr.kind() != "abstract_pointer_declarator"
            || ptr.child_by_field_name("declarator").is_some()
        {
            return None;
        }
        let ty = target.child_by_field_name("type")?;
        if !matches!(ty.kind(), "primitive_type" | "sized_type_specifier")
            || (facts.syn.text(ty).ends_with("_t")
                && facts.lengths.declares_type(facts.root, facts.syn.text(ty)))
        {
            return None;
        }
        let rhs = strip_parens(expr.child_by_field_name("value")?);
        // A cast may only preserve the unit of the pointer expression on its
        // right. Its declared element type must be the same built-in type.
        let mut leftmost = rhs;
        while leftmost.kind() == "binary_expression" {
            *budget = budget.checked_sub(1)?;
            leftmost = strip_parens(leftmost.child_by_field_name("left")?);
        }
        if leftmost.kind() != "identifier" {
            return None;
        }
        let source = facts
            .syn
            .lookup(facts.syn.text(leftmost), leftmost)?
            .decl
            .child_by_field_name("type")?;
        if source.kind() != ty.kind() || facts.syn.text(source) != facts.syn.text(ty) {
            return None;
        }
        return expression(facts, at, rhs, unit, budget, depth + 1, origin);
    }
    if expr.kind() == "binary_expression" {
        let right = strip_parens(expr.child_by_field_name("right")?);
        if right.kind() != "number_literal" {
            return None;
        }
        let step = parse_c_int(facts.syn.text(right))?;
        let base = expression(
            facts,
            at,
            expr.child_by_field_name("left")?,
            unit,
            budget,
            depth + 1,
            origin,
        )?;
        return match facts.syn.text(expr.child_by_field_name("operator")?) {
            "+" => base.checked_add(step),
            "-" => base.checked_sub(step),
            _ => None,
        };
    }
    if expr.kind() != "identifier" || facts.syn.element_unit(expr).as_ref() != Some(unit) {
        return None;
    }
    origin.names.push(expr);
    let name = facts.syn.text(expr);
    let decl = facts.syn.lookup(name, expr)?;
    if matches!(facts.syn.shape(decl), LocalShape::Array { .. }) {
        return Some(0);
    }
    if !facts.follows_ssa(name, decl, expr) || facts.node_rebinds(at, name) {
        return None;
    }
    let value = facts
        .value_read_at(at, name)
        .or_else(|| facts.value_reaching(at, name))?;
    let mut inputs = vec![value];
    let mut seen = HashSet::new();
    let mut upper: Option<i64> = None;
    while let Some(input) = inputs.pop() {
        if !seen.insert(input) {
            continue;
        }
        *budget = budget.checked_sub(1)?;
        let inst = facts.defs.get(input)?;
        if let SsaOp::Phi(arms) = &inst.op {
            if arms.len() > budget.saturating_sub(inputs.len()) {
                return None;
            }
            inputs.extend(arms.iter().map(|(_, value)| *value));
            continue;
        }
        let (definition, target) = facts.def_decl(inst, name)?;
        if target.decl.id() != decl.decl.id() {
            return None;
        }
        let rhs = match definition.kind() {
            "init_declarator" => definition.child_by_field_name("value")?,
            "assignment_expression"
                if definition.child_by_field_name("operator")?.kind() == "=" =>
            {
                let left = strip_parens(definition.child_by_field_name("left")?);
                if left.kind() != "identifier" {
                    // An indexed store can lower as a definition of its base.
                    let ExtentTransfer::Copy(previous) = facts.copy_of(inst, name) else {
                        return None;
                    };
                    inputs.push(previous);
                    continue;
                }
                definition.child_by_field_name("right")?
            }
            _ => return None,
        };
        let next = if fresh_object(facts, rhs) {
            origin.allocated = true;
            0
        } else {
            expression(facts, inst.cfg_node, rhs, unit, budget, depth + 1, origin)?
        };
        upper = Some(upper.map_or(next, |old| old.max(next)));
    }
    upper
}
