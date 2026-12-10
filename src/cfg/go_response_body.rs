//! Distinguish HTTP client response bodies from request-body source selectors.
use super::{Imports, MongoPackages, import_bindings, node_str, pkg};
use crate::cfg::{
    go_http::{only_child, selector_call},
    imports::{GoImport, GoLocalDeclarations},
};
use crate::labels::{go_bound_expression, go_name_bound_locally, go_redeclared_parameter};
use crate::patterns::go_jwt::descendants;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};
use tree_sitter::Node;

fn http_type(ty: Node, name: &str, imports: &Imports, code: &[u8]) -> bool {
    super::parts(ty, code).is_some_and(|(qual, ty_name)| {
        ty_name == name
            && imports.get(qual).is_some_and(|p| p == "net/http")
            && !go_name_bound_locally(ty, qual, code)
    })
}

/// `qualifier` names the imported net/http package, not a local of that name.
fn net_http_package(qualifier: Node, imports: &Imports, code: &[u8]) -> bool {
    node_str(qualifier, code).is_some_and(|name| {
        imports.get(name).is_some_and(|p| p == "net/http")
            && !go_name_bound_locally(qualifier, name, code)
    })
}

/// The local `id` is declared as an http.Client, or initialised with an
/// `http.Client{..}` literal, its address or `http.DefaultClient`.  A Go
/// variable keeps its declared type, so a later store cannot change it.
fn client_binding(id: Node, name: &str, imports: &Imports, code: &[u8]) -> bool {
    let Some(parent) = id.parent() else {
        return false;
    };
    if parent
        .child_by_field_name("type")
        .is_some_and(|ty| http_type(ty, "Client", imports, code))
    {
        return true;
    }
    let statement = if parent.kind() == "expression_list" {
        parent.parent()
    } else {
        Some(parent)
    };
    let Some((mut value, None)) = statement.and_then(|s| go_bound_expression(s, name, code)) else {
        return false;
    };
    value = crate::patterns::go_jwt::unparen(value);
    if value.kind() == "unary_expression"
        && value
            .child_by_field_name("operator")
            .and_then(|op| node_str(op, code))
            == Some("&")
        && let Some(operand) = value.child_by_field_name("operand")
    {
        value = operand;
    }
    match value.kind() {
        "composite_literal" => value
            .child_by_field_name("type")
            .is_some_and(|ty| http_type(ty, "Client", imports, code)),
        "selector_expression" => {
            value
                .child_by_field_name("field")
                .and_then(|f| node_str(f, code))
                == Some("DefaultClient")
                && value
                    .child_by_field_name("operand")
                    .filter(|q| q.kind() == "identifier")
                    .is_some_and(|q| net_http_package(q, imports, code))
        }
        _ => false,
    }
}

/// Only package functions with a single, explicit *http.Client result.
pub(super) fn client_factories(root: Node, code: &[u8], imports: &Imports) -> BTreeSet<String> {
    if !imports.values().any(|p| p == "net/http") {
        return BTreeSet::new();
    }
    root.named_children(&mut root.walk())
        .filter(|f| f.kind() == "function_declaration")
        .filter_map(|f| {
            let mut ty = f.child_by_field_name("result")?;
            if ty.kind() == "parameter_list" {
                let param = only_child(ty)?;
                if param
                    .children_by_field_name("name", &mut param.walk())
                    .count()
                    > 1
                {
                    return None;
                }
                ty = param.child_by_field_name("type")?;
            }
            (ty.kind() == "pointer_type" && http_type(ty, "Client", imports, code))
                .then(|| node_str(f.child_by_field_name("name")?, code).map(str::to_owned))?
        })
        .collect()
}

#[derive(Default)]
pub(in crate::cfg) struct Reads {
    pub(in crate::cfg) responses: HashSet<usize>,
    pub(in crate::cfg) requests: HashSet<usize>,
}

pub(in crate::cfg) fn reads(
    root: Node,
    code: &[u8],
    imports: &[GoImport],
    packages: Option<&MongoPackages>,
    path: &Path,
) -> Reads {
    let mut reads = Reads::default();
    let aliased = imports.iter().any(|i| i.aliased && i.path == "net/http");
    if !aliased && !code.windows(4).any(|w| w == b"Body") {
        return reads;
    }
    let package = pkg(root, code).and_then(|p| packages?.bindings(path, p));
    let imports = import_bindings(
        imports.to_vec(),
        packages.and_then(|p| p.vendored_imports(path)),
    );
    if !imports.values().any(|p| p == "net/http")
        && package.is_none_or(|p| p.http_client_factories.is_empty())
    {
        return reads;
    }
    let local = client_factories(root, code, &imports);
    let mut declarations = GoLocalDeclarations::default();
    let mut stable = StableReads {
        code,
        imports: &imports,
        cutoffs: HashMap::new(),
    };
    for selector in descendants(root).filter(|n| {
        n.kind() == "selector_expression"
            && (aliased
                || n.child_by_field_name("field")
                    .and_then(|f| node_str(f, code))
                    == Some("Body"))
    }) {
        let Some(receiver) = selector
            .child_by_field_name("operand")
            .filter(|r| r.kind() == "identifier")
        else {
            continue;
        };
        let name = node_str(receiver, code).unwrap_or_default();
        // These are the literal request-name matchers. Typed request formals of
        // any name continue through the regular alias and operand classifiers.
        let response_name = name.eq_ignore_ascii_case("r") || name == "Request";
        if !aliased && !response_name {
            continue;
        }
        let Some(binding) = declarations.binding(receiver, name, code) else {
            continue;
        };
        let Some(decl) = binding.parent() else {
            continue;
        };
        if aliased
            && decl.kind() == "parameter_declaration"
            && let Some(ty) = decl.child_by_field_name("type")
            && super::parts(ty, code).is_some_and(|(q, _)| q != "http")
            && http_type(ty, "Request", &imports, code)
            && stable.unchanged(receiver, binding, name, &mut declarations)
        {
            reads.requests.insert(selector.id());
        }
        if !response_name
            || selector
                .child_by_field_name("field")
                .and_then(|f| node_str(f, code))
                != Some("Body")
        {
            continue;
        }
        let response = if decl.kind() == "parameter_declaration" {
            decl.child_by_field_name("type")
                .is_some_and(|ty| http_type(ty, "Response", &imports, code))
        } else {
            let Some(short) = decl
                .parent()
                .filter(|n| n.kind() == "short_var_declaration")
            else {
                continue;
            };
            if go_redeclared_parameter(short, name, code).is_some() {
                continue;
            }
            let Some((call, Some(0))) = go_bound_expression(short, name, code) else {
                continue;
            };
            let Some((client, method)) = selector_call(call, code) else {
                continue;
            };
            if !matches!(method, "Do" | "Get" | "Head" | "Post" | "PostForm") {
                continue;
            }
            match client.kind() {
                // `http.Get(url)` and the other package helpers send through the default client.
                "identifier" if method != "Do" && net_http_package(client, &imports, code) => true,
                "selector_expression" => {
                    client
                        .child_by_field_name("field")
                        .and_then(|f| node_str(f, code))
                        == Some("DefaultClient")
                        && client
                            .child_by_field_name("operand")
                            .filter(|q| q.kind() == "identifier")
                            .is_some_and(|q| net_http_package(q, &imports, code))
                }
                "identifier" => {
                    let name = node_str(client, code).unwrap_or_default();
                    declarations
                        .binding(client, name, code)
                        .is_some_and(|id| client_binding(id, name, &imports, code))
                }
                "call_expression" => client
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "identifier")
                    .and_then(|f| node_str(f, code))
                    .is_some_and(|f| {
                        !go_name_bound_locally(client, f, code)
                            && (local.contains(f)
                                || package.is_some_and(|p| p.http_client_factories.contains(f)))
                    }),
                _ => false,
            }
        };
        if response && stable.unchanged(receiver, binding, name, &mut declarations) {
            reads.responses.insert(selector.id());
        }
    }
    reads
}

// After the receiver escaped, an alias could have replaced its Body with an
// incoming stream. Retain the name-based source when a write can reach this read.
struct StableReads<'a> {
    code: &'a [u8],
    imports: &'a Imports,
    cutoffs: HashMap<usize, usize>,
}

impl StableReads<'_> {
    fn unchanged(
        &mut self,
        receiver: Node,
        binding: Node,
        name: &str,
        declarations: &mut GoLocalDeclarations,
    ) -> bool {
        let Some(func) = std::iter::successors(receiver.parent(), |p| p.parent()).find(|p| {
            matches!(
                p.kind(),
                "for_statement" | "function_declaration" | "method_declaration" | "func_literal"
            )
        }) else {
            return false;
        };
        if func.kind() == "for_statement" || binding.start_byte() < func.start_byte() {
            return false;
        }
        let Some(body) = func.child_by_field_name("body") else {
            return false;
        };
        let code = self.code;
        let imports = self.imports;
        let cutoff = self.cutoffs.entry(binding.id()).or_insert_with(|| {
            let ty = binding.parent().and_then(|p| p.child_by_field_name("type"));
            let pointer = ty.is_some_and(|t| t.kind() == "pointer_type");
            let request = ty.is_some_and(|t| http_type(t, "Request", imports, code));
            let opposite = if request { "Response" } else { "Request" };
            let mut earliest = usize::MAX;
            for n in descendants(body) {
                if n.kind() == "goto_statement" {
                    return 0;
                }
                if n.start_byte() <= binding.start_byte() || n.start_byte() >= earliest {
                    continue;
                }
                if pointer && writes_body(n, opposite, imports, declarations, code) {
                    earliest = n.start_byte();
                }
                if n.kind() == "identifier"
                    && node_str(n, code) == Some(name)
                    && declarations.binding(n, name, code) == Some(binding)
                    && !shadows_binding(n, binding, name, code)
                    && !observes_response(n, code)
                    && !(request && client_argument(n, imports, declarations, code))
                {
                    earliest = n.start_byte();
                }
            }
            earliest
        });
        receiver.start_byte() <= *cutoff
    }
}

fn shadows_binding(id: Node, binding: Node, name: &str, code: &[u8]) -> bool {
    let Some(list) = id.parent() else {
        return false;
    };
    let Some(short) = list.parent().filter(|p| {
        p.kind() == "short_var_declaration" && p.child_by_field_name("left") == Some(list)
    }) else {
        return false;
    };
    short
        .parent()
        .is_some_and(|scope| binding.start_byte() < scope.start_byte())
        && go_redeclared_parameter(short, name, code).is_none()
}

// Do may consume the incoming stream. Its return value is a distinct response.
fn client_argument(
    id: Node,
    imports: &Imports,
    declarations: &mut GoLocalDeclarations,
    code: &[u8],
) -> bool {
    let Some(call) = id
        .parent()
        .filter(|p| p.kind() == "argument_list")
        .and_then(|p| p.parent())
    else {
        return false;
    };
    let Some((client, "Do")) = selector_call(call, code) else {
        return false;
    };
    client.kind() == "identifier"
        && node_str(client, code).is_some_and(|name| {
            declarations
                .binding(client, name, code)
                .is_some_and(|id| client_binding(id, name, imports, code))
        })
}

fn writes_body(
    n: Node,
    opposite: &str,
    imports: &Imports,
    declarations: &mut GoLocalDeclarations,
    code: &[u8],
) -> bool {
    let target = match n.kind() {
        "assignment_statement" => n.child_by_field_name("left"),
        "unary_expression"
            if n.child_by_field_name("operator")
                .and_then(|op| node_str(op, code))
                == Some("&") =>
        {
            n.child_by_field_name("operand")
        }
        _ => None,
    };
    target.is_some_and(|target| {
        let choose = |part: Node| {
            let part = crate::patterns::go_jwt::unparen(part);
            let projection = part.kind() == "selector_expression"
                && part
                    .child_by_field_name("field")
                    .and_then(|f| node_str(f, code))
                    == Some("Body")
                || part.kind() == "unary_expression"
                    && part
                        .child_by_field_name("operator")
                        .and_then(|op| node_str(op, code))
                        == Some("*");
            if !projection {
                return false;
            }
            // Request and Response are distinct Go types, even when both use the same field name.
            !part
                .child_by_field_name("operand")
                .filter(|n| n.kind() == "identifier")
                .and_then(|id| declarations.binding(id, node_str(id, code)?, code))
                .and_then(|id| id.parent()?.child_by_field_name("type"))
                .is_some_and(|ty| http_type(ty, opposite, imports, code))
        };
        if target.kind() == "expression_list" {
            target.named_children(&mut target.walk()).any(choose)
        } else {
            let mut choose = choose;
            choose(target)
        }
    })
}

// A reader receives the stream by value. It cannot assign the Body field.
fn observes_response(id: Node, code: &[u8]) -> bool {
    let Some(parent) = id.parent() else {
        return false;
    };
    if parent.kind() == "selector_expression"
        && parent.child_by_field_name("operand") == Some(id)
        && matches!(
            parent
                .child_by_field_name("field")
                .and_then(|f| node_str(f, code)),
            Some("StatusCode" | "Status" | "ContentLength")
        )
    {
        return true;
    }
    if parent.kind() == "binary_expression" {
        return ["left", "right"].iter().any(|field| {
            parent
                .child_by_field_name(field)
                .is_some_and(|n| n.kind() == "nil")
        });
    }
    if parent.kind() == "selector_expression"
        && parent.child_by_field_name("operand") == Some(id)
        && parent
            .child_by_field_name("field")
            .and_then(|f| node_str(f, code))
            == Some("Body")
    {
        if let Some(args) = parent.parent().filter(|n| n.kind() == "argument_list")
            && let Some(call) = args.parent()
            && let Some((pkg, method)) = selector_call(call, code)
            && matches!(method, "ReadAll" | "LimitReader" | "MultiReader")
            && crate::cfg::go_import_at(pkg, code)
                .is_some_and(|i| i.path == "io" || i.path == "io/ioutil" && method == "ReadAll")
        {
            return true;
        }
        let Some(call) = parent.parent().and_then(|n| n.parent()) else {
            return false;
        };
        return call.parent().is_some_and(|n| n.kind() == "defer_statement")
            && matches!(selector_call(call, code), Some((stream, "Close")) if stream == parent);
    }
    false
}
