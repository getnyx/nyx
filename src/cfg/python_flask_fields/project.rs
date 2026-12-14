//! Follow an application's parser settings to the blueprints it registers.
use super::hooks::{AppSettings, ParserHooks};
use super::schema::Fields;
use super::{PythonBindings, named};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;

type Blueprints = BTreeMap<String, AppSettings>;

#[derive(Debug, Default)]
pub struct FlaskRegistrations(BTreeMap<PathBuf, Arc<RouteFile>>);

#[derive(Debug, Default, Hash)]
struct RouteFile {
    registrations: Blueprints,
    shadowed_packages: BTreeSet<String>,
    /// Fields of schemas this file imports from project modules, by imported path.
    schemas: BTreeMap<String, Fields>,
    /// Some project module mentions `APISPEC_FORMAT_RESPONSE` or loads settings from a file
    /// or the environment.
    formatter_named: bool,
    /// Whether each project callable this file calls may build a response, by imported path.
    callables: BTreeMap<String, bool>,
    /// Top-level names of the project's own modules and packages.
    project_tops: Arc<BTreeSet<String>>,
}

impl FlaskRegistrations {
    pub(crate) fn collect(root: &Path, files: &[PathBuf]) -> Option<Self> {
        let python: HashSet<_> = files
            .iter()
            .filter(|file| file.extension().is_some_and(|ext| ext == "py"))
            .map(PathBuf::as_path)
            .collect();
        if python.is_empty() {
            return None;
        }
        let mut registrations: BTreeMap<PathBuf, Blueprints> = BTreeMap::new();
        // A formatter set through a config object, file or mapping the app reads is not
        // traced; any mention of the setting counts as a replacement. Settings loaded from
        // a file or the environment are not read, so loading them counts too.
        let mut formatter_named = false;
        for &file in &python {
            let Ok(code) = std::fs::read(file) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&code) else {
                continue;
            };
            formatter_named |= [
                "APISPEC_FORMAT_RESPONSE",
                "from_pyfile",
                "from_envvar",
                "from_file",
                "from_prefixed_env",
            ]
            .iter()
            .any(|setting| text.contains(setting));
            if !text.contains("register_blueprint") {
                continue;
            }
            let Some(tree) = crate::ast::python_registration_tree(&code, file, root) else {
                continue;
            };
            let bindings = PythonBindings::build(tree.root_node(), &code);
            let hooks = ParserHooks::get(tree.root_node(), &code, &bindings);
            let mut work = vec![tree.root_node()];
            while let Some(node) = work.pop() {
                work.extend(node.named_children(&mut node.walk()));
                if node.kind() != "call" {
                    continue;
                }
                let Some(callee) = node.child_by_field_name("function") else {
                    continue;
                };
                if !callee
                    .child_by_field_name("attribute")
                    .is_some_and(|method| method.utf8_text(&code) == Ok("register_blueprint"))
                {
                    continue;
                }
                let Some(app) = callee.child_by_field_name("object") else {
                    continue;
                };
                let Some(arg) = node
                    .child_by_field_name("arguments")
                    .and_then(|args| named(args).next())
                else {
                    continue;
                };
                let blueprint = if arg.kind() == "keyword_argument"
                    && arg
                        .child_by_field_name("name")
                        .is_some_and(|key| key.utf8_text(&code) == Ok("blueprint"))
                {
                    arg.child_by_field_name("value").unwrap_or(arg)
                } else {
                    arg
                };
                let target = if let Some(path) = bindings.qualify_imported_alias(blueprint, &code) {
                    imported_blueprint(root, file, &path, &python)
                } else if blueprint.kind() == "identifier" {
                    blueprint
                        .utf8_text(&code)
                        .ok()
                        .map(|name| (file.to_owned(), name.to_owned()))
                } else {
                    None
                };
                let Some((path, name)) = target else {
                    continue;
                };
                let mut config = hooks.app(app, &code, &bindings);
                // A custom parser cannot contribute a proven string source to this formatter.
                config.formatter &= !config.parser;
                registrations
                    .entry(path)
                    .or_default()
                    .entry(name)
                    .and_modify(|prior| {
                        // Any app with the default parser can deliver a request. Conversely,
                        // every app must use JSON for the implicit HTML sink to be excluded.
                        prior.parser &= config.parser;
                        prior.formatter |= config.formatter;
                        prior.any_formatter |= config.any_formatter;
                    })
                    .or_insert(config);
            }
        }
        // The default registration gives the same result as no project information.
        let mut changed = BTreeMap::new();
        let locals = local_frameworks(&python);
        let mut schemas = imported_schemas(root, &python, &locals);
        let project_tops = Arc::new(project_tops(&python));
        let mut callables = view_callables(root, &python, &project_tops);
        for &file in &python {
            let mut registered = registrations.remove(file).unwrap_or_default();
            registered.retain(|_, setting| *setting != AppSettings::default());
            let shadowed_packages = shadowed(root, file, &python, &locals);
            let schemas = schemas.remove(file).unwrap_or_default();
            let view_callables = callables.remove(file);
            if !registered.is_empty()
                || !shadowed_packages.is_empty()
                || !schemas.is_empty()
                || formatter_named
                || view_callables.is_some()
            {
                changed.insert(
                    file.to_path_buf(),
                    Arc::new(RouteFile {
                        registrations: registered,
                        shadowed_packages,
                        schemas,
                        formatter_named,
                        callables: view_callables.unwrap_or_default(),
                        project_tops: project_tops.clone(),
                    }),
                );
            }
        }
        (!changed.is_empty()).then_some(Self(changed))
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        let mut hash = DefaultHasher::new();
        self.0.hash(&mut hash);
        hash.finish()
    }
}

fn shadowed(
    root: &Path,
    file: &Path,
    files: &HashSet<&Path>,
    locals: &BTreeMap<PathBuf, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut packages = BTreeSet::new();
    if !locals.is_empty() {
        for dir in [Some(root), file.parent(), import_root(file, files)]
            .into_iter()
            .flatten()
        {
            if let Some(local) = locals.get(dir) {
                packages.extend(local.iter().cloned());
            }
        }
    }
    packages
}

/// A parsed project module that may declare schemas.
struct Module {
    code: Vec<u8>,
    tree: tree_sitter::Tree,
    bindings: PythonBindings,
}

/// Fields of the project schemas that parser decorators name through an import, keyed by the
/// importing file and the imported path.
fn imported_schemas(
    root: &Path,
    files: &HashSet<&Path>,
    locals: &BTreeMap<PathBuf, BTreeSet<String>>,
) -> BTreeMap<PathBuf, BTreeMap<String, Fields>> {
    let libraries = |file: &Path| {
        let packages = shadowed(root, file, files, locals);
        ["flask_apispec", "marshmallow", "webargs"]
            .iter()
            .all(|package| !packages.contains(*package))
    };
    let mut modules: BTreeMap<PathBuf, Option<Module>> = BTreeMap::new();
    let mut found = BTreeMap::new();
    for &file in files {
        let Ok(code) = std::fs::read(file) else {
            continue;
        };
        if !std::str::from_utf8(&code)
            .is_ok_and(|s| s.contains("use_kwargs") || s.contains("use_args"))
            || !libraries(file)
        {
            continue;
        }
        let Some(tree) = crate::ast::python_registration_tree(&code, file, root) else {
            continue;
        };
        let bindings = PythonBindings::build(tree.root_node(), &code);
        let mut schemas = BTreeMap::new();
        let mut work = vec![tree.root_node()];
        while let Some(node) = work.pop() {
            work.extend(named(node));
            if node.kind() != "decorator" {
                continue;
            }
            let Some(call) = node.named_child(0).filter(|call| call.kind() == "call") else {
                continue;
            };
            let parser = call
                .child_by_field_name("function")
                .and_then(|function| bindings.imported_callable(function, &code))
                .is_some_and(|path| path.ends_with(".use_kwargs") || path.ends_with(".use_args"));
            let Some(mut candidate) = call
                .child_by_field_name("arguments")
                .and_then(|args| named(args).next())
                .filter(|_| parser)
            else {
                continue;
            };
            for _ in 0..4 {
                let node = super::super::unwrap_parens(candidate);
                if matches!(node.kind(), "identifier" | "attribute")
                    && let Some(path) = bindings.qualify_imported_alias(node, &code)
                    && !schemas.contains_key(&path)
                    && let Some((target, name)) = imported_blueprint(root, file, &path, files)
                    && let Some(fields) = modules
                        .entry(target.clone())
                        .or_insert_with(|| {
                            let code = std::fs::read(&target).ok()?;
                            if !std::str::from_utf8(&code).is_ok_and(|s| s.contains("marshmallow"))
                                || !libraries(&target)
                            {
                                return None;
                            }
                            let tree = crate::ast::python_registration_tree(&code, &target, root)?;
                            let bindings = PythonBindings::build(tree.root_node(), &code);
                            Some(Module {
                                code,
                                tree,
                                bindings,
                            })
                        })
                        .as_ref()
                        .and_then(|module| module_schema(module, &name))
                {
                    schemas.insert(path, fields);
                }
                let next = match node.kind() {
                    "call" => node.child_by_field_name("function"),
                    "identifier" => bindings.constant_candidate(node, &code),
                    _ => None,
                };
                let Some(next) = next else {
                    break;
                };
                candidate = next;
            }
        }
        if !schemas.is_empty() {
            found.insert(file.to_path_buf(), schemas);
        }
    }
    found
}

/// A module-level schema class, or a schema instance assigned once at module level.
fn module_schema(module: &Module, name: &str) -> Option<Fields> {
    let root = module.tree.root_node();
    let value = module.bindings.module_binding(root, name)?;
    if value.kind() == "class_definition" {
        super::schema::class_fields(value, &module.code, &module.bindings, 4)
    } else {
        super::schema::resolve(value, &module.code, &module.bindings)
    }
}

fn imported_blueprint(
    root: &Path,
    file: &Path,
    path: &str,
    files: &HashSet<&Path>,
) -> Option<(PathBuf, String)> {
    let parts = path.trim_start_matches('.');
    let dots = path.len() - parts.len();
    let (module, name) = parts.rsplit_once('.').unwrap_or(("", parts));
    let mut dir = file.parent()?;
    if dots == 0 {
        // A source-layout package can be below the selected scan root.
        dir = import_root(file, files)?;
        if !dir.starts_with(root) {
            dir = root;
        }
    } else {
        for _ in 1..dots {
            dir = dir.parent()?;
        }
    }
    let module = module.replace('.', "/");
    let mut candidates = [Some(dir), (dots == 0 && dir != root).then_some(root)]
        .into_iter()
        .flatten()
        .map(|dir| dir.join(&module))
        .flat_map(|module| [module.with_extension("py"), module.join("__init__.py")])
        .filter(|p| files.contains(p.as_path()));
    let target = candidates.next()?;
    candidates
        .next()
        .is_none()
        .then(|| (target, name.to_owned()))
}

fn import_root<'a>(file: &'a Path, files: &HashSet<&Path>) -> Option<&'a Path> {
    let mut dir = file.parent()?;
    while files.contains(dir.join("__init__.py").as_path()) {
        dir = dir.parent()?;
    }
    Some(dir)
}

fn local_frameworks(files: &HashSet<&Path>) -> BTreeMap<PathBuf, BTreeSet<String>> {
    let mut roots = BTreeMap::<PathBuf, BTreeSet<String>>::new();
    for &file in files {
        let target = if file.file_name().is_some_and(|name| name == "__init__.py") {
            file.parent()
                .and_then(|dir| Some((dir.file_name()?.to_str()?, dir.parent()?)))
        } else {
            file.file_stem()
                .and_then(|s| Some((s.to_str()?, file.parent()?)))
        };
        // Packages whose decorators the view model trusts by import path.
        if let Some((
            name @ ("flask" | "flask_apispec" | "flask_cors" | "flask_jwt_extended" | "flask_login"
            | "marshmallow" | "webargs"),
            dir,
        )) = target
        {
            roots
                .entry(dir.to_owned())
                .or_default()
                .insert(name.to_owned());
        }
    }
    roots
}

pub(super) fn external(path: &str) -> bool {
    let package = path.split('.').next().unwrap_or(path);
    REGISTRATIONS.with_borrow(|scope| {
        scope
            .as_ref()
            .is_none_or(|scope| !scope.shadowed_packages.contains(package))
    })
}

thread_local! {
    static REGISTRATIONS: RefCell<Option<Arc<RouteFile>>> = const { RefCell::new(None) };
}

pub(crate) struct FlaskRegistrationScope(Option<Arc<RouteFile>>);

impl FlaskRegistrationScope {
    pub(crate) fn enter(project: Option<&FlaskRegistrations>, file: &Path) -> Self {
        Self(REGISTRATIONS.replace(project.and_then(|p| p.0.get(file)).cloned()))
    }
}

impl Drop for FlaskRegistrationScope {
    fn drop(&mut self) {
        REGISTRATIONS.replace(self.0.take());
    }
}

pub(super) fn settings(name: &str) -> AppSettings {
    REGISTRATIONS.with_borrow(|file| {
        file.as_ref()
            .and_then(|settings| settings.registrations.get(name))
            .copied()
            .unwrap_or_default()
    })
}

/// Whether some module of the project mentions flask-apispec's formatter setting or loads
/// settings this scan does not read.
pub(super) fn formatter_named() -> bool {
    REGISTRATIONS.with_borrow(|file| file.as_ref().is_some_and(|file| file.formatter_named))
}

/// Top-level names under which project modules can be imported.
fn project_tops(files: &HashSet<&Path>) -> BTreeSet<String> {
    let mut tops = BTreeSet::new();
    for &file in files {
        let Some(base) = import_root(file, files) else {
            continue;
        };
        let Ok(relative) = file.strip_prefix(base) else {
            continue;
        };
        let mut parts = relative.components();
        let first = parts.next();
        let top = if parts.next().is_some() {
            first.and_then(|part| part.as_os_str().to_str())
        } else {
            file.file_stem().and_then(|stem| stem.to_str())
        };
        if let Some(top) = top {
            tops.insert(top.to_owned());
        }
    }
    tops
}

type ParsedModule = Option<(Vec<u8>, tree_sitter::Tree, PythonBindings)>;

thread_local! {
    /// Project names while callables of other modules are being judged.
    static COLLECTING: RefCell<Option<Arc<BTreeSet<String>>>> = const { RefCell::new(None) };
}

fn project_path(path: &str, tops: &BTreeSet<String>) -> bool {
    path.starts_with('.') || tops.contains(path.split('.').next().unwrap_or(path))
}

/// For each module that uses flask-apispec, whether each project callable it calls may build
/// a response. A callable that does not resolve to one definition may.
fn view_callables(
    root: &Path,
    files: &HashSet<&Path>,
    tops: &Arc<BTreeSet<String>>,
) -> BTreeMap<PathBuf, BTreeMap<String, bool>> {
    struct Collecting;
    impl Drop for Collecting {
        fn drop(&mut self) {
            COLLECTING.with(|tops| tops.replace(None));
        }
    }
    COLLECTING.with(|active| active.replace(Some(tops.clone())));
    let _collecting = Collecting;
    let mut modules: BTreeMap<PathBuf, ParsedModule> = BTreeMap::new();
    let mut found = BTreeMap::new();
    for &file in files {
        let Ok(code) = std::fs::read(file) else {
            continue;
        };
        if !std::str::from_utf8(&code).is_ok_and(|s| s.contains("flask_apispec")) {
            continue;
        }
        let Some(tree) = crate::ast::python_registration_tree(&code, file, root) else {
            continue;
        };
        let bindings = PythonBindings::build(tree.root_node(), &code);
        let mut callables = BTreeMap::new();
        let mut work = vec![tree.root_node()];
        while let Some(node) = work.pop() {
            work.extend(named(node));
            if node.kind() != "call" {
                continue;
            }
            let Some(path) = node
                .child_by_field_name("function")
                .and_then(|callee| bindings.qualify_imported_alias(callee, &code))
                .filter(|path| !callables.contains_key(path) && project_path(path, tops))
            else {
                continue;
            };
            let verdict = resolve_callable(root, file, &path, files, &mut modules);
            callables.insert(path, verdict);
        }
        found.insert(file.to_path_buf(), callables);
    }
    found
}

/// Whether the project definition an imported path names may build a response.
fn resolve_callable(
    root: &Path,
    file: &Path,
    path: &str,
    files: &HashSet<&Path>,
    modules: &mut BTreeMap<PathBuf, ParsedModule>,
) -> bool {
    let parts = path.trim_start_matches('.');
    let dots = &path[..path.len() - parts.len()];
    let segments: Vec<&str> = parts.split('.').collect();
    for named_at in (0..segments.len()).rev() {
        let prefix = format!("{dots}{}", segments[..=named_at].join("."));
        let Some((target, name)) = imported_blueprint(root, file, &prefix, files) else {
            continue;
        };
        let Some((code, tree, bindings)) = modules
            .entry(target.clone())
            .or_insert_with(|| {
                let code = std::fs::read(&target).ok()?;
                let tree = crate::ast::python_registration_tree(&code, &target, root)?;
                let bindings = PythonBindings::build(tree.root_node(), &code);
                Some((code, tree, bindings))
            })
            .as_ref()
        else {
            return true;
        };
        let module = tree.root_node();
        let rest = &segments[named_at + 1..];
        if let Some(function) = bindings.exported_function(module, &name) {
            return !rest.is_empty()
                || super::function_may_return_response(function, code, bindings, 6);
        }
        let Some(class) = bindings
            .module_binding(module, &name)
            .filter(|binding| binding.kind() == "class_definition")
        else {
            // A value such as a lambda, a partial or a re-export can be any callable.
            return true;
        };
        return match rest {
            [] => super::class_may_be_response(class, code, bindings, 6),
            [method] => super::class_method(class, method, code).is_none_or(|function| {
                super::function_may_return_response(function, code, bindings, 6)
            }),
            // An attribute of a class attribute is judged by its name, as any method is.
            _ => false,
        };
    }
    true
}

/// Whether a callable imported from the project may build a response. Library paths are
/// judged by their names elsewhere.
pub(super) fn imported_may_build_response(path: &str) -> bool {
    if let Some(tops) = COLLECTING.with_borrow(|tops| tops.clone()) {
        return project_path(path, &tops);
    }
    REGISTRATIONS.with_borrow(|file| match file {
        Some(file) => file
            .callables
            .get(path)
            .copied()
            .unwrap_or_else(|| project_path(path, &file.project_tops)),
        None => path.starts_with('.'),
    })
}

/// Fields of a schema the current file imports from a project module.
pub(super) fn schema(path: &str) -> Option<Fields> {
    REGISTRATIONS.with_borrow(|file| file.as_ref()?.schemas.get(path).cloned())
}
