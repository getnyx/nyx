//! Static deployment evidence for Dockerfile runtime checks.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use yaml_rust2::Yaml;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;
use yaml_rust2::yaml::Hash;

#[derive(Default)]
pub(super) struct Builds {
    pub(super) wasi_only: HashSet<PathBuf>,
    /// Stages selected by local builds, keyed by canonical Dockerfile path.
    /// An empty name designates the default stage.
    pub(super) targets: HashMap<PathBuf, HashSet<String>>,
}

pub(super) fn resolve_builds(paths: &[PathBuf]) -> Builds {
    let mut projects: HashMap<PathBuf, Vec<(&Path, FileKind)>> = HashMap::new();
    let mut standalone = HashMap::new();
    for path in paths {
        let Some(kind) = FileKind::classify(path) else {
            if let Some(document) = standalone_document(path)
                && let Ok(path) = path.canonicalize()
            {
                standalone.insert(path, document);
            }
            continue;
        };
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(directory) = directory.canonicalize() {
            projects.entry(directory).or_default().push((path, kind));
        }
    }

    let mut builds = HashMap::<PathBuf, bool>::new();
    let mut unresolved = Vec::new();
    let mut references = Vec::new();
    let mut targets = HashMap::<PathBuf, HashSet<String>>::new();
    for (directory, mut files) in projects {
        files.sort_unstable_by_key(|(path, kind)| (*kind, *path));
        files.dedup();
        let mut review = Review::default();
        let mut docs = Vec::new();
        let mut base = None;
        let mut overlay = None;
        for (path, kind) in &files {
            match kind {
                FileKind::Base(_) if base.is_none() => base = Some(docs.len()),
                FileKind::Override(_) if overlay.is_none() => overlay = Some(docs.len()),
                _ => {}
            }
            let document = load(path);
            review.unresolved |= document.is_none();
            docs.push(document);
        }
        for ((_, kind), document) in files.iter().zip(&docs) {
            if !matches!(kind, FileKind::Override(_))
                && let Some(document) = document
            {
                review.inspect_layers(&directory, &[document]);
            }
        }
        if let (Some(base), Some(overlay)) = (base, overlay)
            && let (Some(base), Some(overlay)) = (&docs[base], &docs[overlay])
        {
            review.inspect_layers(&directory, &[base, overlay]);
            // Explicit file lists can apply the conventional override first.
            review.inspect_layers(&directory, &[overlay, base]);
        }
        if files.len() > 1 && !(files.len() == 2 && base.is_some() && overlay.is_some()) {
            let layers: Vec<_> = docs.iter().flatten().collect();
            review.veto_alternate_layers(&directory, &layers);
            // Additional layers may be composed with a different order or base directory.
            review.unresolved = true;
        } else if let ([(_, FileKind::Override(_))], [document]) =
            (files.as_slice(), docs.as_slice())
        {
            if let Some(document) = document {
                review.inspect_layers(&directory, &[document]);
            }
            review.unresolved = true;
        }
        for (dockerfile, wasi_only) in review.builds {
            let proven = wasi_only && !review.unresolved;
            builds
                .entry(dockerfile)
                .and_modify(|prior| *prior &= proven)
                .or_insert(proven);
        }
        if review.unresolved {
            unresolved.push(directory);
        }
        merge_targets(&mut targets, review.targets);
        references.extend(review.references);
    }
    let referenced = resolve_references(
        paths,
        references,
        &mut builds,
        &mut unresolved,
        &mut targets,
    );
    let mut references = Vec::new();
    for (path, document) in standalone {
        // Referenced fragments use the importing project's service selection
        // and context. Other Compose files can be selected explicitly via -f.
        if referenced.contains(&path) {
            continue;
        }
        let Some(directory) = path.parent() else {
            continue;
        };
        let mut review = Review::default();
        review.inspect_layers(directory, &[&document]);
        for path in review.builds.into_keys() {
            builds.insert(path, false);
        }
        if review.unresolved {
            unresolved.push(directory.to_path_buf());
        }
        merge_targets(&mut targets, review.targets);
        references.extend(review.references);
    }
    resolve_references(
        paths,
        references,
        &mut builds,
        &mut unresolved,
        &mut targets,
    );
    let wasi_only = builds
        .into_iter()
        .filter(|(path, wasi_only)| {
            *wasi_only
                && !unresolved
                    .iter()
                    .any(|directory| path.starts_with(directory))
        })
        .map(|(path, _)| path)
        .collect();
    targets.retain(|path, names| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_none_or(|name| !super::is_dockerfile(name))
            || names.iter().any(|name| !name.is_empty())
    });
    Builds { wasi_only, targets }
}

fn standalone_document(path: &Path) -> Option<Yaml> {
    if !matches!(path.extension()?.to_str()?, "yaml" | "yml" | "json") {
        return None;
    }
    let source = fs::read_to_string(path).ok()?;
    if !(source.contains("services") && source.contains("build")) {
        return None;
    }
    let document = parse_yaml(&source)?;
    let model = merge_layers(&[&document]);
    model["services"]
        .as_hash()?
        .values()
        .any(|service| !absent(&service["build"]))
        .then_some(document)
}

fn merge_targets(
    existing: &mut HashMap<PathBuf, HashSet<String>>,
    incoming: HashMap<PathBuf, HashSet<String>>,
) {
    for (file, targets) in incoming {
        existing.entry(file).or_default().extend(targets);
    }
}

fn resolve_references(
    paths: &[PathBuf],
    mut references: Vec<Reference>,
    builds: &mut HashMap<PathBuf, bool>,
    unresolved: &mut Vec<PathBuf>,
    targets: &mut HashMap<PathBuf, HashSet<String>>,
) -> HashSet<PathBuf> {
    let mut referenced = HashSet::new();
    if references.is_empty() {
        return referenced;
    }
    let inventory: HashSet<_> = paths
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    let mut visited = HashSet::new();
    while let Some(Reference {
        files,
        directory,
        incomplete,
        service,
        build,
    }) = references.pop()
    {
        let directory = directory.canonicalize().unwrap_or(directory);
        let files: Vec<_> = files
            .into_iter()
            .map(|path| {
                path.canonicalize()
                    .ok()
                    .filter(|path| inventory.contains(path))
            })
            .collect();
        referenced.extend(files.iter().flatten().cloned());
        if !visited.insert((
            files.clone(),
            directory.clone(),
            incomplete,
            service.clone(),
            build.clone(),
        )) {
            continue;
        }
        let mut review = Review::default();
        let docs: Vec<_> = files
            .iter()
            .filter_map(|path| {
                let doc = path.as_deref().and_then(load);
                review.unresolved |= doc.is_none();
                doc
            })
            .collect();
        if let Some(build) = build {
            if let [doc] = docs.as_slice() {
                let doc = merge_layers(&[doc]);
                if let Some(name) = service.as_deref() {
                    review.extended_service(&directory, &doc, name, build);
                } else {
                    review.unknown_extended_service(&directory, &doc, &build);
                }
            } else {
                review.veto_extended_build(&build);
            }
        } else {
            let layers: Vec<_> = docs.iter().collect();
            review.inspect_layers(&directory, &layers);
            if review.unresolved || incomplete || files.len() != docs.len() {
                for doc in &docs {
                    review.inspect_layers(&directory, &[doc]);
                }
            }
        }
        for path in review.builds.keys() {
            if let Some(wasi_only) = builds.get_mut(path) {
                *wasi_only = false;
            }
        }
        // A reference can merge a different platform or a different path into a
        // service. Keep advice within that project when its model is incomplete.
        if review.unresolved || incomplete || files.len() > 1 {
            unresolved.push(directory);
        }
        merge_targets(targets, review.targets);
        references.extend(review.references);
    }
    referenced
}

struct Reference {
    files: Vec<PathBuf>,
    directory: PathBuf,
    incomplete: bool,
    service: Option<String>,
    build: Option<ExtendedBuild>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct ExtendedBuild {
    project_directory: PathBuf,
    declared: bool,
    context: Option<(PathBuf, Yaml)>,
    dockerfile: Option<Yaml>,
    inline: Option<Yaml>,
    target: Option<Yaml>,
    platform: Option<Yaml>,
    build_platforms: Vec<Yaml>,
}

impl ExtendedBuild {
    fn new(project_directory: &Path) -> Self {
        Self {
            project_directory: project_directory.to_path_buf(),
            declared: false,
            context: None,
            dockerfile: None,
            inline: None,
            target: None,
            platform: None,
            build_platforms: Vec::new(),
        }
    }

    fn inherit(&mut self, directory: &Path, service: &Yaml) {
        let build = &service["build"];
        if self.platform.is_none() && !absent(&service["platform"]) {
            self.platform = Some(service["platform"].clone());
        }
        if !absent(&build["platforms"]) && !self.build_platforms.contains(&build["platforms"]) {
            self.build_platforms.push(build["platforms"].clone());
        }
        self.declared |= !absent(build);
        let context = context_field(build);
        if self.context.is_none() && !absent(context) {
            self.context = Some((directory.to_path_buf(), context.clone()));
        }
        if self.dockerfile.is_none() && !absent(&build["dockerfile"]) {
            self.dockerfile = Some(build["dockerfile"].clone());
        }
        if self.inline.is_none() && !absent(&build["dockerfile_inline"]) {
            self.inline = Some(build["dockerfile_inline"].clone());
        }
        if self.target.is_none() && !absent(&build["target"]) {
            self.target = Some(build["target"].clone());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum FileKind {
    Base(usize),
    Override(usize),
    Variant,
}

impl FileKind {
    fn classify(path: &Path) -> Option<Self> {
        const BASES: &[&str] = &[
            "compose.yaml",
            "compose.yml",
            "docker-compose.yml",
            "docker-compose.yaml",
        ];
        const OVERRIDES: &[&str] = &[
            "compose.override.yml",
            "compose.override.yaml",
            "docker-compose.override.yml",
            "docker-compose.override.yaml",
        ];
        let filename = path.file_name()?.to_str()?;
        if let Some(rank) = BASES.iter().position(|base| *base == filename) {
            return Some(Self::Base(rank));
        }
        if let Some(rank) = OVERRIDES.iter().position(|overlay| *overlay == filename) {
            return Some(Self::Override(rank));
        }
        if !matches!(path.extension()?.to_str()?, "yaml" | "yml" | "json") {
            return None;
        }
        let name = path.file_stem()?.to_str()?;
        let suffix = name
            .strip_prefix("docker-compose")
            .or_else(|| name.strip_prefix("compose"))?;
        (suffix.is_empty() || suffix.starts_with(['.', '-', '_'])).then_some(Self::Variant)
    }
}

fn load(path: &Path) -> Option<Yaml> {
    parse_yaml(&fs::read_to_string(path).ok()?)
}

fn parse_yaml(source: &str) -> Option<Yaml> {
    let mut reader = YamlReader {
        parser: Parser::new_from_str(source),
        anchors: HashMap::new(),
        remaining_expansion_bytes: 16 * 1024 * 1024,
    };
    if reader.next()? != Event::StreamStart || reader.next()? != Event::DocumentStart {
        return None;
    }
    let first = reader.next()?;
    let root = reader.node(first, 0, false)?.value;
    if untag(&root).as_hash().is_none()
        || reader.next()? != Event::DocumentEnd
        || reader.next()? != Event::StreamEnd
    {
        return None;
    }
    Some(root)
}

// BadValue cannot be read from the source. Use it to preserve Compose tags in
// YAML values and to distinguish a plain merge key from a quoted `<<` key.
fn untag(value: &Yaml) -> &Yaml {
    match value.as_vec().map(Vec::as_slice) {
        Some([Yaml::BadValue, value]) => value,
        _ => value,
    }
}

#[derive(Clone)]
struct YamlNode {
    value: Yaml,
    bytes: usize,
    depth: usize,
}

struct YamlReader<'a> {
    parser: Parser<std::str::Chars<'a>>,
    anchors: HashMap<usize, YamlNode>,
    remaining_expansion_bytes: usize,
}

impl YamlReader<'_> {
    fn next(&mut self) -> Option<Event> {
        self.parser.next_token().ok().map(|(event, _)| event)
    }

    fn node(&mut self, event: Event, depth: usize, mapping_key: bool) -> Option<YamlNode> {
        const MAX_DEPTH: usize = 64;
        const NODE_BYTES: usize = std::mem::size_of::<Yaml>();
        let mut bytes = NODE_BYTES;
        let mut nesting = 0;
        if depth > MAX_DEPTH {
            return None;
        }
        let (value, anchor, tag) = match event {
            Event::Alias(anchor) => {
                let node = self.anchors.get(&anchor)?;
                self.remaining_expansion_bytes =
                    self.remaining_expansion_bytes.checked_sub(node.bytes)?;
                return (depth + node.depth <= MAX_DEPTH).then(|| node.clone());
            }
            Event::Scalar(value, style, anchor, tag) => {
                bytes += value.len();
                let value = if style != TScalarStyle::Plain {
                    Yaml::String(value)
                } else if value == "<<" && mapping_key && tag.is_none() {
                    if anchor != 0 {
                        return None;
                    }
                    Yaml::BadValue
                } else {
                    Yaml::from_str(&value)
                };
                (value, anchor, tag)
            }
            Event::SequenceStart(anchor, tag) => {
                let mut values = Vec::new();
                loop {
                    let event = self.next()?;
                    if event == Event::SequenceEnd {
                        break;
                    }
                    let item = self.node(event, depth + 1, false)?;
                    bytes = bytes.saturating_add(item.bytes);
                    nesting = nesting.max(item.depth + 1);
                    values.push(item.value);
                }
                (Yaml::Array(values), anchor, tag)
            }
            Event::MappingStart(anchor, tag) => {
                let mut fields = Hash::new();
                loop {
                    let event = self.next()?;
                    if event == Event::MappingEnd {
                        break;
                    }
                    let key = self.node(event, depth + 1, true)?;
                    let event = self.next()?;
                    let value = self.node(event, depth + 1, false)?;
                    bytes = bytes.saturating_add(key.bytes).saturating_add(value.bytes);
                    nesting = nesting.max(key.depth.max(value.depth) + 1);
                    if fields.insert(key.value, value.value).is_some() {
                        return None;
                    }
                }
                if let Some(defaults) = fields.remove(&Yaml::BadValue) {
                    if fields.contains_key(&Yaml::String("<<".into())) {
                        return None;
                    }
                    let defaults = match defaults {
                        Yaml::Hash(_) => vec![defaults],
                        Yaml::Array(defaults) => defaults,
                        _ => return None,
                    };
                    for mapping in defaults {
                        let Yaml::Hash(entries) = mapping else {
                            return None;
                        };
                        for (key, value) in entries {
                            fields.entry(key).or_insert(value);
                        }
                    }
                }
                (Yaml::Hash(fields), anchor, tag)
            }
            _ => return None,
        };
        let value = if let Some(tag) = tag {
            if mapping_key || tag.handle != "!" {
                return None;
            }
            bytes = bytes.saturating_add(2 * NODE_BYTES);
            match tag.suffix.as_str() {
                "reset" => Yaml::Array(vec![Yaml::BadValue]),
                "override" => Yaml::Array(vec![Yaml::BadValue, value]),
                _ => return None,
            }
        } else {
            value
        };
        let node = YamlNode {
            value,
            bytes,
            depth: nesting,
        };
        if anchor != 0 {
            self.remaining_expansion_bytes = self.remaining_expansion_bytes.checked_sub(bytes)?;
            self.anchors.insert(anchor, node.clone());
        }
        Some(node)
    }
}

#[derive(Clone, Copy)]
enum MergeScope {
    Document,
    Services,
    Service,
    Build,
    Other,
}

impl MergeScope {
    fn child(self, key: &Yaml) -> Self {
        match (self, key.as_str()) {
            (Self::Document, Some("services")) => Self::Services,
            (Self::Services, _) => Self::Service,
            (Self::Service, Some("build")) => Self::Build,
            _ => Self::Other,
        }
    }
}

fn merge_layers(documents: &[&Yaml]) -> Yaml {
    let mut model = Yaml::BadValue;
    for document in documents {
        merge_value(&mut model, document, MergeScope::Document);
    }
    model
}

fn merge_value(base: &mut Yaml, mut layer: &Yaml, scope: MergeScope) {
    if let Some([Yaml::BadValue]) = layer.as_vec().map(Vec::as_slice) {
        *base = Yaml::BadValue;
        return;
    }
    let value = untag(layer);
    if !std::ptr::eq(value, layer) {
        *base = Yaml::BadValue;
        layer = value;
    }
    match layer {
        Yaml::BadValue => {}
        Yaml::Null if !base.is_badvalue() => {}
        Yaml::String(_) if matches!(scope, MergeScope::Build) => {
            let short = Yaml::Hash(Hash::from_iter([(
                Yaml::String("context".into()),
                layer.clone(),
            )]));
            merge_value(base, &short, scope);
        }
        Yaml::Hash(fields) => {
            if base.as_hash().is_none() {
                *base = Yaml::Hash(Hash::new());
            }
            let Yaml::Hash(base) = base else {
                unreachable!()
            };
            for (key, field) in fields {
                let entry = base.entry(key.clone()).or_insert(Yaml::BadValue);
                merge_value(entry, field, scope.child(key));
                if entry.is_badvalue() {
                    base.remove(key);
                }
            }
        }
        Yaml::Array(values) => {
            if base.as_vec().is_none() {
                *base = Yaml::Array(Vec::new());
            }
            let Yaml::Array(base) = base else {
                unreachable!()
            };
            for value in values {
                let mut item = Yaml::BadValue;
                merge_value(&mut item, value, MergeScope::Other);
                if !item.is_badvalue() {
                    base.push(item);
                }
            }
        }
        _ => *base = layer.clone(),
    }
}

#[derive(Default)]
struct Review {
    builds: HashMap<PathBuf, bool>,
    targets: HashMap<PathBuf, HashSet<String>>,
    unresolved: bool,
    references: Vec<Reference>,
}

impl Review {
    fn inspect_layers(&mut self, directory: &Path, layers: &[&Yaml]) {
        self.inspect(directory, &merge_layers(layers));
    }

    fn inspect(&mut self, directory: &Path, document: &Yaml) {
        self.includes(directory, &document["include"]);
        if !document["<<"].is_badvalue()
            || (!document["services"].is_badvalue() && document["services"].as_hash().is_none())
        {
            self.unresolved = true;
        }
        for name in document["services"]
            .as_hash()
            .into_iter()
            .flat_map(|services| services.keys())
        {
            let Some(name) = name.as_str().filter(|name| *name != "<<") else {
                self.unresolved = true;
                continue;
            };
            self.service(directory, document, &document["services"][name]);
        }
    }

    fn includes(&mut self, directory: &Path, includes: &Yaml) {
        if absent(includes) || includes.as_vec().is_some_and(Vec::is_empty) {
            return;
        }
        self.unresolved = true;
        for include in includes.as_vec().into_iter().flatten() {
            let paths = if include.as_hash().is_some() {
                &include["path"]
            } else {
                include
            };
            let paths = paths
                .as_vec()
                .map_or_else(|| std::slice::from_ref(paths), Vec::as_slice);
            let files: Vec<_> = paths
                .iter()
                .filter_map(|path| local_reference(directory, path))
                .collect();
            let project = if absent(&include["project_directory"]) {
                paths
                    .first()
                    .and_then(|path| local_reference(directory, path))
                    .and_then(|path| path.parent().map(Path::to_path_buf))
            } else {
                local_reference(directory, &include["project_directory"])
            };
            if let Some(directory) = project {
                self.references.push(Reference {
                    incomplete: files.len() != paths.len(),
                    files,
                    directory,
                    service: None,
                    build: None,
                });
            } else {
                // Preserve the scope of any known file when the project base is unknown.
                self.references.extend(files.into_iter().filter_map(|file| {
                    Some(Reference {
                        directory: file.parent()?.to_path_buf(),
                        files: vec![file],
                        incomplete: true,
                        service: None,
                        build: None,
                    })
                }));
            }
        }
    }

    fn extended_service(
        &mut self,
        directory: &Path,
        doc: &Yaml,
        name: &str,
        mut build: ExtendedBuild,
    ) {
        let service = &doc["services"][name];
        let extends = &service["extends"];
        if service.as_hash().is_none() || !service["<<"].is_badvalue() || !doc["<<"].is_badvalue() {
            self.unknown_extended_service(directory, doc, &build);
            return;
        }
        self.includes(directory, &doc["include"]);
        build.inherit(directory, service);
        self.veto_inherited_service(directory, doc, extends, build);
    }

    fn unknown_extended_service(&mut self, directory: &Path, doc: &Yaml, build: &ExtendedBuild) {
        self.unresolved = true;
        self.inspect(directory, doc);
        for service in doc["services"]
            .as_hash()
            .into_iter()
            .flat_map(|services| services.values())
        {
            let mut variant = build.clone();
            variant.inherit(directory, service);
            self.veto_extended_build(&variant);
        }
    }

    fn veto_extended_build(&mut self, build: &ExtendedBuild) {
        if !build.declared {
            return;
        }
        let (directory, context) = build.context.as_ref().map_or(
            (build.project_directory.as_path(), &Yaml::BadValue),
            |(directory, value)| (directory.as_path(), value),
        );
        let dockerfile = build.dockerfile.as_ref().unwrap_or(&Yaml::BadValue);
        let inline = build.inline.as_ref().unwrap_or(&Yaml::BadValue);
        if let Some(path) = self.dockerfile_path(directory, context, dockerfile, inline) {
            self.builds.insert(path.clone(), false);
            let platform = build.platform.as_ref().unwrap_or(&Yaml::BadValue);
            self.record_build_target(
                path,
                build.target.as_ref().unwrap_or(&Yaml::BadValue),
                wasi_platforms(platform, &build.build_platforms),
            );
        }
    }

    fn veto_alternate_layers(&mut self, directory: &Path, documents: &[&Yaml]) {
        self.inspect_layers(directory, documents);
        let reverse: Vec<_> = documents.iter().rev().copied().collect();
        self.inspect_layers(directory, &reverse);
        if documents.len() <= 2 {
            return;
        }
        // Explicit file order can select a context and Dockerfile from different
        // layers. Treat those paths as possible consumers of a shared Dockerfile.
        let mut choices = HashMap::<_, (HashSet<_>, HashSet<_>)>::new();
        for doc in documents {
            for (name, service) in doc["services"].as_hash().into_iter().flatten() {
                let build = &service["build"];
                let context = context_field(build);
                let dockerfile = &build["dockerfile"];
                let (contexts, dockerfiles) = choices.entry(name).or_default();
                if !absent(context) {
                    contexts.insert(context);
                }
                if !absent(dockerfile) {
                    dockerfiles.insert(dockerfile);
                }
            }
        }
        for (contexts, dockerfiles) in choices.into_values() {
            for context in contexts {
                for dockerfile in &dockerfiles {
                    if let Some(path) =
                        self.dockerfile_path(directory, context, dockerfile, &Yaml::BadValue)
                    {
                        self.builds.insert(path, false);
                    }
                }
            }
        }
    }

    fn service(&mut self, directory: &Path, document: &Yaml, service: &Yaml) {
        let extends = &service["extends"];
        if service.as_hash().is_none() || !absent(extends) || !service["<<"].is_badvalue() {
            self.unresolved = true;
        }
        if absent(extends) {
            self.build(directory, service);
        } else {
            let mut build = ExtendedBuild::new(directory);
            build.inherit(directory, service);
            self.veto_inherited_service(directory, document, extends, build);
        }
    }

    fn veto_inherited_service<'a>(
        &mut self,
        directory: &Path,
        document: &'a Yaml,
        mut extends: &'a Yaml,
        mut build: ExtendedBuild,
    ) {
        let mut visited = HashSet::new();
        while !absent(extends) {
            if let Some(mut reference) = extends_reference(directory, extends) {
                reference.build = Some(build);
                self.references.push(reference);
                return;
            }
            let Some(name) = extended_service_name(extends) else {
                break;
            };
            if !absent(&extends["file"]) || !visited.insert(name.clone()) {
                break;
            }
            let service = &document["services"][name.as_ref()];
            build.inherit(directory, service);
            extends = &service["extends"];
        }
        self.veto_extended_build(&build);
    }

    fn build(&mut self, directory: &Path, service: &Yaml) {
        let build = &service["build"];
        if absent(build) {
            return;
        }
        if (build.as_hash().is_none() && build.as_str().is_none()) || !build["<<"].is_badvalue() {
            self.unresolved = true;
            return;
        }
        let context = context_field(build);
        let inline = &build["dockerfile_inline"];
        let Some(dockerfile) =
            self.dockerfile_path(directory, context, &build["dockerfile"], inline)
        else {
            return;
        };
        let target = &build["target"];
        let wasi_platform = wasi_platforms(&service["platform"], [&build["platforms"]]);
        let wasi_only =
            absent(inline) && literal_or_default(target, "") == Some("") && wasi_platform;
        self.builds
            .entry(dockerfile.clone())
            .and_modify(|prior| *prior &= wasi_only)
            .or_insert(wasi_only);
        self.record_build_target(dockerfile, target, wasi_platform);
    }

    fn record_build_target(&mut self, dockerfile: PathBuf, target: &Yaml, wasi_only: bool) {
        if !wasi_only {
            let targets = self.targets.entry(dockerfile).or_default();
            if let Some(name) = fallback_or_default(target, "") {
                targets.insert(name.to_ascii_lowercase());
            }
        } else if dockerfile
            .file_name()
            .and_then(|name| name.to_str())
            .is_none_or(|name| !super::is_dockerfile(name))
        {
            // A nonstandard pathname still needs build-time checks for WASI.
            self.targets.entry(dockerfile).or_default();
        }
    }

    fn dockerfile_path(
        &mut self,
        directory: &Path,
        context: &Yaml,
        dockerfile: &Yaml,
        inline: &Yaml,
    ) -> Option<PathBuf> {
        if absent(dockerfile) && inline.as_str().is_some() {
            return None;
        }
        self.unresolved |= literal_or_default(context, ".").is_none()
            || literal_or_default(dockerfile, "Dockerfile").is_none();
        let Some(context) = fallback_or_default(context, ".") else {
            self.unresolved = true;
            return None;
        };
        if context.contains("://") || context.starts_with("git@") {
            return None;
        }
        if context.is_empty() || context == "-" || context.starts_with('~') {
            self.unresolved = true;
            return None;
        }
        let Some(dockerfile) = fallback_or_default(dockerfile, "Dockerfile") else {
            return None;
        };
        let dockerfile = if dockerfile.is_empty() {
            "Dockerfile"
        } else {
            &dockerfile
        };
        let path = normalized_join(&normalized_join(directory, &context), dockerfile);
        let dockerfile = match path.canonicalize() {
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && path.file_name().is_some_and(|name| name == "Dockerfile") =>
            {
                path.with_file_name("dockerfile").canonicalize()
            }
            result => result,
        };
        dockerfile.ok()
    }
}

fn extends_reference(directory: &Path, extends: &Yaml) -> Option<Reference> {
    let file = local_reference(directory, &extends["file"])?;
    let directory = file.parent()?.to_path_buf();
    let service = extended_service_name(extends).map(Cow::into_owned);
    Some(Reference {
        files: vec![file],
        directory,
        incomplete: service.is_none(),
        service,
        build: None,
    })
}

fn extended_service_name(extends: &Yaml) -> Option<Cow<'_, str>> {
    let name = if extends.as_str().is_some() {
        extends
    } else {
        &extends["service"]
    };
    fallback_or_default(name, "").filter(|name| !name.is_empty() && *name != "<<")
}

fn local_reference(directory: &Path, path: &Yaml) -> Option<PathBuf> {
    let path = fallback_or_default(path, "")?;
    (!path.is_empty()
        && !path.starts_with(['~', '-'])
        && !path.contains("://")
        && !path.starts_with("git@"))
    .then(|| normalized_join(directory, &path))
}

fn normalized_join(base: &Path, path: &str) -> PathBuf {
    // Compose cleans relative path components before the filesystem resolves symlinks.
    let mut resolved = PathBuf::new();
    for component in base.join(path).components() {
        if component == Component::ParentDir {
            resolved.pop();
        } else {
            resolved.push(component.as_os_str());
        }
    }
    resolved
}

fn absent(value: &Yaml) -> bool {
    value.is_null() || value.is_badvalue()
}

fn context_field(build: &Yaml) -> &Yaml {
    if build.as_str().is_some() {
        build
    } else {
        &build["context"]
    }
}

fn literal_or_default<'a>(value: &'a Yaml, default: &'a str) -> Option<&'a str> {
    if absent(value) {
        return Some(default);
    }
    value.as_str().filter(|text| !text.contains('$'))
}

fn fallback_or_default<'a>(value: &'a Yaml, default: &'a str) -> Option<Cow<'a, str>> {
    if absent(value) {
        return Some(Cow::Borrowed(default));
    }
    interpolation_fallback(value.as_str()?, 0)
}

// Evaluate the configuration possible with an unset interpolation environment.
// Its paths and stages are candidates, while WASI suppression needs literal evidence.
fn interpolation_fallback(mut input: &str, depth: usize) -> Option<Cow<'_, str>> {
    if !input.contains('$') {
        return Some(Cow::Borrowed(input));
    }
    if depth == 16 {
        return None;
    }
    let mut result = String::with_capacity(input.len());
    while let Some((literal, rest)) = input.split_once('$') {
        result.push_str(literal);
        if let Some(rest) = rest.strip_prefix('$') {
            result.push('$');
            input = rest;
        } else if let Some(expression) = rest.strip_prefix('{') {
            let mut braces = 1;
            let end = expression.char_indices().find_map(|(index, ch)| {
                match ch {
                    '{' => braces += 1,
                    '}' => braces -= 1,
                    _ => {}
                }
                (braces == 0).then_some(index)
            })?;
            let expression = &expression[..end];
            let length = variable_len(expression);
            if length == 0 {
                return None;
            }
            let operator = &expression[length..];
            if let Some(default) = operator
                .strip_prefix(":-")
                .or_else(|| operator.strip_prefix('-'))
            {
                result.push_str(&interpolation_fallback(default, depth + 1)?);
            } else if !operator.is_empty()
                && !operator.starts_with(":+")
                && !operator.starts_with('+')
            {
                return None;
            }
            input = &rest[end + 2..];
        } else {
            let length = variable_len(rest);
            if length == 0 {
                result.push('$');
            }
            input = &rest[length..];
        }
    }
    result.push_str(input);
    Some(Cow::Owned(result))
}

fn variable_len(input: &str) -> usize {
    if !input.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_') {
        return 0;
    }
    input
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count()
}

fn wasi_platforms<'a>(platform: &Yaml, builds: impl IntoIterator<Item = &'a Yaml>) -> bool {
    let Some(service) = literal_or_default(platform, "") else {
        return false;
    };
    let mut targets = builds
        .into_iter()
        .filter(|value| !absent(value))
        .map(Yaml::as_vec);
    let mut has_target = false;
    let mut matches_service = service.is_empty();
    for target_list in &mut targets {
        let Some(target_list) = target_list else {
            return false;
        };
        for target in target_list {
            let Some(target) = target.as_str().filter(|target| is_wasi(target)) else {
                return false;
            };
            has_target = true;
            matches_service |= target.eq_ignore_ascii_case(service);
        }
    }
    if has_target {
        matches_service
    } else {
        is_wasi(service)
    }
}

fn is_wasi(platform: &str) -> bool {
    let mut parts = platform.split('/');
    matches!((parts.next(), parts.next()), (Some(os), Some(arch)) if os.eq_ignore_ascii_case("wasi") && arch.eq_ignore_ascii_case("wasm"))
        && parts.next().is_none_or(|variant| {
            !variant.is_empty()
                && variant
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
        && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCKERFILE: &str = "FROM scratch\n";

    fn resolved(files: &[(&str, &str)]) -> HashSet<String> {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().canonicalize().unwrap();
        let paths: Vec<_> = files
            .iter()
            .map(|(name, contents)| {
                let path = directory.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, contents).unwrap();
                path
            })
            .collect();
        resolve_builds(&paths)
            .wasi_only
            .iter()
            .map(|path| path.strip_prefix(&directory).unwrap().display().to_string())
            .collect()
    }

    #[test]
    fn aliases_resolve_wasi_builds_and_linux_references_in_includes() {
        let wasi =
            "x-build: &wasm {context: .}\nservices: {app: {build: *wasm, platform: wasi/wasm}}";
        assert_eq!(
            resolved(&[("wasi/compose.yaml", wasi), ("wasi/Dockerfile", DOCKERFILE)]),
            HashSet::from(["wasi/Dockerfile".into()])
        );
        for included in [
            "x-context: &context ../wasi\nx-build: &target {context: *context}\nservices: {app: {build: *target, platform: linux/amd64}}",
            "x-labels: &labels {example: value}\nservices: {app: {build: ../wasi, platform: linux/amd64, labels: *labels}}",
        ] {
            assert!(
                resolved(&[
                    ("wasi/compose.yaml", wasi),
                    ("wasi/Dockerfile", DOCKERFILE),
                    ("consumer/compose.yaml", "include: [template.yaml]"),
                    ("consumer/template.yaml", included),
                ])
                .is_empty(),
                "{included}"
            );
        }
    }

    #[test]
    fn rejects_aliases_that_expand_too_large() {
        let mut exponential = String::from("x-node-0: &a0 [hi]\n");
        for level in 1..12 {
            let previous = format!("*a{}", level - 1);
            exponential.push_str(&format!(
                "x-node-{level}: &a{level} [{previous}, {previous}, {previous}, {previous}]\n"
            ));
        }
        assert!(parse_yaml(&exponential).is_none());

        let payload = "x".repeat(65_536);
        let aliases = "*leaf, ".repeat(300);
        assert!(parse_yaml(&format!("x-leaf: &leaf {payload}\nx-many: [{aliases}]\n")).is_none());
    }

    #[test]
    fn rejects_aliases_that_expand_too_deep_or_reference_themselves() {
        let mut deep = String::from("x-node-0: &a0 [leaf]\n");
        for level in 1..70 {
            deep.push_str(&format!("x-node-{level}: &a{level} [*a{}]\n", level - 1));
        }
        assert!(parse_yaml(&deep).is_none());
        assert!(parse_yaml("x-cycle: &a [*a]\n").is_none());
        assert!(parse_yaml("a: b\n---\na: c\n").is_none());
    }

    #[test]
    fn resolves_plain_merge_keys_in_included_builds_and_services() {
        let wasi = "services: {app: {build: ., platform: wasi/wasm}}";
        for linux in [
            "x-build: &build {context: ../wasi}\nservices: {app: {build: {<<: *build}, platform: linux/amd64}}",
            "x-café: &app {build: ../wasi, platform: wasi/wasm}\nservices: {app: {<<: *app, platform: linux/amd64}}",
            "x-note: |\n  café y 漢字\nx-app: &app {build: ../wasi}\nservices: {app: {x-note: café, <<: *app, platform: linux/amd64}}",
            "x-first: &first {context: ../wasi}\nx-second: &second {context: ../other, dockerfile: Dockerfile}\nservices: {app: {build: {<<: [*first, *second]}, platform: linux/amd64}}",
            "x-build: &build {context: ../other}\nservices: {app: {build: {context: ../wasi, <<: *build}, platform: linux/amd64}}",
        ] {
            assert!(
                resolved(&[
                    ("wasi/compose.yaml", wasi),
                    ("wasi/Dockerfile", DOCKERFILE),
                    ("consumer/compose.yaml", "include: [template.yaml]"),
                    ("consumer/template.yaml", linux),
                ])
                .is_empty(),
                "{linux}"
            );
        }
    }

    #[test]
    fn merge_keys_preserve_literal_quoted_keys_and_reject_invalid_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("compose.yaml");
        fs::write(
            &path,
            "x-build: &base {context: .}\nservices: {app: {build: {<<: *base}, labels: {'<<': literal}}}\n",
        )
        .unwrap();
        let model = load(&path).unwrap();
        assert_eq!(
            model["services"]["app"]["build"]["context"].as_str(),
            Some(".")
        );
        assert_eq!(
            model["services"]["app"]["labels"]["<<"].as_str(),
            Some("literal")
        );

        for invalid in [
            "services: {app: {build: {<<: 1}}}",
            "services: {app: {build: {<<: [1]}}}",
            "services: {app: {build: {<<: {context: .}, '<<': bad}}}",
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(load(&path).is_none(), "{invalid}");
        }
    }

    #[test]
    fn uses_the_service_platform_and_the_path_relative_to_context() {
        let files = [
            (
                "service/compose.yaml",
                "services: {backend: {platform: wasi/wasm, build: {context: ./builder, dockerfile: ../runtime.Dockerfile}}}",
            ),
            ("service/builder/Dockerfile", DOCKERFILE),
            ("service/runtime.Dockerfile", DOCKERFILE),
        ];
        assert_eq!(
            resolved(&files),
            HashSet::from(["service/runtime.Dockerfile".into()])
        );
    }

    #[test]
    fn builds_require_an_explicit_consistent_wasi_platform() {
        for (service, build, expected) in [
            ("", "[wasi/wasm]", true),
            ("platform: wasi/wasm,", "[]", true),
            ("", "[wasi/wasm/preview1, wasi/wasm/preview2]", true),
            ("", "[]", false),
            ("", "[wasi/wasm, linux/amd64]", false),
            ("platform: linux/amd64,", "[wasi/wasm]", false),
            ("platform: wasi/wasm,", "[wasi/wasm/preview2]", false),
            ("", "['${PLATFORM:-wasi/wasm}']", false),
            ("platform: '${PLATFORM:-wasi/wasm}',", "[wasi/wasm]", false),
            ("", "wasi/wasm", false),
            ("", "[wasi/amd64]", false),
            ("", "[wasi/wasm/]", false),
        ] {
            let compose = format!("services: {{app: {{{service} build: {{platforms: {build}}}}}}}");
            assert_eq!(
                resolved(&[("docker-compose.yml", &compose), ("Dockerfile", DOCKERFILE)])
                    .contains("Dockerfile"),
                expected,
                "{compose}"
            );
        }
    }

    #[test]
    fn a_default_or_linux_build_vetoes_wasi_evidence_for_the_same_path() {
        let files = [
            (
                "first/compose.yaml",
                "services: {app: {build: {context: ../shared, platforms: [wasi/wasm]}}}",
            ),
            (
                "second/compose.yaml",
                "services: {distinct: {platform: wasi/wasm, build: .}, shared: {build: ../shared}}",
            ),
            ("second/Dockerfile", DOCKERFILE),
            ("shared/Dockerfile", DOCKERFILE),
        ];
        assert_eq!(
            resolved(&files),
            HashSet::from(["second/Dockerfile".into()])
        );
    }

    #[test]
    fn extends_reaches_the_sibling_projects_dockerfile() {
        let wasi = "services: {app: {build: ., platform: wasi/wasm}}";
        let linux = "services: {app: {extends: {file: ../wasi/compose.yaml, service: app}, platform: linux/amd64}}";
        assert_eq!(
            resolved(&[
                ("wasi/compose.yaml", wasi),
                ("wasi/Dockerfile", DOCKERFILE),
                ("linux/compose.yaml", linux),
                ("independent/compose.yaml", wasi),
                ("independent/Dockerfile", DOCKERFILE),
            ]),
            HashSet::from(["independent/Dockerfile".into()])
        );
    }

    #[test]
    fn extends_vetoes_only_the_named_service() {
        let base = "services: {app: {build: ., platform: wasi/wasm}, helper: {build: ./helper, platform: wasi/wasm}}";
        let linux = "services: {helper: {extends: {file: ../wasm/compose.yaml, service: helper}, platform: linux/amd64}}";
        assert_eq!(
            resolved(&[
                ("wasm/compose.yaml", base),
                ("wasm/Dockerfile", DOCKERFILE),
                ("wasm/helper/Dockerfile", DOCKERFILE),
                ("linux/compose.yaml", linux),
            ]),
            HashSet::from(["wasm/Dockerfile".into()])
        );
    }

    #[test]
    fn extends_combines_the_context_and_dockerfile_from_different_files() {
        let wasi = "services: {app: {build: {dockerfile: app.Dockerfile}, platform: wasi/wasm}, independent: {build: ., platform: wasi/wasm}}";
        let external = "services: {helper: {build: {context: ../old, dockerfile: app.Dockerfile}}}";
        let redirect_context = "services: {helper: {extends: {file: ../base/compose.yaml, service: helper}, platform: linux/amd64, build: {context: ../target}}}";
        assert_eq!(
            resolved(&[
                ("target/compose.yaml", wasi),
                ("target/app.Dockerfile", DOCKERFILE),
                ("target/Dockerfile", DOCKERFILE),
                ("base/compose.yaml", external),
                ("old/app.Dockerfile", DOCKERFILE),
                ("consumer/compose.yaml", redirect_context),
            ]),
            HashSet::from(["target/Dockerfile".into()])
        );

        let external =
            "services: {helper: {build: {context: ../target, dockerfile: old.Dockerfile}}}";
        let redirect_dockerfile = "services: {helper: {extends: {file: ../base/compose.yaml, service: helper}, platform: linux/amd64, build: {dockerfile: app.Dockerfile}}}";
        assert_eq!(
            resolved(&[
                ("target/compose.yaml", wasi),
                ("target/app.Dockerfile", DOCKERFILE),
                ("target/Dockerfile", DOCKERFILE),
                ("target/old.Dockerfile", DOCKERFILE),
                ("base/compose.yaml", external),
                ("consumer/compose.yaml", redirect_dockerfile),
            ]),
            HashSet::from(["target/Dockerfile".into()])
        );
    }

    #[test]
    fn same_project_extends_resolves_the_named_service_across_layers() {
        let wasi = "services: {app: {build: ../shared, platform: wasi/wasm}}";
        let independent = "services: {app: {build: ., platform: wasi/wasm}}";
        let template = "  template: {build: {context: ../shared, dockerfile: Other.Dockerfile}}";
        for extends in ["template", "{service: template}"] {
            let consumer = format!(
                "services:\n{template}\n  linux: {{extends: {extends}, platform: linux/amd64, build: {{dockerfile: Dockerfile}}}}"
            );
            assert_eq!(
                resolved(&[
                    ("wasi/compose.yaml", wasi),
                    ("consumer/compose.yaml", &consumer),
                    ("shared/Dockerfile", DOCKERFILE),
                    ("shared/Other.Dockerfile", DOCKERFILE),
                    ("independent/compose.yaml", independent),
                    ("independent/Dockerfile", DOCKERFILE),
                ]),
                HashSet::from(["independent/Dockerfile".into()])
            );
        }

        let consumer = format!(
            "services:\n{template}\n  linux: {{extends: {{service: template}}, platform: linux/amd64}}"
        );
        let overlay = "services: {linux: {build: {dockerfile: Dockerfile}}}";
        assert!(
            resolved(&[
                ("wasi/compose.yaml", wasi),
                ("consumer/compose.yaml", &consumer),
                ("consumer/compose.override.yaml", overlay),
                ("shared/Dockerfile", DOCKERFILE),
                ("shared/Other.Dockerfile", DOCKERFILE),
            ])
            .is_empty()
        );
    }

    #[test]
    fn extends_defaults_an_omitted_context_to_the_consuming_project() {
        let wasi = "services: {app: {build: {context: ../consumer, dockerfile: app.Dockerfile}, platform: wasi/wasm}}";
        let external = "services: {helper: {build: {dockerfile: app.Dockerfile}}}";
        let linux = "services: {helper: {extends: {file: ../templates/base.yaml, service: helper}, platform: linux/amd64}}";
        assert!(
            resolved(&[
                ("wasi/compose.yaml", wasi),
                ("consumer/compose.yaml", linux),
                ("consumer/app.Dockerfile", DOCKERFILE),
                ("templates/base.yaml", external),
            ])
            .is_empty()
        );
    }

    #[test]
    fn follows_named_services_through_nested_same_file_and_external_extends() {
        let wasi = "services: {app: {build: ., platform: wasi/wasm}}";
        let linux = "services: {helper: {extends: {file: ../templates/mid.yaml, service: middle}, platform: linux/amd64}}";
        let middle = "services: {middle: {extends: {service: inner}}, inner: {extends: {file: base.yaml, service: leaf}}, unrelated: {build: ../other}}";
        let leaf = "services: {leaf: {build: ../wasi}, unrelated: {build: ../other}}";
        assert_eq!(
            resolved(&[
                ("wasi/compose.yaml", wasi),
                ("wasi/Dockerfile", DOCKERFILE),
                ("other/compose.yaml", wasi),
                ("other/Dockerfile", DOCKERFILE),
                ("templates/mid.yaml", middle),
                ("templates/base.yaml", leaf),
                ("linux/compose.yaml", linux),
            ]),
            HashSet::from(["other/Dockerfile".into()])
        );
    }

    #[test]
    fn an_interpolated_extended_service_conservatively_retains_referenced_builds() {
        let wasi = "services: {app: {build: ../wasm, platform: wasi/wasm}}";
        let linux = "services: {helper: {extends: {file: ../base/compose.yaml, service: '${BASE_SERVICE}'}, platform: linux/amd64}}";
        assert!(
            resolved(&[
                ("base/compose.yaml", wasi),
                ("wasm/Dockerfile", DOCKERFILE),
                ("linux/compose.yaml", linux),
            ])
            .is_empty()
        );
    }

    #[test]
    fn include_layers_reach_dockerfiles_outside_the_first_layers_directory() {
        let wasi = "services: {app: {build: ../shared, platform: wasi/wasm}}";
        let include = "include: [{path: [../wasi/compose.yaml, linux-layer.yaml]}]";
        let layer = "services: {app: {platform: linux/amd64}}";
        assert!(
            resolved(&[
                ("wasi/compose.yaml", wasi),
                ("shared/Dockerfile", DOCKERFILE),
                ("included/compose.yaml", include),
                ("included/linux-layer.yaml", layer),
            ])
            .is_empty()
        );
    }

    #[test]
    fn include_combines_the_dockerfile_and_context_across_three_layers() {
        let wasi = "services: {app: {build: {dockerfile: app.Dockerfile}, platform: wasi/wasm}}";
        let include =
            "include: [{path: [../base/compose.yaml, platform-layer.yaml, context-layer.yaml]}]";
        let base = "services: {helper: {build: {context: ../old, dockerfile: app.Dockerfile}}}";
        assert!(
            resolved(&[
                ("target/compose.yaml", wasi),
                ("target/app.Dockerfile", DOCKERFILE),
                ("old/app.Dockerfile", DOCKERFILE),
                ("include/compose.yaml", include),
                (
                    "include/platform-layer.yaml",
                    "services: {helper: {platform: linux/amd64}}"
                ),
                (
                    "include/context-layer.yaml",
                    "services: {helper: {build: {context: ../target}}}"
                ),
                ("base/compose.yaml", base),
            ])
            .is_empty()
        );
    }

    #[test]
    fn include_uses_the_declared_project_directory_for_nonstandard_filenames() {
        let wasi = "services: {app: {build: ., platform: wasi/wasm}}";
        let include = "include: [{path: ../config/service.yaml, project_directory: ../wasi}]";
        assert!(
            resolved(&[
                ("wasi/compose.yaml", wasi),
                ("wasi/Dockerfile", DOCKERFILE),
                ("config/service.yaml", "services: {app: {build: .}}"),
                ("included/compose.yaml", include),
            ])
            .is_empty()
        );
    }

    #[test]
    fn alternate_spellings_resolve_to_the_same_default_dockerfile() {
        let wasi = "services: {app: {build: {context: missing/.., platforms: [wasi/wasm]}}}";
        assert_eq!(
            resolved(&[("compose.yaml", wasi), ("dockerfile", DOCKERFILE)]),
            HashSet::from(["dockerfile".into()])
        );
        let with_linux = "services: {app: {build: {context: missing/.., platforms: [wasi/wasm]}}, worker: {build: {dockerfile: ''}}}";
        assert!(resolved(&[("compose.yaml", with_linux), ("Dockerfile", DOCKERFILE)]).is_empty());
    }

    #[test]
    fn combines_platform_only_overrides_with_the_base_build() {
        let base = "services: {app: {platform: wasi/wasm, build: ./backend}}";
        for (overlay, expected) in [
            ("services: {app: {image: example}}", true),
            ("services: {app: {build: {args: {MODE: release}}}}", true),
            ("services: {app: {platform: linux/arm64}}", false),
            (
                "services: {app: {build: {platforms: [wasi/wasm, linux/arm64]}}}",
                false,
            ),
            (
                "services: {app: {build: {platforms: !reset []}, platform: !reset null}}",
                false,
            ),
        ] {
            assert_eq!(
                resolved(&[
                    ("compose.yaml", base),
                    ("docker-compose.override.yml", overlay),
                    ("backend/Dockerfile", DOCKERFILE)
                ])
                .contains("backend/Dockerfile"),
                expected,
                "{overlay}"
            );
        }
    }

    #[test]
    fn a_wasi_override_preserves_the_unoverridden_default_case() {
        assert!(
            resolved(&[
                ("compose.yaml", "services: {app: {build: .}}"),
                (
                    "compose.override.yaml",
                    "services: {app: {platform: wasi/wasm}}"
                ),
                ("Dockerfile", DOCKERFILE),
            ])
            .is_empty()
        );
    }

    #[test]
    fn alternate_compose_layers_can_select_a_shared_dockerfile() {
        let wasi = r#"
services:
  app: {platform: wasi/wasm, build: {dockerfile: app.Dockerfile}}
  independent: {platform: wasi/wasm, build: {dockerfile: independent.Dockerfile}}
"#;
        let shared_context = "services: {web: {build: {context: ../wasi}}}";
        let dockerfile = "services: {web: {build: {dockerfile: app.Dockerfile}}}";
        let files = [
            ("wasi/compose.yaml", wasi),
            ("wasi/app.Dockerfile", DOCKERFILE),
            ("wasi/independent.Dockerfile", DOCKERFILE),
            ("original/original.Dockerfile", DOCKERFILE),
        ];
        let expected = HashSet::from(["wasi/independent.Dockerfile".into()]);
        let two_layers = [
            (
                "linux/compose.yaml",
                "services: {web: {platform: linux/amd64, build: {context: ../wasi, dockerfile: original.Dockerfile}}}",
            ),
            ("linux/compose.production.yaml", dockerfile),
        ];
        assert_eq!(resolved(&[&files[..], &two_layers].concat()), expected);

        let three_layers = [
            (
                "linux/compose.yaml",
                "services: {web: {platform: linux/amd64, build: {context: ../original, dockerfile: original.Dockerfile}}}",
            ),
            ("linux/compose-context.yaml", shared_context),
            ("linux/docker-compose-image.yaml", dockerfile),
        ];
        assert_eq!(resolved(&[&files[..], &three_layers].concat()), expected);
    }

    #[test]
    fn explicit_override_first_can_select_a_shared_dockerfile() {
        let wasi = "services: {app: {platform: wasi/wasm, build: {dockerfile: Shared.Dockerfile}}, independent: {platform: wasi/wasm, build: {dockerfile: Independent.Dockerfile}}}";
        let base = "services: {app: {platform: linux/amd64, build: {context: ../selected}}}";
        let overlay = "services: {app: {platform: linux/amd64, build: {context: ../other, dockerfile: Shared.Dockerfile}}}";
        assert_eq!(
            resolved(&[
                ("selected/compose.yaml", wasi),
                ("selected/Shared.Dockerfile", DOCKERFILE),
                ("selected/Dockerfile", DOCKERFILE),
                ("selected/Independent.Dockerfile", DOCKERFILE),
                ("consumer/compose.yaml", base),
                ("consumer/compose.override.yaml", overlay),
                ("other/Shared.Dockerfile", DOCKERFILE),
            ]),
            HashSet::from(["selected/Independent.Dockerfile".into()])
        );
    }

    #[test]
    fn retains_findings_for_unresolved_build_selection() {
        for extra in [
            "include: [elsewhere.yml]\n",
            "services: {other: {extends: app}}\n",
            "services: {other: {build: '${CONTEXT:-.}'}}\n",
            "services: {other: {build: {dockerfile: '$DOCKERFILE'}}}\n",
            "services: {other: {build: {target: intermediate}}}\n",
            "x-build: &build {context: .}\nservices: {other: {build: *build}}\n",
            "services: {other: {build: !override {context: .}}}\n",
            "services: {other: {build: .}, other: {build: ./elsewhere}}\n",
            "services: [\n",
        ] {
            let source = "services: {app: {build: ., platform: wasi/wasm}}\n";
            assert!(
                resolved(&[
                    ("compose.yaml", source),
                    ("compose.override.yaml", extra),
                    ("Dockerfile", DOCKERFILE)
                ])
                .is_empty(),
                "{extra}"
            );
        }
    }

    #[test]
    fn remote_and_inline_builds_do_not_select_a_local_dockerfile() {
        let compose = "services:\n  local: {build: ., platform: wasi/wasm}\n  remote: {build: 'https://example.com/app.git'}\n  inline: {build: {dockerfile_inline: 'FROM scratch'}}";
        assert_eq!(
            resolved(&[("compose.yaml", compose), ("Dockerfile", DOCKERFILE)]),
            HashSet::from(["Dockerfile".into()])
        );
    }
}
