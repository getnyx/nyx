//! Static deployment evidence for Dockerfile runtime checks.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;
use yaml_rust2::{Yaml, YamlLoader};

#[derive(Default)]
pub(super) struct Builds {
    pub(super) wasi_only: HashSet<PathBuf>,
    /// Stages selected by local builds, keyed by canonical Dockerfile path.
    /// An empty name designates the default stage.
    pub(super) targets: HashMap<PathBuf, HashSet<String>>,
}

pub(super) fn resolve_builds(paths: &[PathBuf]) -> Builds {
    let mut projects: HashMap<PathBuf, Vec<(&Path, FileKind)>> = HashMap::new();
    for path in paths {
        let Some(kind) = FileKind::classify(path) else {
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
        files.sort_unstable();
        files.dedup();
        let mut review = Review::default();
        let docs: Vec<_> = files
            .iter()
            .filter_map(|(path, kind)| match load(path) {
                Some(doc) => Some((*kind, doc)),
                None => {
                    review.unresolved = true;
                    None
                }
            })
            .collect();
        if let [(FileKind::Base, base), (FileKind::Override, overlay)]
        | [(FileKind::Override, overlay), (FileKind::Base, base)] = docs.as_slice()
        {
            review.inspect(&directory, base, &Yaml::BadValue);
            review.inspect(&directory, base, overlay);
            // An explicit file list can apply the conventional override first.
            review.inspect(&directory, overlay, base);
        } else {
            for (_, doc) in &docs {
                review.inspect(&directory, doc, &Yaml::BadValue);
            }
            if docs.len() > 1 {
                let layers: Vec<_> = docs.iter().map(|(_, doc)| doc).collect();
                review.veto_alternate_layers(&directory, &layers);
            }
            if docs.len() > 1 || matches!(docs.as_slice(), [(FileKind::Override, _)]) {
                // Additional layers may be composed with a different order or base directory.
                review.unresolved = true;
            }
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
    if !references.is_empty() {
        resolve_references(
            paths,
            references,
            &mut builds,
            &mut unresolved,
            &mut targets,
        );
    }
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
) {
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
                if let Some(name) = service.as_deref() {
                    review.extended_service(&directory, doc, name, build);
                } else {
                    review.unknown_extended_service(&directory, doc, &build);
                }
            } else {
                review.veto_extended_build(&build);
            }
        } else {
            for doc in &docs {
                review.inspect(&directory, doc, &Yaml::BadValue);
            }
            if let [base, overlay] = docs.as_slice() {
                review.inspect(&directory, base, overlay);
            }
            if docs.len() > 2 {
                let layers: Vec<_> = docs.iter().collect();
                review.veto_layered_builds(&directory, &layers);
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
    Base,
    Override,
    Variant,
}

impl FileKind {
    fn classify(path: &Path) -> Option<Self> {
        if !matches!(path.extension()?.to_str()?, "yaml" | "yml" | "json") {
            return None;
        }
        let name = path.file_stem()?.to_str()?;
        let suffix = name
            .strip_prefix("docker-compose")
            .or_else(|| name.strip_prefix("compose"))?;
        match suffix {
            "" => Some(Self::Base),
            ".override" => Some(Self::Override),
            suffix if suffix.starts_with(['.', '-', '_']) => Some(Self::Variant),
            _ => None,
        }
    }
}

const MERGE_KEY: &str = "__nyx_compose_yaml_merge_key__";

fn load(path: &Path) -> Option<Yaml> {
    let source = fs::read_to_string(path).ok()?;
    let merge_marks = check_yaml_budget(&source)?;
    let has_merges = !merge_marks.is_empty();
    let rewritten;
    let input = if has_merges {
        // The loader erases scalar style. Give plain merge keys a distinct
        // value so quoted keys named "<<" still reach the reviewer unchanged.
        rewritten = mark_yaml_merges(&source, merge_marks)?;
        rewritten.as_str()
    } else {
        source.as_str()
    };
    let mut documents = YamlLoader::load_from_str(input).ok()?;
    if documents.len() != 1 || documents[0].as_hash().is_none() {
        return None;
    }
    let mut document = documents.pop()?;
    if has_merges {
        expand_yaml_merges(&mut document, &Yaml::String(MERGE_KEY.into()))?;
    }
    Some(document)
}

fn mark_yaml_merges(source: &str, marks: Vec<(usize, usize)>) -> Option<String> {
    let mut rewritten = String::with_capacity(source.len());
    let mut chars = source.char_indices().peekable();
    let (mut line, mut column) = (1, 0);
    let mut end = 0;
    for (key_line, key_column) in marks {
        // The scanner's global offset can count UTF-8 bytes inside block scalars.
        while line < key_line {
            let (_, newline) = chars.find(|&(_, ch)| matches!(ch, '\r' | '\n'))?;
            if newline == '\r' {
                chars.next_if(|&(_, ch)| ch == '\n');
            }
            line += 1;
            column = 0;
        }
        let (start, _) = chars.nth(key_column.checked_sub(column)?)?;
        column = key_column + 1;
        if !source.get(start..)?.starts_with("<<") {
            return None;
        }
        rewritten.push_str(source.get(end..start)?);
        rewritten.push_str(MERGE_KEY);
        end = start + 2;
    }
    rewritten.push_str(source.get(end..)?);
    Some(rewritten)
}

fn expand_yaml_merges(value: &mut Yaml, merge_key: &Yaml) -> Option<()> {
    match value {
        Yaml::Array(items) => {
            for item in items {
                expand_yaml_merges(item, merge_key)?;
            }
        }
        Yaml::Hash(fields) => {
            for field in fields.values_mut() {
                expand_yaml_merges(field, merge_key)?;
            }
            let Some(defaults) = fields.remove(merge_key) else {
                return Some(());
            };
            if fields.contains_key(&Yaml::String("<<".into())) {
                return None;
            }
            let defaults = match defaults {
                Yaml::Hash(_) => vec![defaults],
                Yaml::Array(defaults) => defaults,
                _ => return None,
            };
            // Explicit values and earlier mappings take precedence.
            for mapping in defaults {
                let Yaml::Hash(entries) = mapping else {
                    return None;
                };
                for (key, value) in entries {
                    fields.entry(key).or_insert(value);
                }
            }
        }
        _ => {}
    }
    Some(())
}

#[derive(Clone, Copy)]
struct YamlSize {
    bytes: usize,
    depth: usize,
}

struct YamlParent {
    anchor: usize,
    size: YamlSize,
    mapping_key: Option<bool>,
}

fn check_yaml_budget(source: &str) -> Option<Vec<(usize, usize)>> {
    const MAX_DEPTH: usize = 64;
    const NODE_BYTES: usize = std::mem::size_of::<Yaml>();
    const MAX_EXPANSION_BYTES: usize = 16 * 1024 * 1024;
    let mut remaining_expansion_bytes = MAX_EXPANSION_BYTES;
    let mut parser = Parser::new_from_str(source);
    let mut parents: Vec<YamlParent> = Vec::new();
    let mut anchors: HashMap<usize, YamlSize> = HashMap::new();
    let mut merge_marks = Vec::new();
    let mut seen_document = false;
    let mut seen_reserved_scalar = false;
    loop {
        let (event, mark) = parser.next_token().ok()?;
        let (anchor, size) = match event {
            Event::StreamEnd => {
                return (!seen_reserved_scalar || merge_marks.is_empty()).then_some(merge_marks);
            }
            Event::DocumentStart if seen_document => return None,
            Event::DocumentStart => {
                seen_document = true;
                continue;
            }
            Event::MappingStart(anchor, None) | Event::SequenceStart(anchor, None) => {
                if parents.len() == MAX_DEPTH {
                    return None;
                }
                parents.push(YamlParent {
                    anchor,
                    size: YamlSize {
                        bytes: NODE_BYTES,
                        depth: 1,
                    },
                    mapping_key: matches!(event, Event::MappingStart(..)).then_some(true),
                });
                continue;
            }
            Event::MappingEnd | Event::SequenceEnd => {
                let parent = parents.pop()?;
                (parent.anchor, parent.size)
            }
            Event::Scalar(value, style, anchor, None) => {
                seen_reserved_scalar |= value == MERGE_KEY;
                let mut len = value.len();
                if value == "<<"
                    && style == TScalarStyle::Plain
                    && parents
                        .last()
                        .is_some_and(|parent| parent.mapping_key == Some(true))
                {
                    // A key with its own anchor could later be reused as a
                    // literal scalar by an alias. Leave such input unresolved.
                    if anchor != 0 {
                        return None;
                    }
                    remaining_expansion_bytes = remaining_expansion_bytes.checked_sub(
                        MERGE_KEY.len() - len + std::mem::size_of::<(usize, usize)>(),
                    )?;
                    merge_marks.push((mark.line(), mark.col()));
                    len = MERGE_KEY.len();
                }
                (
                    anchor,
                    YamlSize {
                        bytes: NODE_BYTES.saturating_add(len),
                        depth: 0,
                    },
                )
            }
            Event::Alias(anchor) => {
                // Only completed anchors can be cloned by the loader.
                let size = *anchors.get(&anchor)?;
                remaining_expansion_bytes = remaining_expansion_bytes.checked_sub(size.bytes)?;
                (0, size)
            }
            Event::Scalar(..) | Event::MappingStart(..) | Event::SequenceStart(..) => return None,
            _ => continue,
        };
        if parents.len() + size.depth > MAX_DEPTH {
            return None;
        }
        // The loader also clones each anchor into its lookup table.
        if anchor != 0 {
            remaining_expansion_bytes = remaining_expansion_bytes.checked_sub(size.bytes)?;
            anchors.insert(anchor, size);
        }
        if let Some(parent) = parents.last_mut() {
            parent.size.bytes = parent.size.bytes.saturating_add(size.bytes);
            parent.size.depth = parent.size.depth.max(size.depth + 1);
            parent.mapping_key = parent.mapping_key.map(|key| !key);
        }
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
    fn inspect(&mut self, directory: &Path, base: &Yaml, overlay: &Yaml) {
        for document in [base, overlay].into_iter().filter(|doc| !doc.is_badvalue()) {
            self.includes(directory, &document["include"]);
            if !document["<<"].is_badvalue()
                || (!document["services"].is_badvalue() && document["services"].as_hash().is_none())
            {
                self.unresolved = true;
            }
        }
        let base_services = base["services"].as_hash();
        let overlay_services = overlay["services"].as_hash();
        let services: HashSet<_> = [base_services, overlay_services]
            .into_iter()
            .flatten()
            .flat_map(|services| services.keys())
            .collect();
        for name in services {
            let Some(name) = name.as_str().filter(|name| *name != "<<") else {
                self.unresolved = true;
                continue;
            };
            self.service(directory, &[base, overlay], name);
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
        self.veto_inherited_service(directory, &[doc], extends, build);
    }

    fn unknown_extended_service(&mut self, directory: &Path, doc: &Yaml, build: &ExtendedBuild) {
        self.unresolved = true;
        self.inspect(directory, doc, &Yaml::BadValue);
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
        self.veto_layered_builds(directory, documents);
        let reverse: Vec<_> = documents.iter().rev().copied().collect();
        self.veto_layered_builds(directory, &reverse);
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

    fn veto_layered_builds(&mut self, directory: &Path, documents: &[&Yaml]) {
        let mut paths = HashMap::new();
        for doc in documents.iter().rev() {
            for (name, service) in doc["services"].as_hash().into_iter().flatten() {
                let (build, extends) = paths
                    .entry(name)
                    .or_insert_with(|| (ExtendedBuild::new(directory), &Yaml::BadValue));
                build.inherit(directory, service);
                *extends = prefer(&service["extends"], extends);
            }
        }
        for (build, extends) in paths.into_values() {
            self.veto_inherited_service(directory, documents, extends, build);
        }
    }

    fn service(&mut self, directory: &Path, documents: &[&Yaml; 2], name: &str) {
        let [base, overlay] = documents.map(|doc| &doc["services"][name]);
        let mut inherited_build = false;
        for service in [base, overlay]
            .into_iter()
            .filter(|service| !service.is_badvalue())
        {
            let extends = &service["extends"];
            if service.as_hash().is_none() || !absent(extends) || !service["<<"].is_badvalue() {
                self.unresolved = true;
            }
            if absent(extends) {
                continue;
            }
            let mut build = ExtendedBuild::new(directory);
            build.inherit(directory, overlay);
            build.inherit(directory, base);
            self.veto_inherited_service(directory, documents, extends, build);
            inherited_build = true;
        }
        if !inherited_build {
            self.build(directory, base, overlay);
        }
    }

    fn veto_inherited_service<'a>(
        &mut self,
        directory: &Path,
        documents: &[&'a Yaml],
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
            let Some(name) = extended_service_name(extends)
                .filter(|name| absent(&extends["file"]) && visited.insert(*name))
            else {
                break;
            };
            let mut parent = &Yaml::BadValue;
            for doc in documents.iter().rev() {
                let service = &doc["services"][name];
                build.inherit(directory, service);
                parent = prefer(&service["extends"], parent);
            }
            extends = parent;
        }
        self.veto_extended_build(&build);
    }

    fn build(&mut self, directory: &Path, base: &Yaml, overlay: &Yaml) {
        let primary = &base["build"];
        let secondary = &overlay["build"];
        if absent(primary) && absent(secondary) {
            return;
        }
        for build in [primary, secondary]
            .into_iter()
            .filter(|build| !absent(build))
        {
            if (build.as_hash().is_none() && build.as_str().is_none()) || !build["<<"].is_badvalue()
            {
                self.unresolved = true;
                return;
            }
        }
        let context = prefer(context_field(primary), context_field(secondary));
        let dockerfile = prefer(&primary["dockerfile"], &secondary["dockerfile"]);
        let inline = prefer(
            &primary["dockerfile_inline"],
            &secondary["dockerfile_inline"],
        );
        let Some(dockerfile) = self.dockerfile_path(directory, context, dockerfile, inline) else {
            return;
        };
        let target = prefer(&primary["target"], &secondary["target"]);
        let platform = prefer(&base["platform"], &overlay["platform"]);
        let wasi_platform =
            wasi_platforms(platform, [&primary["platforms"], &secondary["platforms"]]);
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
            if let Some(name) = literal_or_default(target, "") {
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
        let Some(context) = literal_or_default(context, ".") else {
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
        let Some(dockerfile) = literal_or_default(dockerfile, "Dockerfile") else {
            self.unresolved = true;
            return None;
        };
        let dockerfile = if dockerfile.is_empty() {
            "Dockerfile"
        } else {
            dockerfile
        };
        let path = normalized_join(&normalized_join(directory, context), dockerfile);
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
    let service = extended_service_name(extends).map(str::to_owned);
    Some(Reference {
        files: vec![file],
        directory,
        incomplete: service.is_none(),
        service,
        build: None,
    })
}

fn extended_service_name(extends: &Yaml) -> Option<&str> {
    let name = if extends.as_str().is_some() {
        extends
    } else {
        &extends["service"]
    };
    literal_or_default(name, "").filter(|name| !name.is_empty() && *name != "<<")
}

fn local_reference(directory: &Path, path: &Yaml) -> Option<PathBuf> {
    let path = literal_or_default(path, "")?;
    (!path.is_empty()
        && !path.starts_with(['~', '-'])
        && !path.contains("://")
        && !path.starts_with("git@"))
    .then(|| normalized_join(directory, path))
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

fn prefer<'a>(base: &'a Yaml, overlay: &'a Yaml) -> &'a Yaml {
    if absent(overlay) { base } else { overlay }
}

fn literal_or_default<'a>(value: &'a Yaml, default: &'a str) -> Option<&'a str> {
    if absent(value) {
        return Some(default);
    }
    value.as_str().filter(|text| !text.contains('$'))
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
        assert!(check_yaml_budget(&exponential).is_none());

        let payload = "x".repeat(65_536);
        let aliases = "*leaf, ".repeat(300);
        assert!(
            check_yaml_budget(&format!("x-leaf: &leaf {payload}\nx-many: [{aliases}]\n")).is_none()
        );
    }

    #[test]
    fn rejects_aliases_that_expand_too_deep_or_reference_themselves() {
        let mut deep = String::from("x-node-0: &a0 [leaf]\n");
        for level in 1..70 {
            deep.push_str(&format!("x-node-{level}: &a{level} [*a{}]\n", level - 1));
        }
        assert!(check_yaml_budget(&deep).is_none());
        assert!(check_yaml_budget("x-cycle: &a [*a]\n").is_none());
        assert!(check_yaml_budget("a: b\n---\na: c\n").is_none());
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
