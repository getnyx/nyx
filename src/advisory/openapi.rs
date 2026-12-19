//! Offline comparison of versioned OpenAPI contracts.

mod consumer;
mod consumer_request;
mod consumer_response;
mod consumer_schema;
mod media;

use super::{
    diagnostic,
    json_location::{JsonLocations, starts_with_object},
};
use crate::commands::scan::Diag;
use crate::evidence::Confidence;
use media::{MediaRange, MediaTypes, media_types, select_media};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value, value::RawValue};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const INVALID: &str = "openapi.compat.invalid_artifact";
const OPERATION_REMOVED: &str = "openapi.compat.operation_removed";
const PARAMETER_REQUIRED: &str = "openapi.compat.request_parameter_required";
const BODY_REQUIRED: &str = "openapi.compat.request_body_required";
const PROPERTY_REQUIRED: &str = "openapi.compat.request_property_required";
const MEDIA_REMOVED: &str = "openapi.compat.request_media_type_removed";
const ENUM_NARROWED: &str = "openapi.compat.request_enum_narrowed";
const SUCCESS_REMOVED: &str = "openapi.compat.success_response_removed";
const RESPONSE_MEDIA_REMOVED: &str = "openapi.compat.response_media_type_removed";

const METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

type Object = Map<String, Value>;
type RawObject<'a> = BTreeMap<String, &'a RawValue>;

#[derive(Deserialize)]
struct Artifact<'a> {
    version: u32,
    #[serde(borrow)]
    before: &'a RawValue,
    #[serde(borrow)]
    after: &'a RawValue,
    #[serde(borrow, default, deserialize_with = "present_value")]
    consumers: Option<&'a RawValue>,
}

fn present_value<'de, D>(deserializer: D) -> Result<Option<&'de RawValue>, D::Error>
where
    D: Deserializer<'de>,
{
    <&RawValue>::deserialize(deserializer).map(Some)
}

struct Document<'a> {
    value: Value,
    paths: RawObject<'a>,
    is_31: bool,
    standard_schema: bool,
}

#[derive(Clone, Copy)]
enum ReferenceKind {
    Object,
    Path,
    Schema,
}

impl<'a> Document<'a> {
    fn parse(raw: &'a RawValue) -> Option<Self> {
        let value: Value = serde_json::from_str(raw.get()).ok()?;
        let version = value.get("openapi")?.as_str()?;
        let (minor, patch) = version.strip_prefix("3.")?.split_once('.')?;
        if !matches!(minor, "0" | "1")
            || patch.is_empty()
            || !patch.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let is_31 = minor == "1";
        let standard_schema = !is_31
            || value.get("jsonSchemaDialect").is_none_or(|dialect| {
                matches!(
                    dialect.as_str(),
                    Some(
                        "https://spec.openapis.org/oas/3.1/dialect/base"
                            | "https://json-schema.org/draft/2020-12/schema"
                    )
                )
            });
        let fields: RawObject<'a> = serde_json::from_str(raw.get()).ok()?;
        let paths = match fields.get("paths") {
            Some(paths) => serde_json::from_str(paths.get()).ok()?,
            None if is_31
                && (value.get("webhooks").is_some() || value.get("components").is_some()) =>
            {
                BTreeMap::new()
            }
            None => return None,
        };
        Some(Self {
            value,
            paths,
            is_31,
            standard_schema,
        })
    }

    fn resolve<'v>(&'v self, mut value: &'v Value, kind: ReferenceKind) -> Option<&'v Object> {
        let schema = matches!(kind, ReferenceKind::Schema);
        if schema && !self.standard_schema {
            return None;
        }
        for _ in 0..32 {
            let object = value.as_object()?;
            if schema
                && ["$id", "$schema", "$dynamicRef"]
                    .iter()
                    .any(|key| object.contains_key(*key))
            {
                return None;
            }
            let Some(reference) = object.get("$ref") else {
                return Some(object);
            };
            // Path Item siblings may conflict. In 3.1 Schema siblings are evaluated
            // alongside the target and can change the meaning of the reference.
            if (matches!(kind, ReferenceKind::Path) || schema && self.is_31) && object.len() != 1 {
                return None;
            }
            value = self.pointer(reference.as_str()?, schema)?;
        }
        None
    }

    fn pointer(&self, reference: &str, schema: bool) -> Option<&Value> {
        let fragment = decode_fragment(reference.strip_prefix('#')?)?;
        let mut target = &self.value;
        for token in fragment.strip_prefix('/')?.split('/') {
            if schema && (target.get("$id").is_some() || target.get("$schema").is_some()) {
                return None;
            }
            let token = decode_pointer_token(token)?;
            target = match target {
                Value::Object(object) => object.get(&token)?,
                Value::Array(array) if token == "0" || !token.starts_with('0') => {
                    if !token.bytes().all(|byte| byte.is_ascii_digit()) {
                        return None;
                    }
                    array.get(token.parse::<usize>().ok()?)?
                }
                _ => return None,
            };
        }
        Some(target)
    }

    fn routes(&self) -> BTreeMap<String, Option<Route<'_>>> {
        let mut routes = BTreeMap::new();
        for (path, raw) in &self.paths {
            let Some((shape, parameters)) = path_shape(path) else {
                continue;
            };
            let route = Route {
                path,
                parameters,
                raw,
                item: self.value.get("paths").and_then(|paths| paths.get(path)),
            };
            // Different templates with the same shape are ambiguous.
            routes
                .entry(shape)
                .and_modify(|value| *value = None)
                .or_insert(Some(route));
        }
        routes
    }
}

fn decode_fragment(fragment: &str) -> Option<String> {
    let mut bytes = fragment.bytes();
    let mut decoded = Vec::with_capacity(fragment.len());
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).ok()
}

fn decode_pointer_token(token: &str) -> Option<String> {
    let mut chars = token.chars();
    let mut decoded = String::with_capacity(token.len());
    while let Some(ch) = chars.next() {
        decoded.push(match ch {
            '~' => match chars.next()? {
                '0' => '~',
                '1' => '/',
                _ => return None,
            },
            ch => ch,
        });
    }
    Some(decoded)
}

struct Route<'a> {
    path: &'a str,
    parameters: Vec<&'a str>,
    raw: &'a RawValue,
    item: Option<&'a Value>,
}

impl Route<'_> {
    fn operation_locations(&self) -> RawObject<'_> {
        serde_json::from_str(self.raw.get()).unwrap_or_default()
    }
}

fn path_shape(path: &str) -> Option<(String, Vec<&str>)> {
    if !path.starts_with('/') || path.contains(['?', '#']) {
        return None;
    }
    let mut rest = path;
    let mut shape = String::with_capacity(path.len());
    let mut parameters = Vec::new();
    while let Some((literal, template)) = rest.split_once('{') {
        let (name, suffix) = template.split_once('}')?;
        if literal.contains('}') || name.is_empty() || name.contains(['{', '/']) {
            return None;
        }
        shape.push_str(literal);
        shape.push_str("{}");
        parameters.push(name);
        rest = suffix;
    }
    if rest.contains('}') {
        return None;
    }
    shape.push_str(rest);
    Some((shape, parameters))
}

pub(super) fn scan(path: &Path, bytes: &[u8]) -> Vec<Diag> {
    let invalid = |line, col, message| {
        vec![diagnostic(
            path,
            line,
            col,
            INVALID,
            Confidence::High,
            message,
        )]
    };
    let expected = "Expected an OpenAPI review JSON object with version, before and after fields.";
    if !starts_with_object(bytes) {
        return invalid(1, 1, expected);
    }
    let artifact: Artifact<'_> = match serde_json::from_slice(bytes) {
        Ok(artifact) => artifact,
        Err(err) => {
            return invalid(err.line().max(1), err.column().max(1), expected);
        }
    };
    if artifact.version != 1 {
        return invalid(
            1,
            1,
            "Unsupported OpenAPI review artifact version. Expected version 1.",
        );
    }
    let locations = JsonLocations::new(bytes);
    let (Some(before), Some(after)) = (
        Document::parse(artifact.before),
        Document::parse(artifact.after),
    ) else {
        return invalid(
            1,
            1,
            "Expected OpenAPI 3.0 or 3.1 JSON documents in before and after.",
        );
    };
    let mut findings = BTreeMap::<(usize, usize, &str), Vec<String>>::new();
    let before_routes = before.routes();
    let after_routes = after.routes();
    for (shape, previous) in &before_routes {
        let Some(previous) = previous else {
            continue;
        };
        let Some(old_path) = previous
            .item
            .and_then(|value| before.resolve(value, ReferenceKind::Path))
        else {
            continue;
        };
        let (next, new_path) = match after_routes.get(shape) {
            Some(Some(next)) => {
                let Some(new_path) = next
                    .item
                    .and_then(|value| after.resolve(value, ReferenceKind::Path))
                else {
                    continue;
                };
                (Some(next), Some(new_path))
            }
            Some(None) => continue,
            None => (None, None),
        };
        let old_locations = previous.operation_locations();
        let new_locations = next.map(Route::operation_locations).unwrap_or_default();
        for &method in METHODS {
            let Some(old) = old_path.get(method).and_then(operation) else {
                continue;
            };
            let mut changes = Vec::new();
            let (source, display_path) = match (next, new_path) {
                (Some(next), Some(new_path)) if new_path.contains_key(method) => {
                    let Some(new) = new_path.get(method).and_then(operation) else {
                        continue;
                    };
                    compare_parameters(
                        (&before, previous, old_path, old),
                        (&after, next, new_path, new),
                        &mut changes,
                    );
                    compare_bodies((&before, old), (&after, new), method, &mut changes);
                    compare_responses(&before, &after, method, old, new, &mut changes);
                    (
                        new_locations.get(method).copied().unwrap_or(next.raw),
                        next.path,
                    )
                }
                _ => {
                    changes.push((OPERATION_REMOVED, "was removed.".into()));
                    (
                        old_locations.get(method).copied().unwrap_or(previous.raw),
                        previous.path,
                    )
                }
            };
            let (line, col) = locations.position(source.get());
            for (rule, message) in changes {
                findings.entry((line, col, rule)).or_default().push(format!(
                    "{} {} {message}",
                    method.to_ascii_uppercase(),
                    display_path.escape_debug(),
                ));
            }
        }
    }
    let mut findings: Vec<_> = findings
        .into_iter()
        .map(|((line, col, rule), messages)| {
            diagnostic(path, line, col, rule, Confidence::High, messages.join(" "))
        })
        .collect();
    if let Some(cases) = artifact.consumers {
        findings.extend(consumer::scan(
            path,
            &locations,
            cases,
            (&before, &before_routes),
            (&after, &after_routes),
        ));
    }
    findings
}

fn operation(value: &Value) -> Option<&Object> {
    value
        .as_object()
        .filter(|object| !object.contains_key("$ref"))
}

fn operation_method(path: &Object, candidate: &Object) -> Option<&'static str> {
    METHODS.iter().copied().find(|method| {
        path.get(*method)
            .and_then(operation)
            .is_some_and(|operation| std::ptr::eq(operation, candidate))
    })
}

fn supports_request_body(document: &Document<'_>, method: &str) -> bool {
    // OpenAPI 3.1 permits bodies where HTTP leaves their semantics undefined.
    // HTTP explicitly disallows sending a body on TRACE.
    method != "trace" && (document.is_31 || matches!(method, "post" | "put" | "patch"))
}

type Changes = Vec<(&'static str, String)>;
type Operation<'a> = (&'a Document<'a>, &'a Route<'a>, &'a Object, &'a Object);

#[derive(Debug, PartialEq, Eq)]
enum ConsumerVerdict {
    Satisfied,
    Incompatible(String),
    Unknown,
    InvalidFixture,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum ParameterKey {
    Path(usize),
    Named(&'static str, String),
}

struct Parameter<'a> {
    name: &'a str,
    location: &'a str,
    required: bool,
    object: &'a Object,
}

#[derive(PartialEq, Eq)]
struct ParameterEncoding<'a> {
    style: &'a str,
    explode: bool,
    allow_reserved: bool,
    allow_empty_value: bool,
}

impl<'a> Parameter<'a> {
    fn default_style(&self) -> &'static str {
        match self.location {
            "path" | "header" => "simple",
            _ => "form",
        }
    }

    fn schema_encoding(&self) -> Option<ParameterEncoding<'a>> {
        if self.object.contains_key("content") {
            return None;
        }
        let style = self
            .object
            .get("style")
            .map_or(Some(self.default_style()), Value::as_str)?;
        let flag = |key, default| self.object.get(key).map_or(Some(default), Value::as_bool);
        Some(ParameterEncoding {
            style,
            explode: flag("explode", style == "form")?,
            allow_reserved: flag("allowReserved", false)?,
            allow_empty_value: flag("allowEmptyValue", false)?,
        })
    }
}

fn required(object: &Object) -> Option<bool> {
    object.get("required").map_or(Some(false), Value::as_bool)
}

struct ParameterScope<'a> {
    known: BTreeMap<ParameterKey, Option<Parameter<'a>>>,
    complete: bool,
}

impl<'a> ParameterScope<'a> {
    fn parse(document: &'a Document<'_>, route: &Route<'_>, scope: &'a Object) -> Self {
        let mut parsed = Self {
            known: BTreeMap::new(),
            complete: true,
        };
        let Some(list) = scope.get("parameters") else {
            return parsed;
        };
        let Some(list) = list.as_array() else {
            parsed.complete = false;
            return parsed;
        };
        for value in list {
            match document
                .resolve(value, ReferenceKind::Object)
                .and_then(|object| parameter(route, object))
            {
                Some(Some((key, parameter))) => {
                    parsed
                        .known
                        .entry(key)
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(parameter));
                }
                Some(None) => {}
                None => parsed.complete = false,
            }
        }
        parsed
    }
}

fn parameter<'a>(
    route: &Route<'_>,
    object: &'a Object,
) -> Option<Option<(ParameterKey, Parameter<'a>)>> {
    let name = object.get("name")?.as_str()?;
    let location = object.get("in")?.as_str()?;
    let required = required(object)?;
    let key = match location {
        "path" if required => {
            ParameterKey::Path(route.parameters.iter().position(|part| *part == name)?)
        }
        "header" => {
            let lower = name.to_ascii_lowercase();
            if matches!(lower.as_str(), "accept" | "authorization" | "content-type") {
                return Some(None);
            }
            ParameterKey::Named("header", lower)
        }
        "query" => ParameterKey::Named("query", name.into()),
        "cookie" => ParameterKey::Named("cookie", name.into()),
        _ => return None,
    };
    Some(Some((
        key,
        Parameter {
            name,
            location,
            required,
            object,
        },
    )))
}

struct EffectiveParameters<'a> {
    inherited: ParameterScope<'a>,
    operation: ParameterScope<'a>,
}

impl<'a> EffectiveParameters<'a> {
    fn parse((document, route, path, operation): Operation<'a>) -> Self {
        Self {
            inherited: ParameterScope::parse(document, route, path),
            operation: ParameterScope::parse(document, route, operation),
        }
    }

    // The outer option is unknown; the inner option is known absence.
    fn get(&self, key: &ParameterKey) -> Option<Option<&Parameter<'a>>> {
        for scope in [&self.operation, &self.inherited] {
            if let Some(parameter) = scope.known.get(key) {
                return parameter.as_ref().map(Some);
            }
            if !scope.complete {
                return None;
            }
        }
        Some(None)
    }
}

fn compare_parameters(before: Operation<'_>, after: Operation<'_>, changes: &mut Changes) {
    let previous = EffectiveParameters::parse(before);
    let current = EffectiveParameters::parse(after);
    let keys = current.operation.known.keys().chain(
        current
            .inherited
            .known
            .keys()
            .filter(|key| !current.operation.known.contains_key(*key)),
    );
    for key in keys {
        let (Some(old), Some(Some(parameter))) = (previous.get(key), current.get(key)) else {
            continue;
        };
        let subject = format!("{} parameter {:?}", parameter.location, parameter.name);
        if matches!(key, ParameterKey::Named(..))
            && parameter.required
            && old.is_none_or(|old| !old.required)
        {
            changes.push((PARAMETER_REQUIRED, format!("now requires {subject}.")));
        }
        let Some(old) = old else {
            continue;
        };
        if !old
            .schema_encoding()
            .is_some_and(|encoding| parameter.schema_encoding() == Some(encoding))
        {
            continue;
        }
        if let (Some(old), Some(new)) = (old.object.get("schema"), parameter.object.get("schema"))
            && let (Some(old), Some(new)) = (
                before.0.resolve(old, ReferenceKind::Schema),
                after.0.resolve(new, ReferenceKind::Schema),
            )
        {
            record_enum_change(old, new, &subject, changes);
        }
    }
}

struct RequestBody<'a> {
    required: bool,
    content: &'a Object,
}

fn request_body<'a>(document: &'a Document<'_>, value: &'a Value) -> Option<RequestBody<'a>> {
    let body = document.resolve(value, ReferenceKind::Object)?;
    let content = body.get("content")?.as_object()?;
    if content.is_empty() {
        return None;
    }
    Some(RequestBody {
        required: required(body)?,
        content,
    })
}

fn operation_body<'a>(
    (document, operation): (&'a Document<'_>, &'a Object),
    method: &str,
) -> Option<Option<RequestBody<'a>>> {
    match operation.get("requestBody") {
        Some(value) if supports_request_body(document, method) => {
            request_body(document, value).map(Some)
        }
        _ => Some(None),
    }
}

fn compare_bodies(
    before: (&Document<'_>, &Object),
    after: (&Document<'_>, &Object),
    method: &str,
    changes: &mut Changes,
) {
    let (Some(old), Some(new)) = (
        operation_body(before, method),
        operation_body(after, method),
    ) else {
        return;
    };
    if new.as_ref().is_some_and(|new| new.required) && old.as_ref().is_none_or(|old| !old.required)
    {
        changes.push((BODY_REQUIRED, "now requires a request body.".into()));
    }
    let Some(old) = old else {
        return;
    };
    let (Some(old), Some(new)) = (
        media_types(old.content),
        new.map_or_else(|| Some(BTreeMap::new()), |new| media_types(new.content)),
    ) else {
        return;
    };
    let mut schema_budget = 1024;
    let mut review = SchemaReview {
        before: before.0,
        after: after.0,
        remaining: &mut schema_budget,
        changes,
        active: Vec::new(),
    };
    // A new, more specific range can narrow the schema served by a retained wildcard.
    let ranges = old
        .iter()
        .chain(new.iter().filter(|(range, _)| !old.contains_key(*range)));
    for (range, (name, _)) in ranges {
        match (select_media(&old, range), select_media(&new, range)) {
            (Some(Some(previous)), Some(Some(current))) => {
                review.compare_media(previous, current, &range.label(Some(name)))
            }
            (_, Some(None)) if old.contains_key(range) => review.changes.push((
                MEDIA_REMOVED,
                format!(
                    "no longer accepts request media type {:?}.",
                    range.label(Some(name))
                ),
            )),
            _ => {}
        }
    }
    compare_media_intersections(&old, &new, &mut review);
}

fn compare_media_intersections(
    old: &MediaTypes<'_>,
    new: &MediaTypes<'_>,
    review: &mut SchemaReview<'_, '_>,
) {
    if !old.keys().chain(new.keys()).any(MediaRange::has_parameters) {
        return;
    }
    let mut checked = BTreeSet::new();
    // Unlisted concrete forms can satisfy two overlapping parameterized ranges.
    // Only intersect related media bases and bound the additional work
    // independently of schema traversal.
    for (previous, current) in old
        .keys()
        .flat_map(|previous| {
            previous
                .overlapping_bases(new)
                .map(move |current| (previous, current))
        })
        .filter(|(previous, current)| previous.has_parameters() || current.has_parameters())
        .take(65_536)
    {
        if *review.remaining == 0 || checked.len() == 1024 {
            break;
        }
        if previous.covers(current) || current.covers(previous) {
            continue;
        }
        if let Some(media) = previous.intersection(current)
            && !old.contains_key(&media)
            && !new.contains_key(&media)
            && !checked.contains(&media)
            && let Some(Some(previous)) = select_media(old, &media)
            && let Some(Some(current)) = select_media(new, &media)
        {
            let label = media.label(None);
            checked.insert(media);
            review.compare_media(previous, current, &label);
        }
    }
}

struct SchemaReview<'a, 'b> {
    before: &'a Document<'a>,
    after: &'a Document<'a>,
    remaining: &'b mut usize,
    changes: &'b mut Changes,
    active: Vec<(*const Object, *const Object)>,
}

impl SchemaReview<'_, '_> {
    fn compare_media(&mut self, old: &Object, new: &Object, label: &str) {
        if old.get("encoding") == new.get("encoding")
            && let (Some(old), Some(new)) = (old.get("schema"), new.get("schema"))
        {
            self.compare(old, new, &format!("{label:?} request body"), 0);
        }
    }

    fn compare(&mut self, old: &Value, new: &Value, field: &str, depth: usize) {
        if depth == 16 || *self.remaining == 0 {
            return;
        }
        *self.remaining -= 1;
        let (Some(old), Some(new)) = (
            self.before.resolve(old, ReferenceKind::Schema),
            self.after.resolve(new, ReferenceKind::Schema),
        ) else {
            return;
        };
        if read_only(old) || read_only(new) {
            return;
        }
        record_enum_change(old, new, field, self.changes);
        let (old_schema, new_schema) = (old, new);
        let (Some(old), Some(new)) = (
            ObjectSchema::parse(old_schema),
            ObjectSchema::parse(new_schema),
        ) else {
            return;
        };
        let pair = (
            std::ptr::from_ref(old_schema),
            std::ptr::from_ref(new_schema),
        );
        if self.active.contains(&pair) {
            return;
        }
        self.active.push(pair);
        for name in &new.required {
            if old.required.contains(name)
                && (self.before.is_31
                    || !old
                        .property(name)
                        .and_then(|value| self.before.resolve(value, ReferenceKind::Schema))
                        .is_some_and(|schema| {
                            schema.get("readOnly").and_then(Value::as_bool) == Some(true)
                                && schema
                                    .get("writeOnly")
                                    .is_none_or(|flag| flag.as_bool() == Some(false))
                        }))
            {
                continue;
            }
            let input_property = new.property(name).is_none_or(|schema| {
                schema.as_bool() == Some(true)
                    || self
                        .after
                        .resolve(schema, ReferenceKind::Schema)
                        .is_some_and(known_input_property)
            });
            if input_property {
                self.changes.push((
                    PROPERTY_REQUIRED,
                    format!("now requires property {name:?} in the {field}."),
                ));
            }
        }
        if let (Some(old), Some(new)) = (old.properties, new.properties) {
            for (name, previous) in old {
                if let Some(current) = new.get(name) {
                    self.compare(
                        previous,
                        current,
                        &format!("{field} property {name:?}"),
                        depth + 1,
                    );
                }
            }
        }
        self.active.pop();
    }
}

fn read_only(schema: &Object) -> bool {
    schema
        .get("readOnly")
        .is_some_and(|value| value.as_bool() != Some(false))
}

fn known_input_property(schema: &Object) -> bool {
    !read_only(schema)
        && ![
            "allOf",
            "anyOf",
            "oneOf",
            "not",
            "if",
            "then",
            "else",
            "dependentSchemas",
            "$recursiveRef",
        ]
        .iter()
        .any(|key| schema.contains_key(*key))
}

struct ObjectSchema<'a> {
    required: BTreeSet<&'a str>,
    properties: Option<&'a Object>,
}

impl<'a> ObjectSchema<'a> {
    fn parse(schema: &'a Object) -> Option<Self> {
        if !schema.keys().all(|key| {
            schema_annotation(key)
                || matches!(
                    key.as_str(),
                    "type" | "properties" | "required" | "additionalProperties"
                )
        }) || schema
            .get("type")
            .is_some_and(|value| value.as_str() != Some("object"))
        {
            return None;
        }
        let required = match schema.get("required") {
            Some(required) => required
                .as_array()?
                .iter()
                .map(Value::as_str)
                .collect::<Option<_>>()?,
            None => BTreeSet::new(),
        };
        let properties = match schema.get("properties") {
            Some(properties) => Some(properties.as_object()?),
            None => None,
        };
        Some(Self {
            required,
            properties,
        })
    }

    fn property(&self, name: &str) -> Option<&'a Value> {
        self.properties?.get(name)
    }
}

fn schema_annotation(key: &str) -> bool {
    matches!(
        key,
        "title"
            | "description"
            | "deprecated"
            | "default"
            | "example"
            | "examples"
            | "externalDocs"
            | "xml"
            | "readOnly"
            | "writeOnly"
    ) || key.starts_with("x-")
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum EnumValue<'a> {
    Boolean(bool),
    String(&'a str),
}

fn simple_enum(schema: &Object) -> Option<BTreeSet<EnumValue<'_>>> {
    if read_only(schema)
        || !schema.keys().all(|key| {
            schema_annotation(key) || matches!(key.as_str(), "type" | "enum" | "nullable")
        })
    {
        return None;
    }
    let kind = match schema.get("type") {
        Some(value) => Some(value.as_str()?),
        None => None,
    };
    let values = schema.get("enum")?.as_array()?;
    if values.is_empty() {
        return None;
    }
    Some(
        values
            .iter()
            .filter_map(|value| match value {
                Value::Bool(value) if kind.is_none_or(|kind| kind == "boolean") => {
                    Some(EnumValue::Boolean(*value))
                }
                Value::String(value) if kind.is_none_or(|kind| kind == "string") => {
                    Some(EnumValue::String(value))
                }
                _ => None,
            })
            .collect(),
    )
}

fn record_enum_change(old: &Object, new: &Object, field: &str, changes: &mut Changes) {
    if let (Some(old), Some(new)) = (simple_enum(old), simple_enum(new)) {
        let removed = old.difference(&new).count();
        if removed > 0 {
            let values = if removed == 1 { "value" } else { "values" };
            changes.push((
                ENUM_NARROWED,
                format!("excludes {removed} previously allowed enum {values} for {field}."),
            ));
        }
    }
}

fn response_code(key: &str) -> bool {
    let bytes = key.as_bytes();
    bytes.len() == 3
        && matches!(bytes[0], b'1'..=b'5')
        && (bytes[1..] == *b"XX" || bytes[1..].iter().all(u8::is_ascii_digit))
}

fn responses(operation: &Object) -> Option<&Object> {
    let responses = operation.get("responses")?.as_object()?;
    if !responses
        .keys()
        .any(|key| key == "default" || response_code(key))
        || !responses.iter().all(|(key, response)| {
            key.starts_with("x-")
                || (key == "default" || response_code(key)) && response.is_object()
        })
    {
        return None;
    }
    Some(responses)
}

fn compare_responses(
    before: &Document<'_>,
    after: &Document<'_>,
    method: &str,
    old: &Object,
    new: &Object,
    changes: &mut Changes,
) {
    let (Some(old), Some(new)) = (responses(old), responses(new)) else {
        return;
    };
    let mut coverage = BTreeMap::<_, Vec<_>>::new();
    for code in 200u16..=299 {
        let status = code.to_string();
        let Some(old_key) = success_response_key(old, &status) else {
            continue;
        };
        let new_key = success_response_key(new, &status);
        coverage.entry((old_key, new_key)).or_default().push(code);
    }
    let mut removed = Vec::new();
    let mut media_removed = BTreeMap::<String, Vec<u16>>::new();
    for ((old_key, new_key), mut codes) in coverage {
        let Some(previous) = before.resolve(&old[old_key], ReferenceKind::Object) else {
            continue;
        };
        let Some(new_key) = new_key else {
            if !new.contains_key("default") {
                removed.extend(codes);
            }
            continue;
        };
        codes.retain(|code| !matches!(code, 204 | 205));
        if method == "head" || codes.is_empty() {
            continue;
        }
        let (Some(previous_media), Some(candidate)) = (
            previous
                .get("content")
                .and_then(Value::as_object)
                .and_then(media_types),
            after.resolve(&new[new_key], ReferenceKind::Object),
        ) else {
            continue;
        };
        let next_media = match candidate.get("content") {
            None => BTreeMap::new(),
            Some(content) => {
                let Some(media) = content.as_object().and_then(media_types) else {
                    continue;
                };
                media
            }
        };
        for (range, (name, _)) in previous_media {
            if !range.covered_by(&next_media) {
                media_removed
                    .entry(range.label(Some(name)))
                    .or_default()
                    .extend(&codes);
            }
        }
    }
    if !removed.is_empty() {
        let noun = if removed.len() == 1 {
            "a success response"
        } else {
            "success responses"
        };
        let codes = format_statuses(removed);
        changes.push((
            SUCCESS_REMOVED,
            format!("no longer documents HTTP {codes} as {noun}."),
        ));
    }
    for (name, codes) in media_removed {
        let codes = format_statuses(codes);
        changes.push((
            RESPONSE_MEDIA_REMOVED,
            format!("no longer documents response media type {name:?} for HTTP {codes}."),
        ));
    }
}

fn success_response_key<'a>(responses: &'a Object, status: &str) -> Option<&'a str> {
    responses
        .get_key_value(status)
        .or_else(|| responses.get_key_value("2XX"))
        .map(|(key, _)| key.as_str())
}

fn format_statuses(mut codes: Vec<u16>) -> String {
    codes.sort_unstable();
    codes.dedup();
    let mut groups = Vec::new();
    let mut start = 0;
    for (index, pair) in codes.windows(2).enumerate() {
        if pair[1] != pair[0] + 1 {
            groups.push(&codes[start..=index]);
            start = index + 1;
        }
    }
    groups.push(&codes[start..]);
    groups
        .into_iter()
        .map(|group| match group {
            [code] => code.to_string(),
            [first, .., last] => format!("{first}–{last}"),
            [] => unreachable!(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(paths: Value) -> Value {
        json!({
            "openapi": "3.1.0",
            "info": {"title": "Example", "version": "1"},
            "paths": paths
        })
    }

    fn review(before: Value, after: Value) -> (Vec<Diag>, Vec<u8>) {
        let bytes = serde_json::to_vec_pretty(&json!({
            "version": 1, "before": before, "after": after
        }))
        .unwrap();
        (
            scan(Path::new("catalog.openapi-review.json"), &bytes),
            bytes,
        )
    }

    fn messages<'a>(findings: &'a [Diag], id: &str) -> Vec<&'a str> {
        findings
            .iter()
            .filter(|finding| finding.id == id)
            .map(|finding| finding.message.as_deref().unwrap())
            .collect()
    }

    #[test]
    fn reports_removed_parameterized_media_and_replays_consumers() {
        let before = document(json!({"/personen":{"post":{
            "requestBody":{"content":{
                "application/json; charset=utf-8; profile=internal-example": {"schema":{"type":"object"}}
            }},
            "responses":{"200":{"description":"ok","content":{
                "application/json; charset=utf-8; profile=internal-example": {"schema":{"type":"object"}}
            }}}
        }}}));
        let case = json!({
            "consumer":"service","case":"profile","method":"POST","path":"/personen",
            "request":{"body":{"media_type":"application/json; profile=internal-example; CHARSET=\"UTF-8\"","value":{}}},
            "response":{"status":200,"media_type":"application/json; profile=internal-example; CHARSET=\"UTF-8\""}
        });
        let original_type = "application/json; charset=utf-8; profile=internal-example";
        for (media_type, removed) in [
            ("application/xml", true),
            (
                "application/json; charset=iso-8859-1; profile=internal-example",
                true,
            ),
            (
                "Application/JSON; PROFILE=internal-example;charset=\"UTF-8\"",
                false,
            ),
            ("application/json", false),
        ] {
            let mut after = before.clone();
            let operation = &mut after["paths"]["/personen"]["post"];
            for container in ["requestBody", "responses"] {
                let object = if container == "requestBody" {
                    &mut operation[container]["content"]
                } else {
                    &mut operation[container]["200"]["content"]
                };
                let content = object.as_object_mut().unwrap();
                let schema = content.remove(original_type).unwrap();
                content.insert(media_type.into(), schema);
            }
            let bytes = serde_json::to_vec(&json!({
                "version":1,"before":before,"after":after,"consumers":[case]
            }))
            .unwrap();
            let findings = scan(Path::new("api.openapi-review.json"), &bytes);
            let rules: BTreeSet<_> = findings.iter().map(|row| row.id.as_str()).collect();
            if removed {
                assert_eq!(
                    rules,
                    BTreeSet::from([
                        MEDIA_REMOVED,
                        RESPONSE_MEDIA_REMOVED,
                        "openapi.consumer.request_incompatible",
                        "openapi.consumer.response_incompatible"
                    ])
                );
            } else {
                assert!(rules.is_empty(), "{findings:?}");
            }
            assert!(
                findings.iter().all(|row| !row
                    .message
                    .as_deref()
                    .unwrap()
                    .contains("internal-example"))
            );
        }
    }

    #[test]
    fn compares_schemas_at_intersections_of_media_ranges() {
        let before = document(json!({"/people":{"post":{
            "requestBody":{"content":{
                "text/*;charset=utf-8": {"schema":{"type":"string","enum":["compact","extended"]}}
            }},
            "responses":{"200":{"description":"ok"}}
        }}}));
        for unrelated in [0, 1024] {
            let mut after = before.clone();
            let content = after["paths"]["/people"]["post"]["requestBody"]["content"]
                .as_object_mut()
                .unwrap();
            content.insert(
                "text/plain".into(),
                json!({"schema":{"type":"string","enum":["compact"]}}),
            );
            for index in 0..unrelated {
                content.insert(format!("a{index:04}/plain"), json!({}));
            }
            let (findings, _) = review(before.clone(), after);
            assert_eq!(
                messages(&findings, ENUM_NARROWED),
                [
                    "POST /people excludes 1 previously allowed enum value for \"text/plain with parameters charset\" request body."
                ]
            );
            assert!(messages(&findings, MEDIA_REMOVED).is_empty());
        }
    }

    #[test]
    fn normalized_media_aliases_do_not_hide_unrelated_removals() {
        for conflicting in [false, true] {
            let alias = if conflicting {
                json!({"schema":{"type":"integer"}})
            } else {
                json!({})
            };
            let before = document(json!({"/items":{"post":{
                "requestBody":{"content":{"application/json":{},"Application/JSON":alias,"text/plain":{}}},
                "responses":{"200":{"description":"ok","content":{"application/json":{},"Application/JSON":alias,"text/plain":{}}}}
            }}}));
            let mut after = before.clone();
            after["paths"]["/items"]["post"]["requestBody"]["content"]
                .as_object_mut()
                .unwrap()
                .remove("text/plain");
            after["paths"]["/items"]["post"]["responses"]["200"]["content"]
                .as_object_mut()
                .unwrap()
                .remove("text/plain");
            let (findings, _) = review(before, after);
            assert_eq!(
                messages(&findings, MEDIA_REMOVED),
                ["POST /items no longer accepts request media type \"text/plain\"."]
            );
            assert_eq!(
                messages(&findings, RESPONSE_MEDIA_REMOVED),
                [
                    "POST /items no longer documents response media type \"text/plain\" for HTTP 200."
                ]
            );
            assert_eq!(findings.len(), 2);
        }
    }

    #[test]
    fn reports_response_media_loss_with_status_and_media_precedence() {
        let response = |media: &str| json!({"description":"success", "content":{(media):{}}});
        let endpoint = |responses| document(json!({"/catalog":{"get":{"responses":responses}}}));
        let before = endpoint(json!({"200":response("application/json")}));
        let proposed = endpoint(json!({
            "200": response("application/xml"),
            "2XX": response("application/json"),
        }));
        let (findings, _) = review(before.clone(), proposed);
        assert_eq!(messages(&findings, RESPONSE_MEDIA_REMOVED).len(), 1);
        assert!(messages(&findings, RESPONSE_MEDIA_REMOVED)[0].contains("application/json"));
        assert!(messages(&findings, SUCCESS_REMOVED).is_empty());

        for responses in [
            json!({"2XX":response("application/*")}),
            json!({"200":response("*/*")}),
            json!({"200":{"$ref":"external.json#/Response"}}),
            json!({"default":response("application/xml")}),
        ] {
            let (findings, _) = review(before.clone(), endpoint(responses));
            assert!(findings.is_empty(), "{findings:?}");
        }
    }

    #[test]
    fn response_media_loss_skips_statuses_and_methods_without_content() {
        let body = json!({"description":"success", "content":{"application/json":{}}});
        let empty = json!({"description":"success"});
        for (method, code) in [("head", "200"), ("post", "204"), ("put", "205")] {
            let endpoint = |response: &Value| {
                document(json!({"/catalog":{(method):{"responses":{(code):response}}}}))
            };
            let (findings, _) = review(endpoint(&body), endpoint(&empty));
            assert!(findings.is_empty(), "{findings:?}");
        }
    }

    #[test]
    fn reviews_wildcard_success_coverage_and_respects_exact_overrides() {
        let response = |media: &str| json!({"description":"success", "content":{(media):{}}});
        let endpoint = |responses| document(json!({"/catalog":{"get":{"responses":responses}}}));
        let before = endpoint(json!({
            "200": response("text/plain"),
            "2XX": response("application/json"),
        }));
        let (findings, _) = review(
            before.clone(),
            endpoint(json!({"200": response("text/plain")})),
        );
        assert!(messages(&findings, SUCCESS_REMOVED)[0].contains("HTTP 201–299"));
        assert!(messages(&findings, RESPONSE_MEDIA_REMOVED).is_empty());

        let (findings, _) = review(
            before.clone(),
            endpoint(json!({
                "200": response("text/plain"),
                "201": response("application/json"),
                "2XX": response("application/xml"),
            })),
        );
        assert!(messages(&findings, SUCCESS_REMOVED).is_empty());
        assert!(
            messages(&findings, RESPONSE_MEDIA_REMOVED)[0].contains("for HTTP 202–203, 206–299")
        );

        let (findings, _) = review(
            before,
            endpoint(json!({
                "200": response("text/plain"),
                "2XX": response("application/*"),
            })),
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn revisits_body_requirements_when_openapi_31_defines_the_body() {
        let endpoint = |version, method: &str, required| {
            let mut doc = document(json!({"/catalog":{(method):{
                "responses": {"200": response()},
                "requestBody": {"required":required,"content":{"application/json":{}}},
            }}}));
            doc["openapi"] = json!(version);
            doc
        };
        let (findings, _) = review(
            endpoint("3.0.4", "delete", true),
            endpoint("3.1.2", "delete", true),
        );
        assert_eq!(messages(&findings, BODY_REQUIRED).len(), 1);
        for (version, method) in [("3.0.4", "delete"), ("3.1.2", "trace")] {
            let (findings, _) = review(
                endpoint(version, method, false),
                endpoint(version, method, true),
            );
            assert!(findings.is_empty());
        }
    }

    #[test]
    fn detects_body_removal_and_schema_narrowing_under_a_media_wildcard() {
        let endpoint = |media: &str, values: &[&str]| {
            document(json!({"/catalog":{"post":{
                "responses":{"200":response()},
                "requestBody":{"content":{(media):{"schema":{"type":"string","enum":values}}}},
            }}}))
        };
        let before = endpoint("application/json", ["compact", "extended"].as_slice());
        let (findings, _) = review(
            before.clone(),
            document(json!({"/catalog":{"post":operation()}})),
        );
        assert_eq!(messages(&findings, MEDIA_REMOVED).len(), 1);
        let (findings, _) = review(before, endpoint("application/*", ["compact"].as_slice()));
        assert_eq!(messages(&findings, ENUM_NARROWED).len(), 1);
        assert!(messages(&findings, MEDIA_REMOVED).is_empty());
    }

    #[test]
    fn checks_new_media_overrides_of_retained_request_wildcards() {
        let content = json!({
            "*/*": {"schema":{"type":"string","enum":["compact","extended"]}},
            "application/*": {"schema":{"type":"string","enum":["compact","extended","other"]}},
            "text/plain": {"schema":{"type":"string","enum":["compact"]}},
        });
        let endpoint = |content| {
            document(json!({"/catalog":{"post":{
                "responses":{"200":response()},
                "requestBody":{"content":content},
            }}}))
        };
        let before = endpoint(content.clone());
        let mut proposed = content;
        proposed["application/json"] =
            json!({"schema":{"type":"string","enum":["compact","extended"]}});
        proposed["image/*"] = json!({"schema":{"type":"string","enum":["compact","extended"]}});
        let after = endpoint(proposed);
        let (findings, _) = review(before.clone(), after.clone());
        assert_eq!(
            messages(&findings, ENUM_NARROWED),
            [
                "POST /catalog excludes 1 previously allowed enum value for \"application/json\" request body."
            ]
        );
        assert!(messages(&findings, MEDIA_REMOVED).is_empty());
        assert!(review(after, before).0.is_empty());
    }

    #[test]
    fn detects_required_input_after_removing_openapi_30_read_only_annotation() {
        let endpoint = |read_only| {
            let mut doc = document(json!({"/catalog":{"post":{
                "responses":{"200":response()},
                "requestBody":{"content":{"application/json":{"schema":{
                    "type":"object",
                    "properties":{"key":{"type":"string", "readOnly":read_only}},
                    "required":["key"]
                }}}},
            }}}));
            doc["openapi"] = json!("3.0.4");
            doc
        };
        let (findings, _) = review(endpoint(true), endpoint(false));
        assert_eq!(messages(&findings, PROPERTY_REQUIRED).len(), 1);
        let (findings, _) = review(endpoint(false), endpoint(true));
        assert!(findings.is_empty());
    }

    fn response() -> Value {
        json!({"description": "Successful result"})
    }

    fn operation() -> Value {
        json!({"responses": {"200": response()}})
    }

    fn parameter(location: &str, name: &str, required: bool) -> Value {
        json!({"in": location, "name": name, "required": required, "schema": {"type": "string"}})
    }

    #[test]
    fn matches_renamed_templates_and_reports_removed_methods_and_literals() {
        let before = document(json!({
            "/reports/{id}.json": {
                "parameters": [parameter("path", "id", true)],
                "get": operation(),
                "delete": operation()
            },
            "/reports/latest.json": {"get": operation()}
        }));
        let after = document(json!({
            "/reports/{report}.json": {
                "parameters": [parameter("path", "report", true)],
                "get": operation()
            }
        }));
        let (findings, bytes) = review(before, after);
        assert_eq!(
            messages(&findings, OPERATION_REMOVED),
            [
                "GET /reports/latest.json was removed.",
                "DELETE /reports/{id}.json was removed."
            ]
        );
        assert_eq!(findings.len(), 2);
        let artifact = std::str::from_utf8(&bytes).unwrap();
        let before_start = artifact
            .lines()
            .position(|line| line.contains("\"before\""))
            .unwrap()
            + 1;
        for finding in findings {
            assert!(finding.line > before_start);
            let line = artifact.lines().nth(finding.line - 1).unwrap();
            assert_eq!(&line[finding.col - 1..finding.col], "{");
        }
    }

    #[test]
    fn compares_effective_parameters_across_path_items_and_operation_overrides() {
        let mut before = document(json!({
            "/reports": {"$ref": "#/components/pathItems/Reports"}
        }));
        before["components"] = json!({
            "parameters": {"Filter": parameter("query", "filter", false)},
            "pathItems": {"Reports": {
                "parameters": [{"$ref": "#/components/parameters/Filter"}],
                "get": {
                    "parameters": [parameter("query", "filter", false)],
                    "responses": {"200": response()}
                },
                "post": operation()
            }}
        });
        let mut after = before.clone();
        after["components"]["parameters"]["Filter"]["required"] = true.into();
        after["components"]["pathItems"]["Reports"]["post"]["parameters"] =
            json!([parameter("header", "AUTHORIZATION", true)]);
        let (findings, _) = review(before, after);
        assert_eq!(
            messages(&findings, PARAMETER_REQUIRED),
            ["POST /reports now requires query parameter \"filter\"."]
        );
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn reports_narrowed_parameter_enums_with_explicit_encoding_defaults() {
        let before = document(json!({"/issues":{"get":{
            "parameters":[{
                "in":"query", "name":"state", "schema":{"type":"string","enum":["open","closed"]}
            }],
            "responses":{"200":response()}
        }}}));
        let mut after = before.clone();
        let parameter = &mut after["paths"]["/issues"]["get"]["parameters"][0];
        parameter["style"] = "form".into();
        parameter["explode"] = true.into();
        parameter["allowReserved"] = false.into();
        parameter["allowEmptyValue"] = false.into();
        parameter["schema"]["enum"] = json!(["open"]);

        let (findings, _) = review(before.clone(), after.clone());
        assert_eq!(
            messages(&findings, ENUM_NARROWED),
            ["GET /issues excludes 1 previously allowed enum value for query parameter \"state\"."]
        );

        after["paths"]["/issues"]["get"]["parameters"][0]["allowReserved"] = true.into();
        let (findings, _) = review(before, after);
        assert!(messages(&findings, ENUM_NARROWED).is_empty());
    }

    #[test]
    fn reports_directional_body_changes_and_redacts_enum_values() {
        let mut before = document(json!({
            "/reports": {
                "post": {
                    "requestBody": {"$ref": "#/components/requestBodies/Report"},
                    "responses": {"200": response()}
                }
            }
        }));
        before["components"] = json!({
            "requestBodies": {"Report": {
                "content": {
                    "application/json": {"schema": {"$ref": "#/components/schemas/%52eport"}},
                    "application/xml": {},
                    "TEXT/plain": {}
                }
            }},
            "schemas": {"Report": {
                "type": "object",
                "properties": {
                    "generated": {"allOf": [{"readOnly": true}]},
                    "id": {"type": "string", "readOnly": true},
                    "owner": {"type": "string"},
                    "filter": {
                        "type": "object",
                        "properties": {
                            "mode": {"type": "string", "enum": ["internal-only-value", "keep"]},
                            "region": {"type": "string"}
                        }
                    }
                }
            }}
        });
        let mut after = before.clone();
        after["openapi"] = "3.0.3".into();
        after["components"]["requestBodies"]["Report"]["required"] = true.into();
        let content = after["components"]["requestBodies"]["Report"]["content"]
            .as_object_mut()
            .unwrap();
        content.remove("application/xml");
        content.remove("TEXT/plain");
        content.insert("text/*".into(), json!({}));
        after["components"]["schemas"]["Report"]["required"] = json!(["generated", "id", "owner"]);
        let filter = &mut after["components"]["schemas"]["Report"]["properties"]["filter"];
        filter["required"] = json!(["region"]);
        filter["properties"]["mode"]["enum"] = json!(["keep"]);
        let (findings, _) = review(before, after);
        assert_eq!(findings.len(), 4);
        assert_eq!(
            messages(&findings, BODY_REQUIRED),
            ["POST /reports now requires a request body."]
        );
        assert_eq!(
            messages(&findings, MEDIA_REMOVED),
            ["POST /reports no longer accepts request media type \"application/xml\"."]
        );
        let props = messages(&findings, PROPERTY_REQUIRED);
        assert!(props[0].contains("\"owner\""));
        assert!(props[0].contains("\"region\""));
        assert!(!props[0].contains("\"id\""));
        assert!(!props[0].contains("\"generated\""));
        let enums = messages(&findings, ENUM_NARROWED);
        assert!(enums[0].contains("1 previously allowed enum value"));
        assert!(enums[0].contains("\"mode\""));
        assert!(!enums[0].contains("internal-only-value"));
    }

    #[test]
    fn unresolved_refs_suppress_affected_comparisons() {
        let before = document(json!({
            "/external": {"get": operation()},
            "/cyclic": {"get": operation()},
            "/reports": {"post": {
                "parameters": [
                    {"$ref": "https://example.invalid/unknown.json#/parameter"},
                    parameter("query", "known", false)
                ],
                "requestBody": {"$ref": "./missing.json#/body"},
                "responses": {
                    "200": response(),
                    "202": {"$ref": "./missing.json#/response"},
                    "204": response()
                }
            }}
        }));
        let after = document(json!({
            "/external": {"$ref": "https://example.invalid/unknown.json#/path"},
            "/cyclic": {"$ref": "#/paths/~1cyclic"},
            "/reports": {"post": {
                "parameters": [
                    parameter("query", "new", true),
                    parameter("query", "known", true)
                ],
                "requestBody": {"required": true, "content": {"application/json": {}}},
                "responses": {"200": response()}
            }}
        }));
        let (findings, _) = review(before, after);
        assert_eq!(findings.len(), 2);
        assert_eq!(
            messages(&findings, PARAMETER_REQUIRED),
            ["POST /reports now requires query parameter \"known\"."]
        );
        assert_eq!(
            messages(&findings, SUCCESS_REMOVED),
            ["POST /reports no longer documents HTTP 204 as a success response."]
        );
    }

    #[test]
    fn does_not_report_already_required_properties_or_widening_changes() {
        let make = |schema: Value, statuses: Value| {
            document(json!({
                "/reports": {"post": {
                    "requestBody": {"content": {"application/json": {"schema": schema}}},
                    "responses": statuses
                }}
            }))
        };
        let before = make(
            json!({
                "allOf": [{"type": "object", "required": ["owner"]}],
                "properties": {"mode": {"enum": ["public"]}}
            }),
            json!({"200": response(), "204": response()}),
        );
        for fallback in ["2XX", "default"] {
            let mut statuses = json!({"200": response()});
            statuses[fallback] = response();
            let after = make(
                json!({"required": ["owner"], "properties": {"mode": {"enum": ["public", "private"]}}}),
                statuses,
            );
            assert!(review(before.clone(), after).0.is_empty());
        }
    }

    #[test]
    fn does_not_resolve_schema_references_against_a_rebased_document() {
        let make = |values: Value| {
            let mut doc = document(json!({
                "/reports": {"post": {
                    "requestBody": {"content": {"application/json": {
                        "schema": {"$id": "https://example.invalid/rebased", "$ref": "#/components/schemas/Mode"}
                    }}},
                    "responses": {"200": response()}
                }}
            }));
            doc["components"] = json!({"schemas": {"Mode": {"type": "string", "enum": values}}});
            doc
        };
        assert!(
            review(make(json!(["one", "two"])), make(json!(["one"])))
                .0
                .is_empty()
        );
    }

    #[test]
    fn rejects_an_unsupported_artifact_without_echoing_payload_data() {
        let findings = scan(Path::new("example.openapi-review.json"), br#"{
            "version": 2, "before": {"example": "private-before"}, "after": {"example": "private-after"}
        }"#);
        let invalid = messages(&findings, INVALID);
        assert_eq!(invalid.len(), 1);
        assert!(!invalid[0].contains("private"));
    }

    #[test]
    fn requires_an_artifact_object_and_reports_a_present_null_consumer_list() {
        let before = document(json!({"/catalog":{"get":operation()}}));
        let after = document(json!({}));
        let path = Path::new("example.openapi-review.json");
        let tuple = serde_json::to_vec(&json!([1, before, after, null])).unwrap();
        let findings = scan(path, &tuple);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, INVALID);

        let artifact = serde_json::to_vec(&json!({
            "version": 1, "before": before, "after": after, "consumers": null
        }))
        .unwrap();
        let findings = scan(path, &artifact);
        assert_eq!(messages(&findings, OPERATION_REMOVED).len(), 1);
        assert_eq!(
            messages(&findings, "openapi.consumer.invalid_case").len(),
            1
        );
    }
}
