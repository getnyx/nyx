//! Checks documented responses used by saved OpenAPI consumer fixtures.

use super::{
    ConsumerVerdict, Document, MediaRange, Object, Operation, ReferenceKind, decode_pointer_token,
    media_types, operation_method, responses, schema_annotation, select_media,
    success_response_key,
};
use serde_json::Value;
use std::collections::BTreeSet;

const MAX_FIELDS: usize = 64;
const MAX_POINTER_BYTES: usize = 512;
const MAX_SCHEMA_DEPTH: usize = 16;
const MAX_SCHEMA_NODES: usize = 1024;

struct ResponseExpectation<'a> {
    status: u64,
    media_type: Option<MediaRange>,
    fields: Vec<FieldExpectation<'a>>,
}

struct FieldExpectation<'a> {
    pointer: &'a str,
    path: Vec<String>,
    type_name: &'a str,
    types: Types,
}

impl<'a> ResponseExpectation<'a> {
    fn parse(response: &'a Value) -> Option<Self> {
        let response = response.as_object()?;
        if !response
            .keys()
            .all(|key| matches!(key.as_str(), "status" | "media_type" | "fields"))
        {
            return None;
        }
        let status = response.get("status")?.as_u64()?;
        if !(200..=299).contains(&status) {
            return None;
        }
        let media_type = match response.get("media_type") {
            Some(value) => {
                let value = value.as_str()?;
                if value.len() > 255 {
                    return None;
                }
                let media = MediaRange::parse(value)?;
                if media.kind == "*" || media.subtype == "*" {
                    return None;
                }
                Some(media)
            }
            None => None,
        };
        let mut fields = Vec::new();
        if let Some(values) = response.get("fields") {
            let values = values.as_array()?;
            if values.len() > MAX_FIELDS || !values.is_empty() && media_type.is_none() {
                return None;
            }
            for value in values {
                fields.push(FieldExpectation::parse(value)?);
            }
        }
        Some(Self {
            status,
            media_type,
            fields,
        })
    }
}

impl<'a> FieldExpectation<'a> {
    fn parse(value: &'a Value) -> Option<Self> {
        let field = value.as_object()?;
        if field.len() != 2 {
            return None;
        }
        let pointer = field.get("pointer")?.as_str()?;
        if pointer.len() > MAX_POINTER_BYTES {
            return None;
        }
        let path = pointer
            .strip_prefix('/')?
            .split('/')
            .map(decode_pointer_token)
            .collect::<Option<Vec<_>>>()?;
        if path.len() > MAX_SCHEMA_DEPTH {
            return None;
        }
        let type_name = field.get("type")?.as_str()?;
        Some(Self {
            pointer,
            path,
            type_name,
            types: Types::named(type_name)?,
        })
    }
}

pub(super) fn has_valid_shape(response: &Value) -> bool {
    ResponseExpectation::parse(response).is_some()
}

pub(super) fn baseline(op: Operation<'_>, response: &Value) -> ConsumerVerdict {
    let Some(expected) = ResponseExpectation::parse(response) else {
        return ConsumerVerdict::InvalidFixture;
    };
    assess(op, &expected, true)
}

pub(super) fn compare(
    before: Operation<'_>,
    after: Operation<'_>,
    response: &Value,
) -> ConsumerVerdict {
    let Some(expected) = ResponseExpectation::parse(response) else {
        return ConsumerVerdict::InvalidFixture;
    };
    if !matches!(assess(before, &expected, true), ConsumerVerdict::Satisfied) {
        return ConsumerVerdict::Unknown;
    }
    assess(after, &expected, false)
}

fn assess(
    (document, _, path, operation): Operation<'_>,
    expected: &ResponseExpectation<'_>,
    baseline: bool,
) -> ConsumerVerdict {
    use ConsumerVerdict::{Incompatible, Satisfied, Unknown};

    let status = expected.status;
    if !expected.fields.is_empty()
        && (matches!(status, 204 | 205) || operation_method(path, operation) == Some("head"))
    {
        return Incompatible(format!(
            "cannot guarantee body fields in its HTTP {status} response under HTTP semantics."
        ));
    }
    let Some(responses) = responses(operation) else {
        return Unknown;
    };
    let response = match success_response_key(responses, &status.to_string()) {
        Some(key) => &responses[key],
        // A default response describes otherwise unlisted codes. It does not
        // establish that a particular success code is part of the baseline.
        None => match responses.get("default") {
            Some(_) if baseline => return Unknown,
            Some(response) => response,
            None => {
                return Incompatible(format!(
                    "does not document an HTTP {status} success response."
                ));
            }
        },
    };
    let Some(response) = document.resolve(response, ReferenceKind::Object) else {
        return Unknown;
    };
    let Some(media_type) = &expected.media_type else {
        return Satisfied;
    };
    let missing_media = || {
        Incompatible(format!(
            "does not document the expected media type for its HTTP {status} response."
        ))
    };
    let Some(content) = response.get("content") else {
        return missing_media();
    };
    let Some(content) = content.as_object().and_then(media_types) else {
        return Unknown;
    };
    if expected.fields.is_empty() {
        return if media_type.covered_by(&content) {
            Satisfied
        } else {
            missing_media()
        };
    }
    let media = match select_media(&content, media_type) {
        Some(Some(media)) => media,
        Some(None) => return missing_media(),
        None => return Unknown,
    };
    if !document.standard_schema
        || !(media_type.subtype == "json" || media_type.subtype.ends_with("+json"))
    {
        return Unknown;
    }

    let root = SchemaValue::from(media.get("schema"));
    let mut review = SchemaReview {
        document,
        remaining: MAX_SCHEMA_NODES,
        active: Vec::new(),
    };
    let mut unknown = false;
    for (index, field) in expected.fields.iter().enumerate() {
        let Some(verdict) = review.field(root, field) else {
            unknown = true;
            continue;
        };
        let message = match verdict {
            FieldVerdict::Satisfied => continue,
            _ if baseline => format!(
                "does not guarantee field {} in its HTTP {status} response.",
                index + 1
            ),
            FieldVerdict::Missing => format!(
                "no longer guarantees required field {:?} in its HTTP {status} response.",
                field.pointer
            ),
            FieldVerdict::WrongType => format!(
                "no longer guarantees type {} at field {:?} in its HTTP {status} response.",
                field.type_name, field.pointer
            ),
        };
        return Incompatible(message);
    }
    if unknown { Unknown } else { Satisfied }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Types(u8);

impl Types {
    const NONE: Self = Self(0);
    const NULL: Self = Self(1 << 0);
    const BOOLEAN: Self = Self(1 << 1);
    const INTEGER: Self = Self(1 << 2);
    const NUMBER: Self = Self(Self::INTEGER.0 | (1 << 3));
    const STRING: Self = Self(1 << 4);
    const ARRAY: Self = Self(1 << 5);
    const OBJECT: Self = Self(1 << 6);
    const ANY: Self = Self((1 << 7) - 1);

    fn named(name: &str) -> Option<Self> {
        Some(match name {
            "null" => Self::NULL,
            "boolean" => Self::BOOLEAN,
            "integer" => Self::INTEGER,
            "number" => Self::NUMBER,
            "string" => Self::STRING,
            "array" => Self::ARRAY,
            "object" => Self::OBJECT,
            _ => return None,
        })
    }

    fn literal(value: &Value) -> Option<Self> {
        Some(match value {
            Value::Null => Self::NULL,
            Value::Bool(_) => Self::BOOLEAN,
            Value::Number(value) if value.is_i64() || value.is_u64() => Self::INTEGER,
            Value::String(_) => Self::STRING,
            // A floating-point representation may lose the exact numeric value.
            // Object and array literals can constrain paths beyond required properties.
            _ => return None,
        })
    }

    fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    fn contains(self, other: Self) -> bool {
        self.intersect(other) == other
    }
}

#[derive(Clone, Copy)]
enum SchemaValue<'a> {
    Any,
    Impossible,
    Declared(&'a Value),
}

impl<'a> From<Option<&'a Value>> for SchemaValue<'a> {
    fn from(value: Option<&'a Value>) -> Self {
        value.map_or(Self::Any, Self::Declared)
    }
}

struct Shape<'a> {
    source: Option<&'a Object>,
    types: Types,
    required: BTreeSet<&'a str>,
    properties: Option<&'a Object>,
    additional: SchemaValue<'a>,
    write_only: bool,
}

impl<'a> Shape<'a> {
    fn unconstrained(types: Types) -> Self {
        Self {
            source: None,
            types,
            required: BTreeSet::new(),
            properties: None,
            additional: SchemaValue::Any,
            write_only: false,
        }
    }

    fn parse(document: &'a Document<'_>, value: SchemaValue<'a>) -> Option<Self> {
        let value = match value {
            SchemaValue::Any => return Some(Self::unconstrained(Types::ANY)),
            SchemaValue::Impossible => return Some(Self::unconstrained(Types::NONE)),
            SchemaValue::Declared(value) => value,
        };
        if document.is_31
            && let Some(allowed) = value.as_bool()
        {
            let types = if allowed { Types::ANY } else { Types::NONE };
            return Some(Self::unconstrained(types));
        }
        let schema = document.resolve(value, ReferenceKind::Schema)?;
        if !schema.keys().all(|key| {
            schema_annotation(key)
                || match key.as_str() {
                    "type"
                    | "required"
                    | "properties"
                    | "additionalProperties"
                    | "enum"
                    | "items"
                    | "format" => true,
                    "const" | "prefixItems" => document.is_31,
                    "nullable" => !document.is_31,
                    _ => false,
                }
        }) {
            return None;
        }
        let types = output_types(document.is_31, schema)?;
        let required = match schema.get("required") {
            Some(value) => value
                .as_array()?
                .iter()
                .map(Value::as_str)
                .collect::<Option<BTreeSet<_>>>()?,
            None => BTreeSet::new(),
        };
        let properties = match schema.get("properties") {
            Some(value) => Some(value.as_object()?),
            None => None,
        };
        let additional = match schema.get("additionalProperties") {
            Some(Value::Bool(true)) | None => SchemaValue::Any,
            Some(Value::Bool(false)) => SchemaValue::Impossible,
            Some(value) if value.is_object() => SchemaValue::Declared(value),
            Some(_) => return None,
        };
        let write_only = annotation_flag(schema, "writeOnly")?;
        let read_only = annotation_flag(schema, "readOnly")?;
        if write_only && read_only {
            return None;
        }
        Some(Self {
            source: Some(schema),
            types,
            required,
            properties,
            additional,
            write_only,
        })
    }

    fn property(&self, name: &str) -> (SchemaValue<'a>, bool) {
        match self.properties.and_then(|properties| properties.get(name)) {
            Some(value) => (SchemaValue::Declared(value), true),
            None => (self.additional, false),
        }
    }
}

fn annotation_flag(schema: &Object, key: &str) -> Option<bool> {
    schema.get(key).map_or(Some(false), Value::as_bool)
}

fn output_types(is_31: bool, schema: &Object) -> Option<Types> {
    let mut types = match schema.get("type") {
        None => Types::ANY,
        Some(Value::String(name)) if is_31 || name != "null" => Types::named(name)?,
        Some(Value::Array(names)) if is_31 && !names.is_empty() => {
            names.iter().try_fold(Types::NONE, |types, name| {
                Some(types.union(Types::named(name.as_str()?)?))
            })?
        }
        _ => return None,
    };
    if !is_31 && annotation_flag(schema, "nullable")? && schema.contains_key("type") {
        types = types.union(Types::NULL);
    }
    // These array keywords allow an empty array regardless of the item schemas.
    if schema
        .get("items")
        .is_some_and(|value| !value.is_object() && !(is_31 && value.is_boolean()))
        || schema
            .get("prefixItems")
            .is_some_and(|value| !value.is_array())
    {
        return None;
    }
    if let Some(format) = schema.get("format") {
        let formatted_type = match format.as_str()? {
            "int32" | "int64" => Types::INTEGER,
            "float" | "double" => Types::NUMBER,
            "uuid" | "date" | "date-time" | "password" => Types::STRING,
            _ => return None,
        };
        if types.without(Types::NULL) != formatted_type
            || schema.contains_key("enum")
            || schema.contains_key("const")
        {
            return None;
        }
    }
    let allowed = schema.get("enum");
    if let Some(allowed) = allowed {
        let values = allowed.as_array()?;
        if values.is_empty() {
            return None;
        }
        let literal_types = values.iter().try_fold(Types::NONE, |types, value| {
            Some(types.union(Types::literal(value)?))
        })?;
        types = types.intersect(literal_types);
    }
    if let Some(value) = schema.get("const") {
        let literal_type = Types::literal(value)?;
        if let Some(values) = allowed.and_then(Value::as_array)
            && !values.contains(value)
        {
            return Some(Types::NONE);
        }
        types = types.intersect(literal_type);
    }
    Some(types)
}

enum FieldVerdict {
    Satisfied,
    Missing,
    WrongType,
}

struct SchemaReview<'a, 'd> {
    document: &'a Document<'d>,
    remaining: usize,
    active: Vec<*const Object>,
}

impl<'a> SchemaReview<'a, '_> {
    fn field(
        &mut self,
        root: SchemaValue<'a>,
        expectation: &FieldExpectation<'_>,
    ) -> Option<FieldVerdict> {
        let mut shape = self.shape(root)?;
        for name in &expectation.path {
            let types = self.admitted_types(&shape)?;
            if types == Types::NONE {
                return None;
            }
            if types != Types::OBJECT {
                return Some(FieldVerdict::Missing);
            }
            if !shape.required.contains(name.as_str()) {
                return Some(FieldVerdict::Missing);
            }
            let (value, declared) = shape.property(name);
            shape = self.shape(value)?;
            if declared && shape.write_only {
                return (!self.document.is_31).then_some(FieldVerdict::Missing);
            }
        }
        let types = self.admitted_types(&shape)?;
        if types == Types::NONE {
            return None;
        }
        Some(if expectation.types.contains(types) {
            FieldVerdict::Satisfied
        } else {
            FieldVerdict::WrongType
        })
    }

    fn shape(&mut self, value: SchemaValue<'a>) -> Option<Shape<'a>> {
        self.remaining = self.remaining.checked_sub(1)?;
        Shape::parse(self.document, value)
    }

    fn admitted_types(&mut self, shape: &Shape<'a>) -> Option<Types> {
        if !shape.types.contains(Types::OBJECT) || shape.required.is_empty() {
            return Some(shape.types);
        }
        let source = std::ptr::from_ref(shape.source?);
        if self.active.len() == MAX_SCHEMA_DEPTH || self.active.contains(&source) {
            return None;
        }
        // Before using omission or a widened type as a counterexample, make
        // sure the surrounding object admits a response in this schema subset.
        self.active.push(source);
        let possible = self.object_possible(shape);
        self.active.pop();
        Some(if possible? {
            shape.types
        } else {
            shape.types.without(Types::OBJECT)
        })
    }

    fn object_possible(&mut self, shape: &Shape<'a>) -> Option<bool> {
        for name in &shape.required {
            let (value, declared) = shape.property(name);
            let property = self.shape(value)?;
            if declared && property.write_only {
                if self.document.is_31 {
                    return None;
                }
                continue;
            }
            if self.admitted_types(&property)? == Types::NONE {
                return Some(false);
            }
        }
        Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisory::openapi::Route;
    use serde_json::{json, value::to_raw_value};

    fn document(version: &str, responses: Value) -> Value {
        json!({
            "openapi": version,
            "info": { "title": "test", "version": "1" },
            "paths": { "/sample": { "get": { "responses": responses } } }
        })
    }

    fn expected(pointer: &str, kind: &str) -> Value {
        json!({
            "status": 200,
            "media_type": "application/json",
            "fields": [{ "pointer": pointer, "type": kind }]
        })
    }

    fn response(schema: Value) -> Value {
        json!({
            "description": "Success",
            "content": { "application/json": { "schema": schema } }
        })
    }

    fn field(schema: Value) -> Value {
        json!({ "type": "object", "required": ["id"], "properties": { "id": schema } })
    }

    fn operation<'a>(document: &'a Document<'a>, route: &'a Route<'a>) -> Operation<'a> {
        let path = route.item.unwrap().as_object().unwrap();
        let operation = path.get("get").or_else(|| path.get("head")).unwrap();
        (document, route, path, operation.as_object().unwrap())
    }

    fn assess_docs(
        before: Value,
        after: Value,
        expected: &Value,
    ) -> (ConsumerVerdict, ConsumerVerdict) {
        let before = to_raw_value(&before).unwrap();
        let after = to_raw_value(&after).unwrap();
        let before = Document::parse(&before).unwrap();
        let after = Document::parse(&after).unwrap();
        let before_routes = before.routes();
        let after_routes = after.routes();
        let before = operation(&before, before_routes["/sample"].as_ref().unwrap());
        let after = operation(&after, after_routes["/sample"].as_ref().unwrap());
        (baseline(before, expected), compare(before, after, expected))
    }

    fn assess_schemas(
        version: &str,
        before: Value,
        after: Value,
        expected: &Value,
    ) -> (ConsumerVerdict, ConsumerVerdict) {
        assess_docs(
            document(version, json!({ "200": response(before) })),
            document(version, json!({ "200": response(after) })),
            expected,
        )
    }

    #[test]
    fn follows_response_precedence_and_requires_a_documented_baseline_status() {
        let string = response(field(json!({ "type": "string" })));
        let number = response(field(json!({ "type": "number" })));
        let expected = expected("/id", "string");
        let before = document("3.1.0", json!({ "200": string, "2XX": number }));
        let after = document(
            "3.1.0",
            json!({ "200": number, "2XX": string, "default": string }),
        );
        let (baseline, comparison) = assess_docs(before.clone(), after, &expected);
        assert!(matches!(baseline, ConsumerVerdict::Satisfied));
        assert!(
            matches!(comparison, ConsumerVerdict::Incompatible(message) if message.contains("\"/id\""))
        );

        let after = document("3.1.0", json!({ "2XX": string, "default": number }));
        let (_, comparison) = assess_docs(before.clone(), after, &expected);
        assert!(matches!(comparison, ConsumerVerdict::Satisfied));

        let after = document("3.1.0", json!({ "default": string }));
        let (_, comparison) = assess_docs(before, after.clone(), &expected);
        assert!(matches!(comparison, ConsumerVerdict::Satisfied));
        let (baseline, comparison) = assess_docs(after.clone(), after, &expected);
        assert!(matches!(baseline, ConsumerVerdict::Unknown));
        assert!(matches!(comparison, ConsumerVerdict::Unknown));
    }

    #[test]
    fn selects_the_most_specific_case_insensitive_media_type() {
        let schema = field(json!({ "type": "string" }));
        let before = document("3.1.0", json!({ "200": response(schema.clone()) }));
        let after = document(
            "3.1.0",
            json!({ "200": { "content": {
                "*/*": { "schema": schema },
                "application/*": { "schema": schema },
                "Application/JSON": { "schema": field(json!({ "type": "number" })) }
            } } }),
        );
        let fixture = expected("/id", "string");
        let (_, result) = assess_docs(before.clone(), after, &fixture);
        assert!(matches!(result, ConsumerVerdict::Incompatible(_)));

        let after = document(
            "3.1.0",
            json!({ "200": { "content": { "application/*": { "schema": schema } } } }),
        );
        let (_, result) = assess_docs(before.clone(), after, &fixture);
        assert!(matches!(result, ConsumerVerdict::Satisfied));

        let after = document("3.1.0", json!({ "200": { "description": "No body" } }));
        let (_, result) = assess_docs(before, after, &fixture);
        assert!(
            matches!(result, ConsumerVerdict::Incompatible(message) if message.contains("media type"))
        );
    }

    #[test]
    fn no_content_responses_cannot_establish_a_baseline_body_field() {
        for (method, status) in [("head", "200"), ("get", "204"), ("get", "205")] {
            let mut before = document("3.1.0", json!({}));
            before["paths"]["/sample"] = json!({
                (method): { "responses": { (status): response(field(json!({ "type": "string" }))) } }
            });
            let mut after = before.clone();
            after["paths"]["/sample"][method]["responses"][status] =
                response(field(json!({ "type": "integer" })));
            let status = status.parse::<u64>().unwrap();
            let mut fixture = expected("/id", "string");
            fixture["status"] = json!(status);
            let (baseline, result) = assess_docs(before.clone(), after.clone(), &fixture);
            assert!(matches!(baseline, ConsumerVerdict::Incompatible(_)));
            assert!(matches!(result, ConsumerVerdict::Unknown));

            let fixture = json!({ "status": status });
            let (baseline, result) = assess_docs(before, after, &fixture);
            assert!(matches!(baseline, ConsumerVerdict::Satisfied));
            assert!(matches!(result, ConsumerVerdict::Satisfied));
        }
    }

    #[test]
    fn compares_required_nested_fields_and_decodes_pointer_tokens() {
        let old = json!({
            "type": "object",
            "required": ["a/b"],
            "properties": { "a/b": {
                "type": "object",
                "required": ["~id"],
                "properties": { "~id": { "type": "string" } }
            } }
        });
        let mut new = old.clone();
        new["properties"]["a/b"]["required"] = json!([]);
        new["properties"]["a/b"]["example"] = json!({ "~id": "secret-example" });
        let fixture = expected("/a~1b/~0id", "string");
        let (baseline, result) = assess_schemas("3.1.0", old.clone(), new.clone(), &fixture);
        assert!(matches!(baseline, ConsumerVerdict::Satisfied));
        assert!(matches!(result, ConsumerVerdict::Incompatible(message)
            if message.contains("/a~1b/~0id") && !message.contains("secret-example")));
        let (baseline, result) = assess_schemas("3.1.0", new, old, &fixture);
        assert!(
            matches!(baseline, ConsumerVerdict::Incompatible(message) if !message.contains("/a~1b/~0id"))
        );
        assert!(matches!(result, ConsumerVerdict::Unknown));
    }

    #[test]
    fn accounts_for_output_narrowing_nullability_and_direction() {
        let number = field(json!({ "type": "number" }));
        let integer = field(json!({ "type": "integer", "format": "int64" }));
        let (_, result) = assess_schemas(
            "3.1.0",
            number.clone(),
            integer.clone(),
            &expected("/id", "number"),
        );
        assert!(matches!(result, ConsumerVerdict::Satisfied));
        let (_, result) = assess_schemas("3.1.0", integer, number, &expected("/id", "integer"));
        assert!(matches!(result, ConsumerVerdict::Incompatible(_)));

        let fixture = expected("/id", "string");
        let old = field(json!({ "type": "string", "readOnly": true }));
        let nullable = field(json!({ "type": "string", "nullable": true }));
        let (baseline, result) = assess_schemas("3.0.3", old.clone(), nullable, &fixture);
        assert!(matches!(baseline, ConsumerVerdict::Satisfied));
        assert!(matches!(result, ConsumerVerdict::Incompatible(_)));

        let union = field(json!({ "type": ["string", "null"] }));
        let (_, result) = assess_schemas("3.1.0", old.clone(), union, &fixture);
        assert!(matches!(result, ConsumerVerdict::Incompatible(_)));
        let restricted = field(json!({ "type": "string", "nullable": true, "enum": ["one"] }));
        let (_, result) = assess_schemas("3.0.3", old.clone(), restricted, &fixture);
        assert!(matches!(result, ConsumerVerdict::Satisfied));

        let write_only = field(json!({ "type": "string", "writeOnly": true }));
        let (_, result) = assess_schemas("3.0.3", old.clone(), write_only.clone(), &fixture);
        assert!(matches!(result, ConsumerVerdict::Incompatible(_)));
        let (_, result) = assess_schemas("3.1.0", old, write_only, &fixture);
        assert!(matches!(result, ConsumerVerdict::Unknown));
    }

    #[test]
    fn resolves_local_response_and_schema_references_and_skips_ambiguous_schemas() {
        let fixture = expected("/id", "string");
        let mut before = document(
            "3.1.0",
            json!({ "200": { "$ref": "#/components/responses/Success" } }),
        );
        before["components"] = json!({
            "responses": {
                "Success": response(json!({ "$ref": "#/components/schemas/Result" }))
            },
            "schemas": { "Result": field(json!({ "type": "string" })) }
        });
        let mut after = before.clone();
        after["components"]["schemas"]["Result"] = field(json!({ "type": "integer" }));
        let (baseline, result) = assess_docs(before.clone(), after, &fixture);
        assert!(matches!(baseline, ConsumerVerdict::Satisfied));
        assert!(matches!(result, ConsumerVerdict::Incompatible(_)));

        for uncertain in [
            json!({ "allOf": [field(json!({ "type": "integer" }))] }),
            json!({ "type": "object", "required": ["blocked"], "properties": { "blocked": false } }),
            field(json!({ "$ref": "#/components/schemas/Result" })),
            field(json!({ "$ref": "https://example.test/field.json" })),
        ] {
            let mut after = before.clone();
            after["components"]["schemas"]["Result"] = uncertain;
            let (_, result) = assess_docs(before.clone(), after, &fixture);
            assert!(matches!(result, ConsumerVerdict::Unknown));
        }
        let mut after = before.clone();
        after["jsonSchemaDialect"] = "https://example.test/dialect".into();
        let (_, result) = assess_docs(before, after, &fixture);
        assert!(matches!(result, ConsumerVerdict::Unknown));
    }

    #[test]
    fn rejects_malformed_response_expectations() {
        for invalid in [
            json!({}),
            json!({ "status": "200" }),
            json!({ "status": 404 }),
            json!({ "status": 200, "media_type": "application/*" }),
            json!({ "status": 200, "fields": [{ "pointer": "/id", "type": "string" }] }),
            expected("/invalid~2escape", "string"),
            expected("/", "int64"),
            expected("", "object"),
        ] {
            assert!(!has_valid_shape(&invalid));
        }
        assert!(has_valid_shape(&json!({ "status": 204 })));
        assert!(has_valid_shape(&expected("/", "array")));
    }
}
