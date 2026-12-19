use super::consumer_schema::{Validation, evaluate};
use super::{
    ConsumerVerdict, Document, EffectiveParameters, MediaRange, Object, Operation, Parameter,
    ParameterKey, ReferenceKind, Route, media_types, operation_method, request_body, select_media,
    supports_request_body,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

struct Request<'a> {
    parameters: BTreeMap<ParameterKey, &'a Value>,
    body: Option<Body<'a>>,
}

struct Body<'a> {
    media: MediaRange,
    value: &'a Value,
}

impl Body<'_> {
    fn is_json(&self) -> bool {
        (self.media.kind == "application" && self.media.subtype == "json")
            || self
                .media
                .subtype
                .strip_suffix("+json")
                .is_some_and(|prefix| !prefix.is_empty())
    }
}

impl<'a> Request<'a> {
    fn parse(value: &'a Value, route: Option<&Route<'_>>) -> Option<Self> {
        let value = value.as_object()?;
        if value.keys().any(|key| {
            !matches!(
                key.as_str(),
                "path" | "query" | "header" | "cookie" | "body"
            )
        }) {
            return None;
        }
        let mut parameters = BTreeMap::new();
        for location in ["path", "query", "header", "cookie"] {
            let Some(entries) = value.get(location) else {
                continue;
            };
            for (name, value) in entries.as_object()? {
                if name.is_empty() || value.is_array() || value.is_object() {
                    return None;
                }
                let key = match location {
                    "path" => {
                        let Some(route) = route else { continue };
                        ParameterKey::Path(route.parameters.iter().position(|part| *part == name)?)
                    }
                    "header" => ParameterKey::Named(location, name.to_ascii_lowercase()),
                    _ => ParameterKey::Named(location, name.clone()),
                };
                if parameters.insert(key, value).is_some() {
                    return None;
                }
            }
        }
        let body = match value.get("body") {
            None => None,
            Some(body) => {
                let body = body.as_object()?;
                if body.len() != 2 {
                    return None;
                }
                let media = MediaRange::parse(body.get("media_type")?.as_str()?)?;
                if media.kind == "*" || media.subtype == "*" {
                    return None;
                }
                Some(Body {
                    media,
                    value: body.get("value")?,
                })
            }
        };
        Some(Self { parameters, body })
    }
}

pub(super) fn has_valid_shape(request: &Value) -> bool {
    Request::parse(request, None).is_some()
}

pub(super) fn concrete_path(operation: Operation<'_>, request: &Value) -> Option<String> {
    let route = operation.1;
    if route.path.contains('%') {
        return None;
    }
    let request = Request::parse(request, Some(route))?;
    let parameters = EffectiveParameters::parse(operation);
    let mut rest = route.path;
    let mut path = String::new();
    for slot in 0..route.parameters.len() {
        let key = ParameterKey::Path(slot);
        let parameter = parameters.get(&key)??;
        let value = request.parameters.get(&key)?;
        let text = value.as_str()?;
        // Keep only unreserved values with a single unambiguous wire spelling.
        if serialization(parameter, value)?.style != "simple"
            || text.is_empty()
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_~-".contains(&byte))
        {
            return None;
        }
        let (literal, template) = rest.split_once('{')?;
        let (_, suffix) = template.split_once('}')?;
        path.push_str(literal);
        path.push_str(text);
        rest = suffix;
    }
    path.push_str(rest);
    Some(path)
}

pub(super) fn baseline(operation: Operation<'_>, request: &Value) -> ConsumerVerdict {
    let Some(request) = Request::parse(request, Some(operation.1)) else {
        return ConsumerVerdict::InvalidFixture;
    };
    evaluate_request(operation, &request, None)
}

pub(super) fn compare(
    before: Operation<'_>,
    after: Operation<'_>,
    request: &Value,
) -> ConsumerVerdict {
    let Some(request) = Request::parse(request, Some(before.1)) else {
        return ConsumerVerdict::InvalidFixture;
    };
    if !matches!(
        evaluate_request(before, &request, None),
        ConsumerVerdict::Satisfied
    ) {
        return ConsumerVerdict::Unknown;
    }
    evaluate_request(after, &request, Some(before))
}

fn evaluate_request(
    operation: Operation<'_>,
    request: &Request<'_>,
    before: Option<Operation<'_>>,
) -> ConsumerVerdict {
    let parameters = evaluate_parameters(operation, request, before);
    let body = evaluate_body(operation, request.body.as_ref(), before);
    match (parameters, body) {
        (verdict @ ConsumerVerdict::Incompatible(_), _)
        | (_, verdict @ ConsumerVerdict::Incompatible(_)) => verdict,
        (ConsumerVerdict::Satisfied, ConsumerVerdict::Satisfied) => ConsumerVerdict::Satisfied,
        _ => ConsumerVerdict::Unknown,
    }
}

fn evaluate_parameters(
    operation: Operation<'_>,
    request: &Request<'_>,
    before: Option<Operation<'_>>,
) -> ConsumerVerdict {
    let (document, route, _, _) = operation;
    let parameters = EffectiveParameters::parse(operation);
    let previous = before.map(|before| (before.0, EffectiveParameters::parse(before)));
    let mut unknown = !parameters.operation.complete || !parameters.inherited.complete;
    let mut path_names = BTreeSet::new();
    for (slot, name) in route.parameters.iter().enumerate() {
        if !path_names.insert(name)
            || !matches!(parameters.get(&ParameterKey::Path(slot)), Some(Some(_)))
        {
            unknown = true;
        }
    }
    let keys = parameters
        .operation
        .known
        .keys()
        .chain(parameters.inherited.known.keys())
        .collect::<BTreeSet<_>>();
    for key in keys {
        let parameter = match parameters.get(key) {
            Some(Some(parameter)) => parameter,
            Some(None) => continue,
            None => {
                unknown = true;
                continue;
            }
        };
        let subject = || format!("{} parameter {:?}", parameter.location, parameter.name);
        let Some(value) = request.parameters.get(key) else {
            if parameter.required {
                return ConsumerVerdict::Incompatible(format!(
                    "requires {} that the fixture omits.",
                    subject(),
                ));
            }
            continue;
        };
        let Some(wire) = serialization(parameter, value) else {
            unknown = true;
            continue;
        };
        let old = if let Some((old_document, previous)) = &previous {
            match previous.get(key) {
                Some(Some(old)) if serialization(old, value) == Some(wire) => {
                    Some((*old_document, old))
                }
                _ => {
                    unknown = true;
                    continue;
                }
            }
        } else {
            None
        };
        let Some(schema) = parameter.object.get("schema") else {
            unknown = true;
            continue;
        };
        match evaluate(document, schema, value) {
            Validation::Accepted => {}
            Validation::Rejected(reason) => {
                if let Some((old_document, old)) = old
                    && !old
                        .object
                        .get("schema")
                        .and_then(|schema| scalar_decoding(old_document, schema))
                        .is_some_and(|family| scalar_decoding(document, schema) == Some(family))
                {
                    unknown = true;
                    continue;
                }
                return ConsumerVerdict::Incompatible(format!(
                    "rejects the fixture's {} ({reason}).",
                    subject(),
                ));
            }
            Validation::Unknown => unknown = true,
        }
    }
    if unknown {
        ConsumerVerdict::Unknown
    } else {
        ConsumerVerdict::Satisfied
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScalarFamily {
    String,
    Number,
    Boolean,
}

#[derive(PartialEq, Eq)]
struct ScalarDecoding {
    family: Option<ScalarFamily>,
    nullable: bool,
}

fn scalar_decoding(document: &Document<'_>, schema: &Value) -> Option<ScalarDecoding> {
    let schema = document.resolve(schema, ReferenceKind::Schema)?;
    let declared = schema.get("type")?;
    // A textual parameter can decode to a different JSON value when its type changes.
    let types = match declared {
        Value::String(_) => std::slice::from_ref(declared),
        Value::Array(types) if document.is_31 && !types.is_empty() => types,
        _ => return None,
    };
    let mut nullable =
        !document.is_31 && schema.get("nullable").and_then(Value::as_bool) == Some(true);
    let mut family = None;
    for kind in types {
        let next = match kind.as_str()? {
            "string" => ScalarFamily::String,
            "number" | "integer" => ScalarFamily::Number,
            "boolean" => ScalarFamily::Boolean,
            "null" if document.is_31 => {
                nullable = true;
                continue;
            }
            _ => return None,
        };
        if family.is_some_and(|previous| previous != next) {
            return None;
        }
        family = Some(next);
    }
    Some(ScalarDecoding { family, nullable })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Serialization<'a> {
    style: &'a str,
    matrix_name: Option<&'a str>,
    allow_reserved: bool,
}

fn serialization<'a>(parameter: &Parameter<'a>, value: &Value) -> Option<Serialization<'a>> {
    let encoding = parameter.schema_encoding()?;
    let style = encoding.style;
    if style != parameter.default_style()
        && !(parameter.location == "path" && matches!(style, "label" | "matrix"))
    {
        return None;
    }
    if parameter.location == "query" && encoding.allow_empty_value && value.as_str() == Some("") {
        // A zero-length value can be interpreted as an omitted query parameter.
        return None;
    }
    // For scalar values, the supported styles serialize identically with either explode setting.
    Some(Serialization {
        style,
        matrix_name: (style == "matrix").then_some(parameter.name),
        allow_reserved: parameter.location == "query" && encoding.allow_reserved,
    })
}

fn selected_media<'a>(content: &'a Object, media: &MediaRange) -> Option<Option<&'a Object>> {
    select_media(&media_types(content)?, media)
}

fn evaluate_body(
    (document, _, path, operation): Operation<'_>,
    fixture: Option<&Body<'_>>,
    before: Option<Operation<'_>>,
) -> ConsumerVerdict {
    if !operation_method(path, operation)
        .is_some_and(|method| supports_request_body(document, method))
    {
        return if fixture.is_some() {
            ConsumerVerdict::Unknown
        } else {
            ConsumerVerdict::Satisfied
        };
    }
    if fixture.is_some_and(|body| !body.is_json()) {
        return ConsumerVerdict::Unknown;
    }
    let body = match operation.get("requestBody") {
        Some(value) => match request_body(document, value) {
            Some(body) => Some(body),
            None => return ConsumerVerdict::Unknown,
        },
        None => None,
    };
    let Some(fixture) = fixture else {
        return if body.is_some_and(|body| body.required) {
            ConsumerVerdict::Incompatible("requires a request body that the fixture omits.".into())
        } else {
            ConsumerVerdict::Satisfied
        };
    };
    let Some(body) = body else {
        return ConsumerVerdict::Incompatible(
            "does not declare a request body for the fixture.".into(),
        );
    };
    let media = match selected_media(body.content, &fixture.media) {
        Some(Some(media)) => media,
        Some(None) => {
            return ConsumerVerdict::Incompatible(
                "does not accept the fixture's request body media type.".into(),
            );
        }
        None => return ConsumerVerdict::Unknown,
    };
    if media.contains_key("$ref") {
        return ConsumerVerdict::Unknown;
    }
    if let Some((old_document, _, _, old_operation)) = before {
        let old_media = old_operation
            .get("requestBody")
            .and_then(|body| request_body(old_document, body))
            .and_then(|body| selected_media(body.content, &fixture.media))
            .flatten();
        if old_media.is_none_or(|old| old.get("encoding") != media.get("encoding")) {
            return ConsumerVerdict::Unknown;
        }
    }
    let Some(schema) = media.get("schema") else {
        return ConsumerVerdict::Satisfied;
    };
    match evaluate(document, schema, fixture.value) {
        Validation::Accepted => ConsumerVerdict::Satisfied,
        Validation::Rejected(reason) => ConsumerVerdict::Incompatible(format!(
            "rejects the fixture's request body ({reason}).",
        )),
        Validation::Unknown => ConsumerVerdict::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, value::to_raw_value};

    fn document(path: &str, operation: Value) -> Value {
        json!({
            "openapi": "3.1.0",
            "paths": {(path): {"post": operation}}
        })
    }

    fn operation<'a>(
        document: &'a Document<'a>,
        route: &'a Route<'a>,
        method: &str,
    ) -> Operation<'a> {
        let item = route.item.unwrap().as_object().unwrap();
        (document, route, item, item[method].as_object().unwrap())
    }

    fn verdicts(before: Value, after: Value, request: Value) -> (ConsumerVerdict, ConsumerVerdict) {
        verdicts_for("post", before, after, request)
    }

    fn verdicts_for(
        method: &str,
        before: Value,
        after: Value,
        request: Value,
    ) -> (ConsumerVerdict, ConsumerVerdict) {
        let before_raw = to_raw_value(&before).unwrap();
        let after_raw = to_raw_value(&after).unwrap();
        let before = Document::parse(&before_raw).unwrap();
        let after = Document::parse(&after_raw).unwrap();
        let old_routes = before.routes();
        let new_routes = after.routes();
        let old_route = old_routes.values().next().unwrap().as_ref().unwrap();
        let new_route = new_routes.values().next().unwrap().as_ref().unwrap();
        let old = operation(&before, old_route, method);
        let new = operation(&after, new_route, method);
        (baseline(old, &request), compare(old, new, &request))
    }

    #[test]
    fn tracks_path_slots_across_renames_and_normalizes_header_names() {
        let before = document(
            "/orders/{id}/{line}",
            json!({"parameters": [
                {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                {"name": "line", "in": "path", "required": true, "schema": {"type": "string"}},
                {"name": "x-client", "in": "header", "schema": {"type": "string"}}
            ]}),
        );
        let mut after = document(
            "/orders/{line}/{id}",
            json!({"parameters": [
                {"name": "line", "in": "path", "required": true, "schema": {"type": "integer"}},
                {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
                {"name": "X-Client", "in": "header", "required": true, "style": "simple",
                    "schema": {"type": "string"}}
            ]}),
        );
        let fixture = json!({
            "path": {"id": 4, "line": "private-value"}, "header": {"X-CLIENT": "private-client"}
        });
        assert!(matches!(
            verdicts(before.clone(), after.clone(), fixture.clone()),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Satisfied)
        ));
        after["paths"]["/orders/{line}/{id}"]["post"]["parameters"][1]["schema"]["enum"] =
            json!(["other"]);
        assert!(matches!(
            verdicts(before, after, fixture),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Incompatible(reason))
                if reason.contains("path parameter \"id\"") && !reason.contains("private-value")
        ));
    }

    #[test]
    fn honors_the_most_specific_matching_media_range() {
        let before = document(
            "/orders",
            json!({"requestBody": {"content": {
                "*/*": {"schema": {"type": "string"}},
                "application/*": {"schema": {"type": "null"}}
            }}}),
        );
        let after = document(
            "/orders",
            json!({"requestBody": {"content": {
                "application/*": {"schema": {"type": "null"}},
                "Application/Json": {"schema": {"type": "string"}}
            }}}),
        );
        let fixture = json!({"body": {"media_type": "application/JSON", "value": null}});
        assert!(matches!(
            verdicts(before, after, fixture),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Incompatible(reason))
                if reason.contains("request body")
        ));
        assert!(!has_valid_shape(
            &json!({"body": {"media_type": "application/JSON"}})
        ));
        assert!(!has_valid_shape(
            &json!({"body": {"media_type": "application/*", "value": null}})
        ));
    }

    #[test]
    fn evaluates_body_schemas_only_for_json_representations() {
        let make = |media: &str, minimum| {
            document(
                "/orders",
                json!({"requestBody": {"content": {(media): {
                    "schema": {"type": "object", "properties": {
                        "count": {"type": "integer", "minimum": minimum}
                    }}
                }}}}),
            )
        };
        for (media, json_media) in [
            ("application/json", true),
            ("application/vnd.orders+json", true),
            ("application/x-www-form-urlencoded", false),
        ] {
            let fixture = json!({"body": {"media_type": media, "value": {"count": 1}}});
            let result = verdicts(make(media, 1), make(media, 2), fixture);
            if json_media {
                assert!(matches!(
                    result,
                    (ConsumerVerdict::Satisfied, ConsumerVerdict::Incompatible(_))
                ));
            } else {
                assert!(matches!(
                    result,
                    (ConsumerVerdict::Unknown, ConsumerVerdict::Unknown)
                ));
            }
        }
    }

    #[test]
    fn ignores_request_body_requirements_for_openapi_30_get_operations() {
        let before = json!({"openapi": "3.0.3", "paths": {"/orders": {"get": {}}}});
        let mut after = before.clone();
        after["paths"]["/orders"]["get"]["requestBody"] = json!({
            "required": true,
            "content": {"application/json": {"schema": {"type": "object"}}}
        });
        assert!(matches!(
            verdicts_for("get", before, after, json!({})),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Satisfied)
        ));
    }

    #[test]
    fn recognizes_required_inputs_only_for_a_known_baseline() {
        let before = document("/orders", json!({}));
        let after = document(
            "/orders",
            json!({"parameters": [
                {"name": "market", "in": "cookie", "required": true, "schema": {"type": "string"}}
            ]}),
        );
        assert!(matches!(
            verdicts(before.clone(), after.clone(), json!({})),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Incompatible(reason))
                if reason.contains("cookie parameter \"market\"")
        ));
        let unresolved = document(
            "/orders",
            json!({"parameters": [{"$ref": "./external.json#/market"}]}),
        );
        assert!(matches!(
            verdicts(unresolved, after.clone(), json!({})),
            (ConsumerVerdict::Unknown, ConsumerVerdict::Unknown)
        ));
        assert!(matches!(
            verdicts(after.clone(), after, json!({})),
            (ConsumerVerdict::Incompatible(_), ConsumerVerdict::Unknown)
        ));
    }

    #[test]
    fn keeps_comparisons_with_changed_or_unknown_serialization_inconclusive() {
        let before = document(
            "/orders/{id}",
            json!({"parameters": [
                {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}
            ]}),
        );
        let after = document(
            "/orders/{id}",
            json!({"parameters": [
                {"name": "id", "in": "path", "required": true, "style": "matrix",
                    "schema": {"type": "integer", "minimum": 6}}
            ]}),
        );
        assert!(matches!(
            verdicts(before.clone(), after, json!({"path": {"id": 4}})),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Unknown)
        ));
        let mut after = before.clone();
        after["paths"]["/orders/{id}"]["post"]["parameters"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name": "page", "in": "query", "schema": {"type": "integer", "minimum": 2}
            }));
        assert!(matches!(
            verdicts(
                before,
                after,
                json!({"path": {"id": 4}, "query": {"page": 1}})
            ),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Unknown)
        ));
    }

    #[test]
    fn checks_parameter_rejections_under_the_same_scalar_decoding() {
        let make = |schema: Value| {
            document(
                "/orders",
                json!({"parameters": [{"name": "limit", "in": "query", "schema": schema}]}),
            )
        };
        for (old, new, value) in [
            ("integer", "string", json!(80)),
            ("string", "integer", json!("80")),
        ] {
            assert!(matches!(
                verdicts(
                    make(json!({"type": old})),
                    make(json!({"type": new})),
                    json!({"query": {"limit": value}}),
                ),
                (ConsumerVerdict::Satisfied, ConsumerVerdict::Unknown)
            ));
        }
        assert!(matches!(
            verdicts(
                make(json!({"type": "number"})),
                make(json!({"type": "integer", "maximum": 79})),
                json!({"query": {"limit": 80}}),
            ),
            (ConsumerVerdict::Satisfied, ConsumerVerdict::Incompatible(_))
        ));
    }

    #[test]
    fn rejects_malformed_normalized_request_shapes() {
        for request in [
            json!({"query": {"field": [1, 2]}}),
            json!({"header": {"id": 1, "ID": 2}}),
            json!({"headers": {"x-client": "client"}}),
            json!({"path": null}),
        ] {
            assert!(!has_valid_shape(&request));
        }
        assert!(has_valid_shape(
            &json!({"query": {"count": 4, "name": "client"}})
        ));
    }
}
