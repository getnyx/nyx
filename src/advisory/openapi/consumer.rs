//! Apply explicitly named consumer cases to the same operations as the OpenAPI diff.

use super::{
    Confidence, ConsumerVerdict, Diag, Document, JsonLocations, METHODS, Operation, RawValue,
    ReferenceKind, Route, consumer_request, consumer_response, diagnostic, operation, path_shape,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

const INVALID_CASE: &str = "openapi.consumer.invalid_case";
const OPERATION_REMOVED: &str = "openapi.consumer.operation_removed";
const REQUEST_INCOMPATIBLE: &str = "openapi.consumer.request_incompatible";
const RESPONSE_INCOMPATIBLE: &str = "openapi.consumer.response_incompatible";

type Contract<'a> = (&'a Document<'a>, &'a BTreeMap<String, Option<Route<'a>>>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    consumer: String,
    case: String,
    path: String,
    method: String,
    request: Option<Value>,
    response: Option<Value>,
}

impl Case {
    fn valid(&self) -> bool {
        [self.consumer.as_str(), self.case.as_str()]
            .into_iter()
            .all(|id| {
                !id.is_empty()
                    && id.len() <= 96
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
            })
            && (self.request.is_some() || self.response.is_some())
    }

    fn identity(&self) -> (&str, &str) {
        (&self.consumer, &self.case)
    }
}

enum Lookup<'a> {
    Present(Operation<'a>),
    Absent,
    Unknown,
}

fn lookup<'a>((document, routes): Contract<'a>, shape: &str, method: &str) -> Lookup<'a> {
    let Some(route) = routes.get(shape) else {
        return Lookup::Absent;
    };
    let Some(route) = route else {
        return Lookup::Unknown;
    };
    let Some(path) = route
        .item
        .and_then(|item| document.resolve(item, ReferenceKind::Path))
    else {
        return Lookup::Unknown;
    };
    let Some(raw) = path.get(method) else {
        return Lookup::Absent;
    };
    match operation(raw) {
        Some(operation) => Lookup::Present((document, route, path, operation)),
        None => Lookup::Unknown,
    }
}

fn segments_overlap(left: &str, right: &str) -> bool {
    let edges = |segment: &str| -> Option<(usize, usize)> {
        Some((segment.find('{')?, segment.rfind('}')? + 1))
    };
    let matches_literal = |template: &str, literal: &str, (prefix, suffix)| {
        literal.len() >= prefix + template.len() - suffix
            && literal.starts_with(&template[..prefix])
            && literal.ends_with(&template[suffix..])
    };
    match (edges(left), edges(right)) {
        (None, None) => left == right,
        (Some(edges), None) => matches_literal(left, right, edges),
        (None, Some(edges)) => matches_literal(right, left, edges),
        (Some((lp, ls)), Some((rp, rs))) => {
            (left[..lp].starts_with(&right[..rp]) || right[..rp].starts_with(&left[..lp]))
                && (left[ls..].ends_with(&right[rs..]) || right[rs..].ends_with(&left[ls..]))
        }
    }
}

fn routes_overlap(left: &str, right: &str) -> bool {
    let left = left.split('/');
    let right = right.split('/');
    left.clone().count() == right.clone().count()
        && left.zip(right).all(|(l, r)| segments_overlap(l, r))
}

fn competing_route(
    before: Contract<'_>,
    after: Contract<'_>,
    shape: &str,
    method: &str,
    missing: bool,
    concrete_path: Option<&str>,
) -> bool {
    // An alternative route can handle a former request. A newly introduced concrete
    // route can also take priority over an existing template. Fixtures name the
    // documented operation and leave any ambiguous HTTP route selection unresolved.
    (missing || shape.contains('{'))
        && after.1.keys().any(|alternative| {
            let requested = concrete_path
                .filter(|_| !alternative.contains('%'))
                .unwrap_or(shape);
            alternative != shape
                && routes_overlap(requested, alternative)
                && !matches!(lookup(after, alternative, method), Lookup::Absent)
                && (missing || !matches!(lookup(before, alternative, method), Lookup::Present(_)))
        })
}

pub(super) fn scan(
    path: &Path,
    locations: &JsonLocations<'_>,
    raw: &RawValue,
    before: Contract<'_>,
    after: Contract<'_>,
) -> Vec<Diag> {
    let invalid = |source: &RawValue, detail| {
        let (line, col) = locations.position(source.get());
        diagnostic(path, line, col, INVALID_CASE, Confidence::High, detail)
    };
    let Ok(rows) = serde_json::from_str::<Vec<&RawValue>>(raw.get()) else {
        return vec![invalid(raw, "Expected an array of OpenAPI consumer cases.")];
    };
    let cases: Vec<_> = rows
        .into_iter()
        .map(|row| {
            (
                row,
                row.get()
                    .starts_with('{')
                    .then(|| {
                        serde_json::from_str::<Case>(row.get())
                            .ok()
                            .filter(Case::valid)
                    })
                    .flatten(),
            )
        })
        .collect();
    let mut case_counts = BTreeMap::new();
    for (_, case) in &cases {
        if let Some(case) = case {
            *case_counts.entry(case.identity()).or_insert(0) += 1;
        }
    }

    let mut findings = Vec::new();
    for (row, case) in &cases {
        let Some(case) = case else {
            findings.push(invalid(row, "An OpenAPI consumer case needs a consumer, case identifier, path, method, and at least one request or response expectation."));
            continue;
        };
        if case_counts[&case.identity()] != 1 {
            findings.push(invalid(
                row,
                "The consumer and case identifier must form a unique pair.",
            ));
            continue;
        }
        if case
            .request
            .as_ref()
            .is_some_and(|request| !consumer_request::has_valid_shape(request))
            || case
                .response
                .as_ref()
                .is_some_and(|response| !consumer_response::has_valid_shape(response))
        {
            findings.push(invalid(
                row,
                "The consumer case has an invalid request or response expectation.",
            ));
            continue;
        }
        let (Some((shape, placeholders)), Some(&method)) = (
            path_shape(&case.path),
            METHODS
                .iter()
                .find(|method| case.method.eq_ignore_ascii_case(method)),
        ) else {
            findings.push(invalid(
                row,
                "The consumer case needs an OpenAPI path template and HTTP method.",
            ));
            continue;
        };
        let old = match lookup(before, &shape, method) {
            Lookup::Present(old) if old.1.path == case.path => old,
            Lookup::Unknown => continue,
            _ => {
                findings.push(invalid(row, "The consumer case does not name a documented baseline operation using its exact path template."));
                continue;
            }
        };

        let proposed = lookup(after, &shape, method);
        let concrete_path = if placeholders.is_empty() {
            None
        } else {
            case.request
                .as_ref()
                .and_then(|request| consumer_request::concrete_path(old, request))
        };
        let alternate = competing_route(
            before,
            after,
            &shape,
            method,
            matches!(proposed, Lookup::Absent),
            concrete_path.as_deref(),
        );
        let request = case.request.as_ref().map(|request| match proposed {
            Lookup::Present(new) if !alternate => consumer_request::compare(old, new, request),
            _ => consumer_request::baseline(old, request),
        });
        let response = case.response.as_ref().map(|response| match proposed {
            Lookup::Present(new) if !alternate => consumer_response::compare(old, new, response),
            _ => consumer_response::baseline(old, response),
        });
        if [request.as_ref(), response.as_ref()]
            .into_iter()
            .flatten()
            .any(|result| matches!(result, ConsumerVerdict::InvalidFixture))
        {
            findings.push(invalid(
                row,
                "The consumer case has an invalid request or response expectation.",
            ));
            continue;
        }
        if alternate || matches!(proposed, Lookup::Unknown) {
            continue;
        }

        let (line, col) = locations.position(row.get());
        let finding = |id, detail: String| {
            let mut finding = diagnostic(
                path,
                line,
                col,
                id,
                Confidence::High,
                format!(
                    "{} {} {detail}",
                    method.to_ascii_uppercase(),
                    old.1.path.escape_debug()
                ),
            );
            finding
                .labels
                .push(("Consumer".into(), case.consumer.clone()));
            finding.labels.push(("Case".into(), case.case.clone()));
            finding
        };
        if matches!(proposed, Lookup::Absent) {
            let known = [&request, &response]
                .iter()
                .any(|result| matches!(result, Some(ConsumerVerdict::Satisfied)));
            let mismatch = [&request, &response]
                .iter()
                .any(|result| matches!(result, Some(ConsumerVerdict::Incompatible(_))));
            if known && !mismatch {
                findings.push(finding(
                    OPERATION_REMOVED,
                    "was removed after satisfying this consumer case in the baseline.".into(),
                ));
            }
            continue;
        }
        let counterpart_mismatch = case
            .request
            .as_ref()
            .zip(case.response.as_ref())
            .is_some_and(|(input, output)| {
                (matches!(request, Some(ConsumerVerdict::Incompatible(_)))
                    && matches!(
                        consumer_response::baseline(old, output),
                        ConsumerVerdict::Incompatible(_)
                    ))
                    || (matches!(response, Some(ConsumerVerdict::Incompatible(_)))
                        && matches!(
                            consumer_request::baseline(old, input),
                            ConsumerVerdict::Incompatible(_)
                        ))
            });
        if counterpart_mismatch {
            continue;
        }
        for (id, result) in [
            (REQUEST_INCOMPATIBLE, request),
            (RESPONSE_INCOMPATIBLE, response),
        ] {
            if let Some(ConsumerVerdict::Incompatible(detail)) = result {
                findings.push(finding(id, detail));
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn review(before: Value, after: Value, cases: Value) -> Vec<Diag> {
        let artifact = json!({
            "version": 1,
            "before": {"openapi": "3.1.0", "paths": before},
            "after": {"openapi": "3.1.0", "paths": after},
            "consumers": cases,
        });
        super::super::scan(
            Path::new("service.openapi-review.json"),
            &serde_json::to_vec_pretty(&artifact).unwrap(),
        )
        .into_iter()
        .filter(|finding| finding.id.starts_with("openapi.consumer."))
        .collect()
    }

    fn status_case(path: &str) -> Value {
        json!({"consumer":"dashboard", "case":"read", "path":path, "method":"GET", "response":{"status":200}})
    }

    fn path_item() -> Value {
        json!({"get":{"responses":{"200":{"description":"success"}}}})
    }

    #[test]
    fn exact_operation_removal_requires_a_baseline_consumer_promise() {
        let before = json!({"/products": path_item()});
        let valid = status_case("/products");
        let mut unproven = valid.clone();
        unproven["case"] = json!("other-status");
        unproven["response"]["status"] = json!(202);
        let found = review(before, json!({}), json!([valid, unproven]));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, OPERATION_REMOVED);
        assert!(found[0].line > 1);
        assert_eq!(found[0].labels[0].1, "dashboard");
        assert_eq!(found[0].labels[1].1, "read");
    }

    #[test]
    fn possible_alternative_routes_leave_consumer_routing_unresolved() {
        let before = json!({"/products/{id}": path_item()});
        let fallback = json!({"/products/current": path_item()});
        assert!(
            review(
                before.clone(),
                fallback.clone(),
                json!([status_case("/products/{id}")])
            )
            .is_empty()
        );

        let mut redirect = fallback;
        redirect["/products/{key}"] =
            json!({"get":{"responses":{"202":{"description":"pending"}}}});
        assert!(
            review(
                before.clone(),
                redirect,
                json!([status_case("/products/{id}")])
            )
            .is_empty()
        );

        let nonoverlapping = json!({"/products/current/siblings": path_item()});
        assert_eq!(
            review(
                before,
                nonoverlapping,
                json!([status_case("/products/{id}")])
            )[0]
            .id,
            OPERATION_REMOVED
        );
        assert!(routes_overlap(
            "/files/prefix{}suffix",
            "/files/prefix-x-suffix"
        ));
        assert!(!routes_overlap(
            "/files/prefix{}suffix",
            "/files/other-suffix"
        ));
    }

    #[test]
    fn known_simple_path_values_exclude_unrelated_concrete_routes() {
        let endpoint = |maximum| {
            json!({"get":{
                "parameters":[
                    {"name":"id","in":"path","required":true,"schema":{"type":"string"}},
                    {"name":"limit","in":"query","schema":{"type":"integer","maximum":maximum}}
                ],
                "responses":{"200":{"description":"success"}}
            }})
        };
        let before = json!({"/products/{id}":endpoint(100)});
        let after = json!({
            "/products/{id}":endpoint(50),
            "/products/current":path_item()
        });
        let case = |id: &str| {
            json!({
                "consumer":"dashboard", "case":id, "path":"/products/{id}", "method":"GET",
                "request":{"path":{"id":id},"query":{"limit":80}}
            })
        };
        let findings = review(before, after, json!([case("other"), case("current")]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, REQUEST_INCOMPATIBLE);
        assert_eq!(findings[0].labels[1].1, "other");
    }

    #[test]
    fn malformed_cases_are_local_and_duplicate_identities_are_ambiguous() {
        let before = json!({"/products": path_item()});
        let mut wrong_route = status_case("/products/other");
        wrong_route["case"] = json!("other-route");
        let mut valid = status_case("/products");
        valid["case"] = json!("valid");
        let findings = review(
            before,
            json!({}),
            json!([
                "private payload",
                status_case("/products"),
                status_case("/products"),
                wrong_route,
                ["dashboard", "tuple", "/products", "GET", null, {"status":200}],
                valid
            ]),
        );
        let ids: Vec<_> = findings.iter().map(|finding| finding.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                INVALID_CASE,
                INVALID_CASE,
                INVALID_CASE,
                INVALID_CASE,
                INVALID_CASE,
                OPERATION_REMOVED
            ]
        );
        assert!(
            !serde_json::to_string(&findings)
                .unwrap()
                .contains("private payload")
        );
    }
}
