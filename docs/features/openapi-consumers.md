# Check OpenAPI changes against consumers

Add cases from downstream client tests or recorded traffic to a version 1
review of OpenAPI 3.0 or 3.1 contracts. Nyx reads the saved contracts and
fixtures locally and reports which consumer and case a proposed change affects.

## Describe a consumer case

Name the consumer and case with a unique pair of identifiers. Each identifier
can use letters, digits, periods, underscores, hyphens, and slashes. Supply
the HTTP method and exact path template from the published OpenAPI document.
A case includes a `request`, a `response` expectation, or both.

Save your cases as a JSON array, such as `consumers.json`.

```json
[
  {
    "consumer": "partner-export",
    "case": "catalog-summary",
    "method": "GET",
    "path": "/catalog/{id}",
    "request": {
      "path": {"id": "sample-item"},
      "query": {"limit": 80}
    },
    "response": {
      "status": 200,
      "media_type": "application/json",
      "fields": [{"pointer": "/summary/total", "type": "integer"}]
    }
  }
]
```

For a request, provide snapshots of the scalar `path`, `query`, `header`, and
`cookie` values the consumer supplies. Use decoded JSON values such as `80`
for an integer. Use the placeholder names from the published path template.
To test a request body, add `body` under `request` with a concrete JSON
`media_type` and the decoded JSON under `value`. Omit unused groups and omit
`body` for a request with no body.

For a response, provide the successful `status` the consumer expects. You
can also specify a concrete `media_type`. For JSON media, specify `fields`
the consumer requires using JSON Pointers to object properties and JSON Schema type names. For
example, `/summary/total` means the consumer expects both properties to be
present and the nested value to have the given type. A response field is
checked only where the published contract establishes that guarantee.
[OpenAPI specification](https://spec.openapis.org/oas/v3.1.2.html) · [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901)

Use representative values with credentials and private data removed. Fixture
values stay in the bundle so Nyx can evaluate the contracts. Findings identify
the operation, consumer, and case without printing captured request values.

## Bundle and scan

Combine the cases with the published OpenAPI document and the proposed one.

```sh
jq -n --slurpfile before published.json --slurpfile after proposed.json \
  --slurpfile consumers consumers.json \
  '{version: 1, before: $before[0], after: $after[0], consumers: $consumers[0]}' \
  > service.openapi-review.json
nyx scan service.openapi-review.json --apis --no-verify --all
```

For the example case, Nyx reports a request incompatibility if the proposed
maximum for `limit` drops below 80, or a response incompatibility if the
proposed contract allows a string where it previously guaranteed an integer.
Cases with unresolved references, uncertain serialization or routing, or
unsupported schema semantics can leave compatibility undetermined. The
general before-and-after checks still run for operations outside the fixtures.
