//! Evaluates the supported schema assertions against one decoded request value.

use super::{Document, Object, schema_annotation};
use serde_json::{Number, Value};
use std::cmp::Ordering;
use std::collections::BTreeSet;

const MAX_DEPTH: usize = 48;
const MAX_WORK: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Validation {
    Accepted,
    Rejected(&'static str),
    Unknown,
}

use Validation::{Accepted, Rejected, Unknown};

impl Validation {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Rejected(reason), _) | (_, Rejected(reason)) => Rejected(reason),
            (Unknown, _) | (_, Unknown) => Unknown,
            _ => Accepted,
        }
    }

    fn rejected(self) -> bool {
        matches!(self, Rejected(_))
    }
}

pub(super) fn evaluate(document: &Document<'_>, schema: &Value, instance: &Value) -> Validation {
    if !document.standard_schema {
        return Unknown;
    }
    Checker {
        document,
        work: MAX_WORK,
        active: Vec::new(),
    }
    .check(schema, instance, 0)
}

struct Checker<'a, 'b> {
    document: &'a Document<'b>,
    work: usize,
    active: Vec<(*const Value, *const Value)>,
}

impl<'a> Checker<'a, '_> {
    fn spend(&mut self, work: usize) -> bool {
        let enough = work <= self.work;
        self.work = self.work.saturating_sub(work);
        enough
    }

    fn check(&mut self, schema: &Value, instance: &Value, depth: usize) -> Validation {
        if depth >= MAX_DEPTH || !self.spend(1) {
            return Unknown;
        }
        let object = match schema {
            Value::Object(object) => object,
            Value::Bool(true) if self.document.is_31 => return Accepted,
            Value::Bool(false) if self.document.is_31 => {
                return Rejected("the schema accepts no values");
            }
            _ => return Unknown,
        };
        let pair = (std::ptr::from_ref(schema), std::ptr::from_ref(instance));
        if self.active.contains(&pair) {
            return Unknown;
        }
        self.active.push(pair);
        let result = self.check_object(object, instance, depth);
        self.active.pop();
        result
    }

    fn reference(&mut self, reference: &Value) -> Option<&'a Value> {
        let reference = reference.as_str()?;
        if reference.len() > 4096 || !self.spend(reference.len() / 16 + 1) {
            return None;
        }
        self.document.pointer(reference, true)
    }

    fn check_object(&mut self, schema: &Object, instance: &Value, depth: usize) -> Validation {
        let next = depth + 1;
        let is_31 = self.document.is_31;
        if schema.contains_key("$id") || schema.contains_key("$schema") {
            return Unknown;
        }
        let from_reference = if let Some(reference) = schema.get("$ref") {
            // Resolve 3.0 Reference Objects in isolation. A 3.1 $ref is an applicator.
            let Some(target) = self.reference(reference) else {
                return Unknown;
            };
            let result = self.check(target, instance, next);
            if !is_31 || result == Unknown {
                return result;
            }
            result
        } else {
            Accepted
        };

        if !self.check_shape(schema, is_31) {
            return Unknown;
        }
        let mut result = from_reference.and(check_type(schema, instance, is_31));
        if result.rejected() {
            return result;
        }
        if let Some(expected) = schema.get("const") {
            result = result.and(self.membership(instance, std::slice::from_ref(expected), next));
        }
        if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
            result = result.and(self.membership(instance, allowed, next));
        }
        if result.rejected() {
            return result;
        }
        result = result.and(match instance {
            Value::Number(number) => check_number(schema, number, is_31),
            Value::String(value) => self.check_string(schema, value),
            Value::Object(values) => self.check_properties(schema, values, next),
            Value::Array(values) => self.check_items(schema, values, next),
            _ => Accepted,
        });
        if result.rejected() {
            return result;
        }
        result.and(self.check_composition(schema, instance, next))
    }

    fn check_shape(&mut self, schema: &Object, is_31: bool) -> bool {
        if !self.spend(schema.len()) {
            return false;
        }
        schema.iter().all(|(key, value)| match key.as_str() {
            "type" => known_types(value, is_31),
            "enum" => value.as_array().is_some_and(|list| !list.is_empty()),
            "const" => is_31,
            "minimum" | "maximum" => decimal(value).is_some(),
            "exclusiveMinimum" | "exclusiveMaximum" if is_31 => decimal(value).is_some(),
            "exclusiveMinimum" => value
                .as_bool()
                .is_some_and(|exclusive| !exclusive || schema.contains_key("minimum")),
            "exclusiveMaximum" => value
                .as_bool()
                .is_some_and(|exclusive| !exclusive || schema.contains_key("maximum")),
            "multipleOf" => decimal(value).is_some_and(|number| number.coefficient > 0),
            "minLength" | "maxLength" | "minProperties" | "maxProperties" | "minItems"
            | "maxItems" => nonnegative_integer(value),
            "required" => self.property_names(value),
            "properties" => value.as_object().is_some_and(|properties| {
                self.spend(properties.len())
                    && properties.values().all(|value| schema_value(value, is_31))
            }),
            "additionalProperties" => schema_value(value, true),
            "items" | "not" => schema_value(value, is_31),
            "allOf" | "anyOf" | "oneOf" => self.schema_list(value, is_31),
            "prefixItems" => is_31 && self.schema_list(value, true),
            "if" | "then" | "else" | "propertyNames" => is_31 && schema_value(value, true),
            "uniqueItems" | "readOnly" | "writeOnly" => value.is_boolean(),
            "nullable" => !is_31 && value.is_boolean(),
            "$ref" => value.is_string(),
            "$defs" => is_31 && value.is_object(),
            // Schema keywords outside the supported subset can affect the outcome.
            other => schema_annotation(other),
        }) && (is_31
            || schema.get("type").and_then(Value::as_str) != Some("array")
            || schema.contains_key("items"))
    }

    fn schema_list(&mut self, value: &Value, is_31: bool) -> bool {
        value.as_array().is_some_and(|list| {
            !list.is_empty()
                && self.spend(list.len())
                && list.iter().all(|value| schema_value(value, is_31))
        })
    }

    fn property_names(&mut self, value: &Value) -> bool {
        let Some(names) = value.as_array() else {
            return false;
        };
        if !self.spend(names.len()) {
            return false;
        }
        let mut distinct = BTreeSet::new();
        names.iter().all(|name| {
            name.as_str()
                .is_some_and(|name| self.spend(name.len() / 16 + 1) && distinct.insert(name))
        })
    }

    fn check_string(&mut self, schema: &Object, value: &str) -> Validation {
        if !schema.contains_key("minLength") && !schema.contains_key("maxLength") {
            return Accepted;
        }
        if !self.spend(value.len() / 16 + 1) {
            return Unknown;
        }
        check_count(
            schema,
            "minLength",
            "maxLength",
            value.chars().count(),
            "a string length is outside the allowed bounds",
        )
    }

    fn check_properties(&mut self, schema: &Object, values: &Object, depth: usize) -> Validation {
        let mut result = check_count(
            schema,
            "minProperties",
            "maxProperties",
            values.len(),
            "an object has a disallowed number of properties",
        );
        if result.rejected() {
            return result;
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for name in required.iter().filter_map(Value::as_str) {
                if !values.contains_key(name) {
                    let access = properties
                        .and_then(|properties| properties.get(name))
                        .map_or(Access::Input, |property| {
                            self.property_access(property, depth)
                        });
                    result = result.and(match access {
                        Access::Input => Rejected("an input property is required"),
                        Access::ReadOnly if !self.document.is_31 => Accepted,
                        Access::ReadOnly | Access::Unknown => Unknown,
                    });
                    if result.rejected() {
                        return result;
                    }
                }
            }
        }
        let names = schema.get("propertyNames");
        let additional = schema.get("additionalProperties");
        if names.is_none() && properties.is_none() && additional.is_none() {
            return result;
        }
        if !self.spend(values.len()) {
            return Unknown;
        }
        for (name, value) in values {
            if !self.spend(name.len() / 16 + 1) {
                return Unknown;
            }
            if let Some(names) = names {
                result = result.and(self.check(names, &Value::String(name.clone()), depth));
            }
            let checked = if let Some(property) =
                properties.and_then(|properties| properties.get(name))
            {
                self.check_input_property(property, value, depth)
            } else {
                match additional {
                    Some(Value::Bool(false)) => Rejected("an additional property is disallowed"),
                    Some(Value::Bool(true)) | None => Accepted,
                    Some(property) => self.check_input_property(property, value, depth),
                }
            };
            result = result.and(checked);
            if result.rejected() {
                return result;
            }
        }
        result
    }

    fn check_input_property(&mut self, schema: &Value, value: &Value, depth: usize) -> Validation {
        match self.property_access(schema, depth) {
            Access::Input => self.check(schema, value, depth),
            Access::ReadOnly | Access::Unknown => Unknown,
        }
    }

    fn property_access(&mut self, schema: &Value, depth: usize) -> Access {
        // The standalone JSON Schema dialect assigns no request-specific semantics
        // to readOnly. In OAS 3.1, honoring it is left to extended validation.
        if self.document.is_31
            && self
                .document
                .value
                .get("jsonSchemaDialect")
                .and_then(Value::as_str)
                == Some("https://json-schema.org/draft/2020-12/schema")
        {
            return Access::Input;
        }
        if depth >= MAX_DEPTH || !self.spend(1) {
            return Access::Unknown;
        }
        let Some(schema) = schema.as_object() else {
            return if schema_value(schema, self.document.is_31) {
                Access::Input
            } else {
                Access::Unknown
            };
        };
        if ["$id", "$schema", "$dynamicRef", "$recursiveRef"]
            .iter()
            .any(|key| schema.contains_key(*key))
        {
            return Access::Unknown;
        }
        if let Some(reference) = schema.get("$ref") {
            let Some(target) = self.reference(reference) else {
                return Access::Unknown;
            };
            let access = self.property_access(target, depth + 1);
            if !self.document.is_31 || access != Access::Input {
                return access;
            }
        }
        match schema.get("readOnly").map(Value::as_bool) {
            Some(Some(true)) => return Access::ReadOnly,
            Some(None) => return Access::Unknown,
            _ => {}
        }
        for keyword in ["allOf", "anyOf", "oneOf"] {
            if let Some(branches) = schema.get(keyword) {
                let Some(branches) = branches.as_array() else {
                    return Access::Unknown;
                };
                if !self.spend(branches.len())
                    || branches
                        .iter()
                        .any(|branch| self.property_access(branch, depth + 1) != Access::Input)
                {
                    return Access::Unknown;
                }
            }
        }
        for keyword in ["if", "then", "else"] {
            if schema
                .get(keyword)
                .is_some_and(|branch| self.property_access(branch, depth + 1) != Access::Input)
            {
                return Access::Unknown;
            }
        }
        if schema.contains_key("dependentSchemas") {
            return Access::Unknown;
        }
        Access::Input
    }

    fn check_items(&mut self, schema: &Object, values: &[Value], depth: usize) -> Validation {
        let mut result = check_count(
            schema,
            "minItems",
            "maxItems",
            values.len(),
            "an array length is outside the allowed bounds",
        );
        if result.rejected() {
            return result;
        }
        let prefix = schema.get("prefixItems").and_then(Value::as_array);
        let items = schema.get("items");
        if prefix.is_some() || items.is_some() {
            if !self.spend(values.len()) {
                return Unknown;
            }
            for (index, instance) in values.iter().enumerate() {
                if let Some(item) = prefix.and_then(|prefix| prefix.get(index)).or(items) {
                    result = result.and(self.check(item, instance, depth));
                    if result.rejected() {
                        return result;
                    }
                }
            }
        }
        if schema.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            for (index, value) in values.iter().enumerate() {
                for previous in &values[..index] {
                    match self.equal(value, previous, depth) {
                        Some(true) => return Rejected("an array contains duplicate items"),
                        Some(false) => {}
                        None => return Unknown,
                    }
                }
            }
        }
        result
    }

    fn check_composition(&mut self, schema: &Object, instance: &Value, depth: usize) -> Validation {
        let mut result = Accepted;
        if let Some(branches) = schema.get("allOf").and_then(Value::as_array) {
            for branch in branches {
                result = result.and(self.check(branch, instance, depth));
                if result.rejected() {
                    return result;
                }
            }
        }
        for (keyword, exclusive) in [("anyOf", false), ("oneOf", true)] {
            if let Some(branches) = schema.get(keyword).and_then(Value::as_array) {
                result = result.and(self.check_alternatives(branches, instance, exclusive, depth));
                if result.rejected() {
                    return result;
                }
            }
        }
        if let Some(negative) = schema.get("not") {
            result = result.and(match self.check(negative, instance, depth) {
                Accepted => Rejected("the value matches a disallowed schema"),
                Rejected(_) => Accepted,
                Unknown => Unknown,
            });
        }
        if let Some(condition) = schema.get("if") {
            if schema.contains_key("then") || schema.contains_key("else") {
                let branch = match self.check(condition, instance, depth) {
                    Accepted => schema.get("then"),
                    Rejected(_) => schema.get("else"),
                    Unknown => return result.and(Unknown),
                };
                if let Some(branch) = branch {
                    result = result.and(self.check(branch, instance, depth));
                }
            }
        }
        result
    }

    fn check_alternatives(
        &mut self,
        branches: &[Value],
        instance: &Value,
        exclusive: bool,
        depth: usize,
    ) -> Validation {
        let mut accepted = false;
        let mut unknown = false;
        for branch in branches {
            match self.check(branch, instance, depth) {
                Accepted if !exclusive => return Accepted,
                Accepted if accepted => {
                    return Rejected("the value matches multiple exclusive schema alternatives");
                }
                Accepted => accepted = true,
                Rejected(_) => {}
                Unknown => unknown = true,
            }
        }
        if unknown {
            Unknown
        } else if accepted {
            Accepted
        } else {
            Rejected("the value matches no allowed schema alternative")
        }
    }

    fn membership(&mut self, instance: &Value, allowed: &[Value], depth: usize) -> Validation {
        let mut unknown = false;
        for value in allowed {
            match self.equal(instance, value, depth) {
                Some(true) => return Accepted,
                Some(false) => {}
                None if self.work == 0 => return Unknown,
                None => unknown = true,
            }
        }
        if unknown {
            Unknown
        } else {
            Rejected("the value is outside the allowed set")
        }
    }

    fn equal(&mut self, left: &Value, right: &Value, depth: usize) -> Option<bool> {
        if depth >= MAX_DEPTH || !self.spend(1) {
            return None;
        }
        match (left, right) {
            (Value::Number(left), Value::Number(right)) => Some(
                Decimal::from_number(left)?.cmp(Decimal::from_number(right)?) == Ordering::Equal,
            ),
            (Value::Array(left), Value::Array(right)) if left.len() == right.len() => {
                for (left, right) in left.iter().zip(right) {
                    if !self.equal(left, right, depth + 1)? {
                        return Some(false);
                    }
                }
                Some(true)
            }
            (Value::Object(left), Value::Object(right)) if left.len() == right.len() => {
                for (name, left) in left {
                    if !self.spend(name.len() / 16 + 1) {
                        return None;
                    }
                    let Some(right) = right.get(name) else {
                        return Some(false);
                    };
                    if !self.equal(left, right, depth + 1)? {
                        return Some(false);
                    }
                }
                Some(true)
            }
            (Value::String(left), Value::String(right)) => self.equal_strings(left, right),
            (Value::Bool(left), Value::Bool(right)) => Some(left == right),
            (Value::Null, Value::Null) => Some(true),
            _ => Some(false),
        }
    }

    fn equal_strings(&mut self, left: &str, right: &str) -> Option<bool> {
        if left.len() != right.len() {
            return Some(false);
        }
        self.spend(left.len() / 16 + 1).then(|| left == right)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Access {
    Input,
    ReadOnly,
    Unknown,
}

fn schema_value(value: &Value, boolean_schema: bool) -> bool {
    value.is_object() || boolean_schema && value.is_boolean()
}

fn known_types(value: &Value, is_31: bool) -> bool {
    let known = |value: &Value| match value.as_str() {
        Some("object" | "array" | "boolean" | "string" | "number" | "integer") => true,
        Some("null") => is_31,
        _ => false,
    };
    if let Some(types) = value.as_array() {
        let mut distinct = BTreeSet::new();
        is_31
            && (1..=7).contains(&types.len())
            && types
                .iter()
                .all(|kind| known(kind) && distinct.insert(kind.as_str()))
    } else {
        known(value)
    }
}

fn check_type(schema: &Object, instance: &Value, is_31: bool) -> Validation {
    let Some(kind) = schema.get("type") else {
        return Accepted;
    };
    if !is_31 && instance.is_null() && schema.get("nullable").and_then(Value::as_bool) == Some(true)
    {
        return Accepted;
    }
    let matches = |kind: &str| match kind {
        "integer" => match instance.as_number() {
            Some(number) if number.is_i64() || number.is_u64() => Some(true),
            Some(number) => {
                let number = Decimal::from_number(number)?;
                let integral = number.exponent >= 0;
                // The 3.0 integer syntax excludes exponent and fractional parts. A
                // decoded float may also come from an integer outside serde's range.
                if integral && !is_31 {
                    None
                } else {
                    Some(integral)
                }
            }
            None => Some(false),
        },
        "number" => Some(instance.is_number()),
        "string" => Some(instance.is_string()),
        "object" => Some(instance.is_object()),
        "array" => Some(instance.is_array()),
        "boolean" => Some(instance.is_boolean()),
        "null" => Some(instance.is_null()),
        _ => None,
    };
    let mut unknown = false;
    let types = kind
        .as_array()
        .map_or(std::slice::from_ref(kind), Vec::as_slice);
    for kind in types.iter().filter_map(Value::as_str) {
        match matches(kind) {
            Some(true) => return Accepted,
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown {
        Unknown
    } else {
        Rejected("the value has a disallowed JSON type")
    }
}

fn check_number(schema: &Object, value: &Number, is_31: bool) -> Validation {
    let Some(value) = Decimal::from_number(value) else {
        return Unknown;
    };
    for (bound, exclusive, disallowed) in [
        ("minimum", "exclusiveMinimum", Ordering::Less),
        ("maximum", "exclusiveMaximum", Ordering::Greater),
    ] {
        if let Some(bound) = schema.get(bound).and_then(decimal) {
            let order = value.cmp(bound);
            if order == disallowed
                || (!is_31
                    && order == Ordering::Equal
                    && schema.get(exclusive).and_then(Value::as_bool) == Some(true))
            {
                return Rejected("a number is outside the allowed bounds");
            }
        }
        if is_31 {
            if let Some(bound) = schema.get(exclusive).and_then(decimal) {
                let order = value.cmp(bound);
                if order == disallowed || order == Ordering::Equal {
                    return Rejected("a number is outside the allowed bounds");
                }
            }
        }
    }
    if schema
        .get("multipleOf")
        .and_then(decimal)
        .is_some_and(|divisor| !value.multiple_of(divisor))
    {
        return Rejected("a number is outside the allowed multiples");
    }
    Accepted
}

fn check_count(
    schema: &Object,
    minimum: &str,
    maximum: &str,
    count: usize,
    reason: &'static str,
) -> Validation {
    let count = Decimal::new(count as i128, 0);
    if schema
        .get(minimum)
        .and_then(decimal)
        .is_some_and(|bound| count.cmp(bound) == Ordering::Less)
        || schema
            .get(maximum)
            .and_then(decimal)
            .is_some_and(|bound| count.cmp(bound) == Ordering::Greater)
    {
        Rejected(reason)
    } else {
        Accepted
    }
}

fn nonnegative_integer(value: &Value) -> bool {
    decimal(value).is_some_and(|number| number.coefficient >= 0 && number.exponent >= 0)
}

fn decimal(value: &Value) -> Option<Decimal> {
    Decimal::from_number(value.as_number()?)
}

/// Normalized decimal representation of a decoded serde_json number. Work with
/// its JSON representation so decimal multiples and mixed integer/float bounds
/// do not accrue additional rounding error during validation.
#[derive(Clone, Copy)]
struct Decimal {
    coefficient: i128,
    exponent: i32,
}

impl Decimal {
    fn new(mut coefficient: i128, mut exponent: i32) -> Self {
        if coefficient == 0 {
            exponent = 0;
        } else {
            while coefficient % 10 == 0 {
                coefficient /= 10;
                exponent += 1;
            }
        }
        Self {
            coefficient,
            exponent,
        }
    }

    fn from_number(number: &Number) -> Option<Self> {
        if let Some(number) = number.as_i64() {
            return Some(Self::new(i128::from(number), 0));
        }
        if let Some(number) = number.as_u64() {
            return Some(Self::new(i128::from(number), 0));
        }
        let rendered = number.to_string();
        if rendered.len() > 40 {
            return None;
        }
        let (mantissa, exponent) = match rendered.split_once(['e', 'E']) {
            Some((mantissa, exponent)) => (mantissa, exponent.parse::<i32>().ok()?),
            None => (rendered.as_str(), 0),
        };
        if !(-400..=400).contains(&exponent) {
            return None;
        }
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let sign = if whole.starts_with('-') { -1 } else { 1 };
        let whole = whole.trim_start_matches('-');
        if whole.len() + fraction.len() > 20 {
            return None;
        }
        let coefficient =
            whole
                .bytes()
                .chain(fraction.bytes())
                .try_fold(0i128, |coefficient, digit| {
                    coefficient
                        .checked_mul(10)?
                        .checked_add(i128::from(digit.checked_sub(b'0')?))
                })?;
        Some(Self::new(
            sign * coefficient,
            exponent - i32::try_from(fraction.len()).ok()?,
        ))
    }

    fn cmp(self, other: Self) -> Ordering {
        let sign = self.coefficient.signum();
        let other_sign = other.coefficient.signum();
        if sign != other_sign || sign == 0 {
            return sign.cmp(&other_sign);
        }
        let left = self.coefficient.unsigned_abs();
        let right = other.coefficient.unsigned_abs();
        let magnitude = left.ilog10() as i32 + self.exponent;
        let other_magnitude = right.ilog10() as i32 + other.exponent;
        let order = magnitude.cmp(&other_magnitude).then_with(|| {
            let exponent = self.exponent.min(other.exponent);
            let left = left * 10u128.pow((self.exponent - exponent) as u32);
            let right = right * 10u128.pow((other.exponent - exponent) as u32);
            left.cmp(&right)
        });
        if sign < 0 { order.reverse() } else { order }
    }

    fn multiple_of(self, divisor: Self) -> bool {
        if self.coefficient == 0 {
            return true;
        }
        if self.exponent < divisor.exponent {
            // A normalized coefficient has no factor of ten to cancel a negative
            // exponent difference before division.
            return false;
        }
        let divisor_coefficient = divisor.coefficient.unsigned_abs();
        let mut remainder = self.coefficient.unsigned_abs() % divisor_coefficient;
        for _ in divisor.exponent..self.exponent {
            if remainder == 0 {
                break;
            }
            remainder = remainder * 10 % divisor_coefficient;
        }
        remainder == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, value::RawValue};

    fn document(version: &str) -> Box<RawValue> {
        RawValue::from_string(json!({"openapi":version,"paths":{}}).to_string()).unwrap()
    }

    #[test]
    fn evaluates_supported_assertions_for_actual_values() {
        let raw = document("3.1.0");
        let document = Document::parse(&raw).unwrap();
        let cases = [
            (json!({"type":["integer","null"]}), json!(1.0), Accepted),
            (json!({"type":["integer","null"]}), Value::Null, Accepted),
            (
                json!({"type":["integer","null"]}),
                json!(false),
                Rejected("the value has a disallowed JSON type"),
            ),
            (json!({"enum":[{"age":15}]}), json!({"age":15.0}), Accepted),
            (
                json!({"const":[{"enabled":true}]}),
                json!([{"enabled":false}]),
                Rejected("the value is outside the allowed set"),
            ),
            (
                json!({"multipleOf":0.1,"minimum":-0.3}),
                json!(-0.3),
                Accepted,
            ),
            (
                json!({"multipleOf":0.2}),
                json!(0.3),
                Rejected("a number is outside the allowed multiples"),
            ),
            (
                json!({"exclusiveMaximum":9007199254740993u64}),
                json!(9007199254740992u64),
                Accepted,
            ),
            (
                json!({"exclusiveMinimum":-0.3}),
                json!(-0.3),
                Rejected("a number is outside the allowed bounds"),
            ),
            (json!({"minLength":2}), json!("😀é"), Accepted),
            (
                json!({"maxLength":1}),
                json!("😀é"),
                Rejected("a string length is outside the allowed bounds"),
            ),
            (json!({"minLength":2}), json!(false), Accepted),
            (
                json!({"type":"object","properties":{"id":{"type":"integer"}},"required":["id"],"additionalProperties":false}),
                json!({"id":1}),
                Accepted,
            ),
            (
                json!({"required":["id"]}),
                json!({}),
                Rejected("an input property is required"),
            ),
            (
                json!({"properties":{"id":true},"additionalProperties":false}),
                json!({"private-name":1}),
                Rejected("an additional property is disallowed"),
            ),
            (
                json!({"prefixItems":[{"type":"boolean"}],"items":{"type":"integer"}}),
                json!([true, 1]),
                Accepted,
            ),
            (
                json!({"prefixItems":[{"type":"boolean"}],"items":false}),
                json!([true, 1]),
                Rejected("the schema accepts no values"),
            ),
            (
                json!({"uniqueItems":true}),
                json!([{"x":1},{"x":1.0}]),
                Rejected("an array contains duplicate items"),
            ),
        ];
        for (schema, instance, expected) in cases {
            assert_eq!(
                evaluate(&document, &schema, &instance),
                expected,
                "{schema} on {instance}"
            );
        }
    }

    #[test]
    fn honors_three_zero_nullable_and_read_only_requests() {
        let raw = document("3.0.3");
        let document = Document::parse(&raw).unwrap();
        assert_eq!(
            evaluate(
                &document,
                &json!({"type":"string","nullable":true}),
                &Value::Null
            ),
            Accepted
        );
        assert_eq!(
            evaluate(
                &document,
                &json!({"type":"string","nullable":true,"enum":["active"]}),
                &Value::Null
            ),
            Rejected("the value is outside the allowed set")
        );
        assert_eq!(
            evaluate(
                &document,
                &json!({"minimum":4,"exclusiveMinimum":true}),
                &json!(4)
            ),
            Rejected("a number is outside the allowed bounds")
        );
        let schema = json!({"properties":{"id":{"readOnly":true},"name":{"writeOnly":true}},"required":["id","name"]});
        assert_eq!(
            evaluate(&document, &schema, &json!({"name":"name"})),
            Accepted
        );
        assert_eq!(
            evaluate(&document, &schema, &json!({"id":1})),
            Rejected("an input property is required")
        );
        assert_eq!(
            evaluate(&document, &schema, &json!({"id":1,"name":"name"})),
            Unknown
        );
    }

    #[test]
    fn uses_three_one_dialect_to_interpret_read_only() {
        let schema = json!({"properties":{"id":{"readOnly":true}},"required":["id"]});
        let raw = document("3.1.0");
        let document = Document::parse(&raw).unwrap();
        assert_eq!(evaluate(&document, &schema, &json!({})), Unknown);
        let raw = RawValue::from_string(json!({"openapi":"3.1.0","paths":{},"jsonSchemaDialect":"https://json-schema.org/draft/2020-12/schema"}).to_string()).unwrap();
        let document = Document::parse(&raw).unwrap();
        assert_eq!(
            evaluate(&document, &schema, &json!({})),
            Rejected("an input property is required")
        );
        assert_eq!(evaluate(&document, &schema, &json!({"id":1})), Accepted);
    }

    #[test]
    fn resolves_local_references_with_a_bounded_schema_instance_stack() {
        let raw = RawValue::from_string(json!({
            "openapi":"3.1.0", "paths":{},
            "components":{"schemas":{
                "Cycle":{"$ref":"#/components/schemas/Cycle"},
                "Node":{"type":"object","properties":{"next":{"$ref":"#/components/schemas/Node"}}},
                "Enum":{"enum":[1,2]},
                "Boolean":false,
                "Rebased":{"$id":"https://example.test/schema","properties":{"field":{}}},
            }}
        }).to_string()).unwrap();
        let document = Document::parse(&raw).unwrap();
        assert_eq!(
            evaluate(
                &document,
                &json!({"$ref":"#/components/schemas/Cycle"}),
                &json!(1)
            ),
            Unknown
        );
        assert_eq!(
            evaluate(
                &document,
                &json!({"$ref":"#/components/schemas/Node"}),
                &json!({"next":{"next":{}}})
            ),
            Accepted
        );
        assert_eq!(
            evaluate(
                &document,
                &json!({"$ref":"#/components/schemas/Enum","maximum":1}),
                &json!(2)
            ),
            Rejected("a number is outside the allowed bounds")
        );
        assert_eq!(
            evaluate(
                &document,
                &json!({"$ref":"#/components/schemas/Boolean"}),
                &json!(1)
            ),
            Rejected("the schema accepts no values")
        );
        assert_eq!(
            evaluate(
                &document,
                &json!({"$ref":"#/components/schemas/Rebased/properties/field"}),
                &json!(1)
            ),
            Unknown
        );
        assert_eq!(
            evaluate(
                &document,
                &json!({"$ref":"schema.json#/Example"}),
                &json!(1)
            ),
            Unknown
        );
    }

    #[test]
    fn arguments_to_composition_preserve_uncertain_matches() {
        let raw = document("3.1.0");
        let document = Document::parse(&raw).unwrap();
        let unknown = json!({"pattern":"unsupported"});
        let text = json!("value");
        assert_eq!(
            evaluate(&document, &json!({"oneOf":[true, unknown]}), &text),
            Unknown
        );
        assert_eq!(
            evaluate(&document, &json!({"anyOf":[true, unknown]}), &text),
            Accepted
        );
        assert_eq!(
            evaluate(&document, &json!({"allOf":[false, unknown]}), &text),
            Rejected("the schema accepts no values")
        );
        assert_eq!(evaluate(&document, &json!({"not":unknown}), &text), Unknown);
        assert_eq!(
            evaluate(
                &document,
                &json!({"if":{"type":"string"},"then":false}),
                &text
            ),
            Rejected("the schema accepts no values")
        );
        assert_eq!(
            evaluate(&document, &json!({"if":unknown,"else":false}), &text),
            Unknown
        );
    }

    #[test]
    fn suppresses_unsupported_dialects_malformed_schemas_and_expensive_checks() {
        let raw = document("3.1.0");
        let document = Document::parse(&raw).unwrap();
        for schema in [
            json!({"$schema":"https://example.test/custom","type":"number"}),
            json!({"type":["number","invalid"]}),
            json!({"enum":[]}),
            json!({"maxLength":-1}),
            json!({"required":["id","id"]}),
            json!({"type":"string","format":"email"}),
            json!({"type":"object","patternProperties":{"^other":{}},"additionalProperties":false}),
        ] {
            assert_eq!(
                evaluate(&document, &schema, &json!({"other":1})),
                Unknown,
                "{schema}"
            );
        }
        let many_unique = Value::Array((0..400).map(|i| json!(i)).collect());
        assert_eq!(
            evaluate(&document, &json!({"uniqueItems":true}), &many_unique),
            Unknown
        );
    }
}
