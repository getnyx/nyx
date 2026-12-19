//! One sampled CPU profile in the Speedscope file format.
//! <https://www.speedscope.app/file-format-schema.json>

use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

const SCHEMA: &str = "https://www.speedscope.app/file-format-schema.json";
const MAX_FRAMES: usize = 32_768;
const MAX_SAMPLES: usize = 200_000;
const MAX_DEPTH: usize = 128;
const MAX_INDICES: usize = 2_000_000;

#[derive(Debug)]
pub(super) struct Samples {
    pub(super) frames: Vec<Frame>,
    /// Root first, including recursive frames. Empty stacks have unattributed time.
    pub(super) stacks: Vec<Vec<usize>>,
    pub(super) weights_ns: Vec<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Frame {
    pub(super) name: String,
    pub(super) file: Option<String>,
    pub(super) line: Option<u32>,
    pub(super) col: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File<'a> {
    #[serde(rename = "$schema")]
    schema: String,
    #[serde(rename = "name")]
    _name: Option<String>,
    #[serde(rename = "exporter")]
    _exporter: Option<String>,
    #[serde(rename = "activeProfileIndex")]
    active_profile_index: Option<u32>,
    shared: &'a RawValue,
    #[serde(borrow)]
    profiles: [&'a RawValue; 1],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Shared<'a> {
    #[serde(borrow)]
    frames: Bounded<&'a RawValue, MAX_FRAMES>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Profile<'a> {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "name")]
    _name: String,
    unit: String,
    start_value: f64,
    end_value: f64,
    #[serde(borrow)]
    samples: Bounded<&'a RawValue, MAX_SAMPLES>,
    #[serde(borrow)]
    weights: Bounded<&'a RawValue, MAX_SAMPLES>,
}

// Enforce the limits during deserialization. A byte limit alone still permits
// millions of empty stacks. Borrow each stack until we can charge its indices
// against the total budget, then retain only the checked indices.
struct Bounded<T, const LIMIT: usize>(Vec<T>);

impl<'de, T: Deserialize<'de>, const LIMIT: usize> Deserialize<'de> for Bounded<T, LIMIT> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_seq(Self(Vec::new()))
    }
}

impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for Bounded<T, LIMIT> {
    type Value = Self;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "an array of at most {LIMIT} entries")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Self, A::Error> {
        while let Some(item) = seq.next_element()? {
            if self.0.len() == LIMIT {
                return Err(A::Error::custom("array exceeds limit"));
            }
            self.0.push(item);
        }
        Ok(self)
    }
}

// Serde also accepts positional arrays for structs. Speedscope requires JSON
// objects here. Keep parse errors independent of the captured program's data.
fn object<'a, T: Deserialize<'a>>(json: &'a str) -> Result<T, &'static str> {
    if !json.trim_start().starts_with('{') {
        return Err("expected a Speedscope object");
    }
    serde_json::from_str(json).map_err(|_| "invalid or oversized Speedscope data")
}

pub(super) fn parse(bytes: &[u8]) -> Result<Samples, &'static str> {
    let file: File = object(std::str::from_utf8(bytes).map_err(|_| "invalid Speedscope UTF-8")?)?;
    if file.schema != SCHEMA || file.active_profile_index.unwrap_or(0) != 0 {
        return Err("invalid Speedscope schema or active profile");
    }
    let profile: Profile = object(file.profiles[0].get())
        .map_err(|_| "invalid or oversized sampled Speedscope profile")?;
    if profile.kind != "sampled" {
        return Err("expected a sampled Speedscope profile");
    }
    if !profile.start_value.is_finite()
        || !profile.end_value.is_finite()
        || profile.end_value <= profile.start_value
    {
        return Err("invalid Speedscope time range");
    }
    let places = match profile.unit.as_str() {
        "nanoseconds" => 0,
        "microseconds" => 3,
        "milliseconds" => 6,
        "seconds" => 9,
        _ => return Err("expected a Speedscope time unit"),
    };
    let Bounded(samples) = profile.samples;
    let Bounded(weights) = profile.weights;
    if samples.is_empty() || samples.len() != weights.len() {
        return Err("expected one weight per sample and at least one sample");
    }

    let shared: Shared = object(file.shared.get())?;
    let mut frames = Vec::with_capacity(shared.frames.0.len());
    for raw in shared.frames.0 {
        let mut frame: Frame = object(raw.get())?;
        // Speedscope coordinates are one-based. Some exporters use zero for unknown.
        frame.line = frame.line.filter(|&line| line != 0);
        frame.col = frame.col.filter(|&col| col != 0);
        frames.push(frame);
    }

    let mut stacks = Vec::with_capacity(samples.len());
    let mut weights_ns = Vec::with_capacity(samples.len());
    let mut indices_left = MAX_INDICES;
    let mut total_ns = 0_u64;
    for (sample, weight) in samples.into_iter().zip(weights) {
        let Bounded(stack): Bounded<usize, MAX_DEPTH> = serde_json::from_str(sample.get())
            .map_err(|_| "invalid or oversized Speedscope stack")?;
        indices_left = indices_left
            .checked_sub(stack.len())
            .ok_or("too many Speedscope frame indices")?;
        if stack.iter().any(|&index| index >= frames.len()) {
            return Err("unknown Speedscope frame index");
        }
        let ns = nanoseconds(weight, places).ok_or("invalid Speedscope sample weight")?;
        total_ns = total_ns
            .checked_add(ns)
            .ok_or("Speedscope sample time overflow")?;
        stacks.push(stack);
        weights_ns.push(ns);
    }
    Ok(Samples {
        frames,
        stacks,
        weights_ns,
    })
}

// Shift the decimal point of the JSON number, rounding once to the nearest
// nanosecond. Going through f64 would lose large integer weights and could
// silently saturate an overflowing conversion to u64::MAX.
fn nanoseconds(weight: &RawValue, places: i32) -> Option<u64> {
    let token = weight.get();
    if !token.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    let (mantissa, exponent) = match token.split_once(['e', 'E']) {
        Some((base, power)) => (base, power.parse::<i32>().ok()?),
        None => (token, 0),
    };
    let integer_digits = mantissa.find('.').unwrap_or(mantissa.len());
    let point = i32::try_from(integer_digits)
        .ok()?
        .checked_add(places)?
        .checked_add(exponent)?;
    let point = usize::try_from(point).ok()?;
    // Even a zero mantissa with a huge exponent must take bounded time.
    if point > mantissa.len() + 19 {
        return None;
    }
    let mut digits = mantissa
        .bytes()
        .filter(|&b| b != b'.')
        .map(|b| u64::from(b - b'0'));
    let mut ns = 0_u64;
    for _ in 0..point {
        ns = ns
            .checked_mul(10)?
            .checked_add(digits.next().unwrap_or(0))?;
    }
    if digits.next().is_some_and(|digit| digit >= 5) {
        ns = ns.checked_add(1)?;
    }
    (ns > 0).then_some(ns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn fixture() -> Value {
        json!({
            "$schema": SCHEMA,
            "activeProfileIndex": 0,
            "exporter": "test",
            "name": "session",
            "shared": {"frames": [
                {"name": "root", "file": "src/app.rs", "line": 8, "col": 3},
                {"name": "worker", "line": 0, "col": 0},
                {"name": "native", "file": null, "line": null}
            ]},
            "profiles": [{
                "type": "sampled", "name": "thread", "unit": "milliseconds",
                "startValue": 10, "endValue": 20,
                "samples": [[0, 1, 1, 2], []], "weights": [1.25, 0.5]
            }]
        })
    }

    #[test]
    fn preserves_root_first_recursion_unattributed_time_and_one_based_locations() {
        let data = parse(fixture().to_string().as_bytes()).unwrap();
        assert_eq!(data.stacks, [vec![0, 1, 1, 2], vec![]]);
        assert_eq!(data.weights_ns, [1_250_000, 500_000]);
        let root = &data.frames[0];
        assert_eq!(root.name, "root");
        assert_eq!(root.file.as_deref(), Some("src/app.rs"));
        assert_eq!((root.line, root.col), (Some(8), Some(3)));
        for frame in &data.frames[1..] {
            assert_eq!((frame.line, frame.col), (None, None));
        }
    }

    #[test]
    fn scales_time_units_and_checks_the_sum() {
        let mut input = fixture();
        for (unit, expected) in [
            ("seconds", 1_000_000_000),
            ("milliseconds", 1_000_000),
            ("microseconds", 1_000),
            ("nanoseconds", 1),
        ] {
            input["profiles"][0]["unit"] = json!(unit);
            input["profiles"][0]["weights"] = json!([1, 2]);
            let data = parse(input.to_string().as_bytes()).unwrap();
            assert_eq!(data.weights_ns, [expected, 2 * expected]);
        }
        input["profiles"][0]["weights"] = json!([u64::MAX, 1]);
        assert_eq!(
            parse(input.to_string().as_bytes()).unwrap_err(),
            "Speedscope sample time overflow"
        );
    }

    #[test]
    fn decimal_weights_round_once_without_float_saturation() {
        let convert = |raw: &str, places| nanoseconds(serde_json::from_str(raw).unwrap(), places);
        assert_eq!(convert("1.2345678905", 9), Some(1_234_567_891));
        assert_eq!(convert("5e-10", 9), Some(1));
        assert_eq!(convert("1.01E+1", 3), Some(10_100));
        assert_eq!(convert("9007199254740993", 0), Some(9_007_199_254_740_993));
        assert_eq!(convert("18446744073.709551615", 9), Some(u64::MAX));
        assert_eq!(convert("18446744073.7095516155", 9), None);
        for raw in [
            "-1",
            "0",
            "0.499",
            "0e2147483646",
            "1e500",
            "1e-500",
            "18446744073709551616",
            "null",
            r#""1""#,
        ] {
            assert_eq!(convert(raw, 0), None, "{raw}");
        }
    }

    #[test]
    fn rejects_wrong_shapes_indices_locations_and_weights() {
        let input = fixture();
        let profile = &input["profiles"][0];
        for (pointer, value) in [
            ("/$schema", json!("other")),
            ("/activeProfileIndex", json!(1)),
            ("/profiles", json!([])),
            ("/profiles", json!([profile, profile])),
            ("/profiles/0/type", json!("evented")),
            ("/profiles/0/unit", json!("bytes")),
            ("/profiles/0/unit", json!("none")),
            ("/profiles/0/endValue", json!(9)),
            ("/profiles/0/endValue", json!(10)),
            ("/profiles/0/weights", json!([1])),
            ("/profiles/0/weights", json!([0, 1])),
            ("/profiles/0/weights", json!([1, -1])),
            ("/profiles/0/samples", json!([[3], []])),
            ("/profiles/0/samples", json!([[-1], []])),
            ("/profiles/0/samples", json!([[1.5], []])),
            ("/shared/frames/0/line", json!(-1)),
            ("/shared/frames/0/line", json!(1.5)),
            ("/shared/frames/0/col", json!(1_u64 << 32)),
            ("/shared/frames/0", json!(["root", "src/app.rs", 8, 3])),
            ("/shared", json!([input["shared"]["frames"]])),
            (
                "/profiles/0",
                json!(["sampled", "thread", "seconds", 0, 1, [[0]], [1]]),
            ),
        ] {
            let mut invalid = input.clone();
            *invalid.pointer_mut(pointer).unwrap() = value;
            assert!(parse(invalid.to_string().as_bytes()).is_err(), "{pointer}");
        }
        let mut empty = input;
        empty["profiles"][0]["samples"] = json!([]);
        empty["profiles"][0]["weights"] = json!([]);
        assert!(parse(empty.to_string().as_bytes()).is_err());
    }

    #[test]
    fn enforces_stack_and_aggregate_limits() {
        let mut input = fixture();
        input["profiles"][0]["samples"][0] = json!(vec![0; MAX_DEPTH]);
        assert!(parse(input.to_string().as_bytes()).is_ok());
        input["profiles"][0]["samples"][0] = json!(vec![0; MAX_DEPTH + 1]);
        assert!(parse(input.to_string().as_bytes()).is_err());

        let count = MAX_INDICES / MAX_DEPTH + 1;
        let stack = json!(vec![0; MAX_DEPTH]).to_string();
        let samples = vec![stack.as_str(); count].join(",");
        let weights = vec!["1"; count].join(",");
        let raw = format!(
            r#"{{
            "$schema": "{SCHEMA}", "shared": {{"frames": [{{"name":"root"}}]}},
            "profiles": [{{"type":"sampled","name":"thread","unit":"seconds",
                "startValue":0,"endValue":{count},"samples":[{samples}],"weights":[{weights}]}}]
        }}"#
        );
        assert_eq!(
            parse(raw.as_bytes()).unwrap_err(),
            "too many Speedscope frame indices"
        );
    }

    #[test]
    fn rejects_excessive_arrays_even_for_empty_entries() {
        let frames = format!("[{}]", vec!["{}"; MAX_FRAMES + 1].join(","));
        let samples = format!("[{}]", vec!["[]"; MAX_SAMPLES + 1].join(","));
        assert!(serde_json::from_str::<Bounded<&RawValue, MAX_FRAMES>>(&frames).is_err());
        assert!(serde_json::from_str::<Bounded<&RawValue, MAX_SAMPLES>>(&samples).is_err());
    }
}
