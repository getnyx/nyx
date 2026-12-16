use super::Object;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, btree_map::Entry},
};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct MediaRange {
    pub(super) kind: String,
    pub(super) subtype: String,
    parameters: BTreeMap<String, String>,
}

impl MediaRange {
    fn base(kind: &str, subtype: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            subtype: subtype.to_owned(),
            parameters: BTreeMap::new(),
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        let value = value.trim_matches([' ', '\t']);
        let (essence, mut rest) = value.split_once(';').unwrap_or((value, ""));
        let (kind, subtype) = essence.trim_end_matches([' ', '\t']).split_once('/')?;
        if !(media_token(kind) && media_token(subtype)) || kind == "*" && subtype != "*" {
            return None;
        }
        let mut parameters = BTreeMap::new();
        loop {
            rest = rest.trim_start_matches([' ', '\t']);
            if rest.is_empty() {
                break;
            }
            if let Some(next) = rest.strip_prefix(';') {
                rest = next;
                continue;
            }
            let (name, value) = rest.split_once('=')?;
            if name.is_empty() || !name.bytes().all(token_byte) {
                return None;
            }
            let (mut value, next) = parameter_value(value)?;
            let name = name.to_ascii_lowercase();
            if name == "charset" {
                value.make_ascii_lowercase();
            }
            if parameters.insert(name, value).is_some() {
                return None;
            }
            rest = next.trim_start_matches([' ', '\t']);
            if !rest.is_empty() {
                rest = rest.strip_prefix(';')?;
            }
        }
        Some(Self {
            kind: kind.to_ascii_lowercase(),
            subtype: subtype.to_ascii_lowercase(),
            parameters,
        })
    }

    pub(super) fn covers(&self, other: &Self) -> bool {
        (self.kind == "*" || self.kind == other.kind)
            && (self.subtype == "*" || self.subtype == other.subtype)
            && self
                .parameters
                .iter()
                .all(|(name, value)| other.parameters.get(name) == Some(value))
    }

    pub(super) fn covered_by(&self, ranges: &MediaTypes<'_>) -> bool {
        ranges.contains_key(self)
            || self
                .overlapping_bases(ranges)
                .any(|range| range.covers(self))
    }

    pub(super) fn intersection(&self, other: &Self) -> Option<Self> {
        let narrower = |left: &str, right: &str| match (left, right) {
            ("*", _) => Some(right.to_owned()),
            (_, "*") => Some(left.to_owned()),
            _ => (left == right).then(|| left.to_owned()),
        };
        let kind = narrower(&self.kind, &other.kind)?;
        let subtype = narrower(&self.subtype, &other.subtype)?;
        let mut parameters = self.parameters.clone();
        for (name, value) in &other.parameters {
            match parameters.get(name) {
                Some(existing) if existing != value => return None,
                Some(_) => {}
                None => {
                    parameters.insert(name.clone(), value.clone());
                }
            }
        }
        Some(Self {
            kind,
            subtype,
            parameters,
        })
    }

    pub(super) fn has_parameters(&self) -> bool {
        !self.parameters.is_empty()
    }

    // Parameter values may have come from a recorded contract or test case.
    pub(super) fn label(&self, name: Option<&str>) -> String {
        if self.parameters.is_empty() {
            return name.map_or_else(|| format!("{}/{}", self.kind, self.subtype), str::to_owned);
        }
        format!(
            "{}/{} with parameters {}",
            self.kind,
            self.subtype,
            self.parameters
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }

    pub(super) fn overlapping_bases<'r, 'd, 'm>(
        &'m self,
        ranges: &'r MediaTypes<'d>,
    ) -> impl Iterator<Item = &'r MediaRange> + use<'r, 'd, 'm> {
        let scoped = self.kind != "*";
        let exact = self.subtype != "*";
        media_group(ranges, scoped.then_some("*"), scoped.then_some("*"))
            .chain(
                scoped
                    .then(|| media_group(ranges, Some(&self.kind), exact.then_some("*")))
                    .into_iter()
                    .flatten(),
            )
            .chain(
                (scoped && exact)
                    .then(|| media_group(ranges, Some(&self.kind), Some(&self.subtype)))
                    .into_iter()
                    .flatten(),
            )
            .map(|(range, _)| range)
    }
}

fn media_token(part: &str) -> bool {
    part == "*" || !part.is_empty() && part.bytes().all(|byte| token_byte(byte) && byte != b'*')
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte)
}

fn parameter_value(value: &str) -> Option<(String, &str)> {
    let Some(quoted) = value.strip_prefix('"') else {
        let end = value
            .bytes()
            .position(|byte| !token_byte(byte))
            .unwrap_or(value.len());
        return (end != 0).then(|| (value[..end].to_owned(), &value[end..]));
    };
    let mut decoded = String::new();
    let mut escape = false;
    for (index, character) in quoted.char_indices() {
        if character != '\t' && (character < ' ' || character == '\x7f') {
            return None;
        }
        match character {
            '"' if !escape => return Some((decoded, &quoted[index + 1..])),
            '\\' if !escape => escape = true,
            _ => {
                decoded.push(character);
                escape = false;
            }
        }
    }
    None
}

pub(super) type MediaTypes<'a> = BTreeMap<MediaRange, (&'a str, Option<&'a Object>)>;

pub(super) fn media_types(content: &Object) -> Option<MediaTypes<'_>> {
    let mut ranges = BTreeMap::new();
    for (name, media) in content {
        let range = MediaRange::parse(name)?;
        let document = media.as_object()?;
        match ranges.entry(range) {
            Entry::Vacant(entry) => {
                entry.insert((name.as_str(), Some(document)));
            }
            Entry::Occupied(mut entry) => {
                let (_, previous) = entry.get_mut();
                if *previous != Some(document) {
                    // Conflicting aliases obscure this schema, but they still
                    // declare the representation and leave other types intact.
                    *previous = None;
                }
            }
        }
    }
    Some(ranges)
}

fn media_group<'r, 'd, 'p>(
    ranges: &'r MediaTypes<'d>,
    kind: Option<&'p str>,
    subtype: Option<&'p str>,
) -> impl Iterator<Item = (&'r MediaRange, Option<&'d Object>)> + use<'r, 'd, 'p> {
    ranges
        .range(MediaRange::base(kind.unwrap_or_default(), subtype.unwrap_or_default())..)
        .take_while(move |(range, _)| {
            kind.is_none_or(|kind| range.kind == kind)
                && subtype.is_none_or(|subtype| range.subtype == subtype)
        })
        .map(|(range, &(_, document))| (range, document))
}

// The outer option is unknown when matching declarations tie. The inner
// option represents a known absence of a matching declaration.
pub(super) fn select_media<'a>(
    ranges: &MediaTypes<'a>,
    media: &MediaRange,
) -> Option<Option<&'a Object>> {
    if let Some((_, document)) = ranges.get(media) {
        return document.map(Some);
    }
    // Media parameters can only match when the input has parameters.
    if !media.has_parameters() {
        let mut range = media.clone();
        range.subtype = "*".into();
        return ranges
            .get(&range)
            .or_else(|| {
                range.kind = "*".into();
                ranges.get(&range)
            })
            .map_or(Some(None), |(_, document)| document.map(Some));
    }
    // Prefer the exact type, then the type-scoped wildcard, then the global
    // wildcard. Within one base, the number of matching parameters decides.
    if media.kind != "*" {
        if media.subtype != "*"
            && let Some(document) = select_within_base(ranges, media, &media.kind, &media.subtype)?
        {
            return Some(Some(document));
        }
        if let Some(document) = select_within_base(ranges, media, &media.kind, "*")? {
            return Some(Some(document));
        }
    }
    select_within_base(ranges, media, "*", "*")
}

fn select_within_base<'a>(
    ranges: &MediaTypes<'a>,
    media: &MediaRange,
    kind: &str,
    subtype: &str,
) -> Option<Option<&'a Object>> {
    let mut best = None;
    let mut selection = Some(None);
    for (range, document) in
        media_group(ranges, Some(kind), Some(subtype)).filter(|(range, _)| range.covers(media))
    {
        let specificity = range.parameters.len();
        match best.map_or(Ordering::Greater, |best| specificity.cmp(&best)) {
            Ordering::Greater => {
                best = Some(specificity);
                selection = document.map(Some);
            }
            Ordering::Equal => selection = None,
            Ordering::Less => {}
        }
    }
    selection
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_media_parameters_across_quoting_case_and_order() {
        let left = MediaRange::parse(
            r#"Application/JSON; PROFILE="urn:example;detail=\"label\""; Charset="UTF-8""#,
        )
        .unwrap();
        let right = MediaRange::parse(
            r#"application/json; charset=utf-8;profile="urn:example;detail=\"label\"""#,
        )
        .unwrap();
        assert!(left == right);
        let general = MediaRange::parse("application/json").unwrap();
        let utf8 = MediaRange::parse("application/*;charset=utf-8").unwrap();
        assert!(general.covers(&left));
        assert!(utf8.covers(&left));
        assert!(!left.covers(&general));
        assert!(!utf8.covers(&MediaRange::parse("application/json;charset=iso-8859-1").unwrap()));
        assert!(
            !left.covers(
                &MediaRange::parse(
                    r#"application/json;charset=utf-8;profile="URN:example;detail=\"label\"""#,
                )
                .unwrap()
            )
        );
    }

    #[test]
    fn rejects_invalid_or_duplicate_parameters() {
        for input in [
            "application/json; charset",
            "application/json; charset=",
            "application/json; charset=\"utf-8",
            "application/json; charset=\"utf-8\" extra",
            "application/json; charset=utf-8; CHARSET=ascii",
            "application/json; name=\"line\r\nbreak\"",
            "*/json; charset=utf-8",
        ] {
            assert!(MediaRange::parse(input).is_none(), "{input:?}");
        }
        assert!(MediaRange::parse("application/json;\tcharset=utf-8 ;flag=\"\"").is_some());
    }

    #[test]
    fn selects_the_most_specific_unambiguous_declaration() {
        let content = json!({
            "*/*": {"description":"global"},
            "application/*;charset=utf-8": {"description":"wildcard"},
            "application/json": {"description":"base"},
            "application/json;charset=utf-8": {"description":"charset"},
            "application/json;profile=full": {"description":"profile"},
            "application/json;charset=utf-8;profile=full;version=2": {"description":"specific"}
        });
        let media = media_types(content.as_object().unwrap()).unwrap();
        for (input, expected) in [
            ("application/json", Some("base")),
            ("application/json;Charset=UTF-8", Some("charset")),
            ("application/json;profile=full;charset=utf-8", None),
            (
                "application/json;profile=full;charset=utf-8;version=2",
                Some("specific"),
            ),
            ("application/xml; charset=utf-8", Some("wildcard")),
            ("text/xml", Some("global")),
        ] {
            let result = select_media(&media, &MediaRange::parse(input).unwrap());
            match expected {
                Some(expected) => assert_eq!(result.flatten().unwrap()["description"], expected),
                None => assert!(result.is_none()),
            }
        }
    }
}
