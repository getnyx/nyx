//! Compact array encoding for the optional performance field in a function
//! summary. Standalone FunctionFacts retains its named, self-describing JSON.
//! The first element is the schema version. Keep array order stable within
//! that version. Serde's derived struct readers accept positional fields.

use super::{FunctionFacts, LoopFact, MODEL_VERSION, Operation, Span};
use serde::de::{Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::Arc;

fn position(span: Span) -> [u32; 4] {
    [span.start, span.end, span.line, span.col]
}

struct Loops<'a>(&'a [LoopFact]);

impl Serialize for Loops<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|l| {
            (
                position(l.span),
                l.kind,
                l.input,
                l.bound,
                l.parent,
                l.conditional,
                l.early_exit,
                l.natural,
            )
        }))
    }
}

struct Operations<'a>(&'a [Operation]);

impl Serialize for Operations<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|op| {
            (
                position(op.span),
                op.kind,
                op.subject,
                op.collection,
                op.units,
                op.enclosing_loop,
                op.repeated_by,
                op.conditional,
                op.ordinal,
                &op.arguments,
                &op.dependencies,
            )
        }))
    }
}

pub(crate) fn serialize<S: Serializer>(
    snapshot: &Option<Arc<FunctionFacts>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    let Some(f) = snapshot else {
        return s.serialize_none();
    };
    (
        f.version,
        f.source_hash,
        position(f.span),
        f.natural_loops,
        Loops(&f.loops),
        Operations(&f.operations),
        (&f.cost.cpu, &f.cost.allocation, &f.cost.io),
        &f.mutated,
        &f.returned_aliases,
        f.returns_fresh,
        f.incomplete,
        &f.project,
    )
        .serialize(s)
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<Option<Arc<FunctionFacts>>, D::Error> {
    de.deserialize_any(Snapshot)
}

struct Snapshot;

fn field<'de, T: Deserialize<'de>, A: SeqAccess<'de>>(seq: &mut A) -> Result<T, A::Error> {
    seq.next_element()?
        .ok_or_else(|| A::Error::custom("truncated performance facts"))
}

impl<'de> Visitor<'de> for Snapshot {
    type Value = Option<Arc<FunctionFacts>>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("versioned performance facts")
    }

    fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        // Discard unversioned layouts without losing the enclosing summary.
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let version = field(&mut seq)?;
        if version != MODEL_VERSION {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(None);
        }
        Ok(Some(Arc::new(FunctionFacts {
            version,
            source_hash: field(&mut seq)?,
            span: field(&mut seq)?,
            natural_loops: field(&mut seq)?,
            loops: field(&mut seq)?,
            operations: field(&mut seq)?,
            cost: field(&mut seq)?,
            mutated: field(&mut seq)?,
            returned_aliases: field(&mut seq)?,
            returns_fresh: field(&mut seq)?,
            incomplete: field(&mut seq)?,
            project: field(&mut seq)?,
        })))
    }
}
