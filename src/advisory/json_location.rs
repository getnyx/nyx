//! Positions for JSON fragments borrowed from an artifact.

pub(super) fn starts_with_object(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b'{')
}

pub(super) struct JsonLocations<'a> {
    bytes: &'a [u8],
    line_starts: Vec<usize>,
}

impl<'a> JsonLocations<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            line_starts: std::iter::once(0)
                .chain(
                    bytes
                        .iter()
                        .enumerate()
                        .filter_map(|(offset, &byte)| (byte == b'\n').then_some(offset + 1)),
                )
                .collect(),
        }
    }

    pub(super) fn position(&self, fragment: &str) -> (usize, usize) {
        let Some(offset) = (fragment.as_ptr() as usize)
            .checked_sub(self.bytes.as_ptr() as usize)
            .filter(|&offset| {
                offset < self.bytes.len() && fragment.len() <= self.bytes.len() - offset
            })
        else {
            return (1, 1);
        };
        let line = self.line_starts.partition_point(|&start| start <= offset);
        (line, offset - self.line_starts[line - 1] + 1)
    }
}
