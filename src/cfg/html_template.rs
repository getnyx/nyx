//! Decide whether a text template is an HTML document and where its single
//! substitution lands. A template counts as HTML only through its vocabulary:
//! element names from the HTML standard, an HTML doctype or a comment. Any
//! other element name outside `svg` or `math`, an XML declaration, a CDATA
//! section or a processing instruction rejects the template.

/// Stands in for the substituted value while the template is tokenized.
pub(super) const HOLE: char = '\u{FFFF}';
pub(super) const HOLE_TEXT: &str = "\u{FFFF}";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HoleContext<'a> {
    /// Element content, raw text, a comment or a tag outside attribute values.
    Markup,
    /// The value of an attribute of the start tag `tag` (its whole `<...>` text).
    Attribute { tag: &'a str },
}

/// Where the substitution lands, in the terms an escaper has to meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HolePlace<'a> {
    /// Ordinary element content.
    Text,
    /// The content of a raw text element such as `script`, `style` or
    /// `textarea`, which runs from byte `start` to its end tag.
    RawText { element: &'a str, start: usize },
    /// Inside an HTML comment.
    Comment,
    /// Inside a tag, outside every attribute value.
    Tag,
    /// The value of attribute `name`, written with `quote` or unquoted.
    Attribute {
        tag: &'a str,
        name: &'a str,
        quote: Option<u8>,
    },
}

/// HTML elements, including obsolete ones that browsers still parse.
const ELEMENTS: &[&str] = &[
    "a",
    "abbr",
    "address",
    "area",
    "article",
    "aside",
    "audio",
    "b",
    "base",
    "bdi",
    "bdo",
    "big",
    "blockquote",
    "body",
    "br",
    "button",
    "canvas",
    "caption",
    "center",
    "cite",
    "code",
    "col",
    "colgroup",
    "data",
    "datalist",
    "dd",
    "del",
    "details",
    "dfn",
    "dialog",
    "div",
    "dl",
    "dt",
    "em",
    "embed",
    "fieldset",
    "figcaption",
    "figure",
    "font",
    "footer",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hgroup",
    "hr",
    "html",
    "i",
    "iframe",
    "img",
    "input",
    "ins",
    "kbd",
    "label",
    "legend",
    "li",
    "link",
    "main",
    "map",
    "mark",
    "marquee",
    "math",
    "menu",
    "meta",
    "meter",
    "nav",
    "noembed",
    "noframes",
    "noscript",
    "object",
    "ol",
    "optgroup",
    "option",
    "output",
    "p",
    "param",
    "picture",
    "pre",
    "progress",
    "q",
    "rp",
    "rt",
    "ruby",
    "s",
    "samp",
    "script",
    "search",
    "section",
    "select",
    "slot",
    "small",
    "source",
    "span",
    "strike",
    "strong",
    "style",
    "sub",
    "summary",
    "sup",
    "svg",
    "table",
    "tbody",
    "td",
    "template",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "time",
    "title",
    "tr",
    "track",
    "tt",
    "u",
    "ul",
    "var",
    "video",
    "wbr",
    "xmp",
];

/// HTML element names that XML documents, feeds and API payloads also use.
/// They are accepted but do not prove that the template is HTML.
const SHARED_WITH_XML: &[&str] = &[
    "address", "base", "col", "data", "link", "map", "menu", "object", "option", "output", "param",
    "search", "select", "source", "summary", "template", "time", "title", "track",
];

/// Elements whose content the HTML tokenizer reads as text up to the matching end tag.
const RAW_TEXT: &[&str] = &[
    "iframe", "noembed", "noframes", "script", "style", "textarea", "title", "xmp",
];

fn named(table: &[&str], name: &str) -> bool {
    table.iter().any(|known| known.eq_ignore_ascii_case(name))
}

fn space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
}

/// The context of the single [`HOLE`] in `text` when `text` is an HTML
/// template, `None` otherwise.
pub(super) fn hole_context(text: &str) -> Option<HoleContext<'_>> {
    Some(match hole_place(text, text.find(HOLE)?)? {
        HolePlace::Attribute { tag, .. } => HoleContext::Attribute { tag },
        _ => HoleContext::Markup,
    })
}

/// Where byte offset `hole` of `text` lands when `text` is an HTML template,
/// `None` otherwise.
pub(super) fn hole_place(text: &str, hole: usize) -> Option<HolePlace<'_>> {
    // A structured payload that carries markup inside a string value.
    if text.trim_start().starts_with(['{', '[']) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut context = HolePlace::Text;
    let mut evidence = false;
    let mut foreign = 0usize;
    let mut i = 0;
    while let Some(offset) = text[i..].find('<') {
        let open = i + offset;
        let rest = &text[open..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            evidence = true;
            i = comment
                .find("-->")
                .map_or(text.len(), |end| open + 4 + end + 3);
            if (open..i).contains(&hole) {
                context = HolePlace::Comment;
            }
            continue;
        }
        if let Some(declaration) = rest.strip_prefix("<!") {
            let end = declaration.find('>')?;
            let (keyword, value) = declaration[..end]
                .split_once(|c: char| c.is_ascii_whitespace())
                .unwrap_or((&declaration[..end], ""));
            let root = value.split_ascii_whitespace().next().unwrap_or_default();
            if !keyword.eq_ignore_ascii_case("doctype") || !root.eq_ignore_ascii_case("html") {
                return None;
            }
            evidence = true;
            i = open + 2 + end + 1;
            continue;
        }
        if rest.starts_with("<?") {
            return None;
        }
        let closing = rest.starts_with("</");
        let name_start = open + 1 + usize::from(closing);
        if !bytes.get(name_start).is_some_and(u8::is_ascii_alphabetic) {
            // A `<` that does not open a tag is text.
            i = open + 1;
            continue;
        }
        let name_end = bytes[name_start..]
            .iter()
            .position(|&b| space(b) || b == b'/' || b == b'>')
            .map_or(text.len(), |n| name_start + n);
        let name = &text[name_start..name_end];
        if foreign == 0 {
            if named(ELEMENTS, name) {
                evidence |= !named(SHARED_WITH_XML, name);
            } else if !custom_element(name) {
                return None;
            }
        }
        let (end, value) = tag_end(bytes, name_end, hole)?;
        if (open..end).contains(&hole) {
            context = match value {
                Some((name_start, name_end, quote)) if !closing => HolePlace::Attribute {
                    tag: &text[open..end],
                    name: &text[name_start..name_end],
                    quote,
                },
                _ => HolePlace::Tag,
            };
        }
        i = end;
        let foreign_root = name.eq_ignore_ascii_case("svg") || name.eq_ignore_ascii_case("math");
        if closing {
            if foreign_root {
                foreign = foreign.saturating_sub(1);
            }
        } else if foreign_root {
            if !text[..end - 1].ends_with('/') {
                foreign += 1;
            }
        } else if foreign == 0 && named(RAW_TEXT, name) {
            i = end_tag(text, end, name).unwrap_or(text.len());
            if (end..i).contains(&hole) {
                context = HolePlace::RawText {
                    element: name,
                    start: end,
                };
            }
        }
    }
    evidence.then_some(context)
}

/// A valid custom element name: a lowercase letter first and a hyphen inside.
fn custom_element(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.contains('-')
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
        })
}

/// The byte after the `>` that ends the tag whose attributes start at `i`,
/// and, when `hole` lies inside one of its attribute values, that
/// attribute's name span and quote.
type HoleValue = Option<(usize, usize, Option<u8>)>;

fn tag_end(bytes: &[u8], mut i: usize, hole: usize) -> Option<(usize, HoleValue)> {
    let mut in_value = None;
    loop {
        while bytes.get(i).is_some_and(|&b| space(b) || b == b'/') {
            i += 1;
        }
        let name_start = i;
        match bytes.get(i)? {
            b'>' => return Some((i + 1, in_value)),
            _ => i += 1,
        }
        while bytes
            .get(i)
            .is_some_and(|&b| !space(b) && !matches!(b, b'/' | b'>' | b'='))
        {
            i += 1;
        }
        let name_end = i;
        while bytes.get(i).copied().is_some_and(space) {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while bytes.get(i).copied().is_some_and(space) {
            i += 1;
        }
        let (start, end, quote) = match *bytes.get(i)? {
            quote @ (b'"' | b'\'') => {
                let start = i + 1;
                let end = start + bytes[start..].iter().position(|&b| b == quote)?;
                i = end + 1;
                (start, end, Some(quote))
            }
            _ => {
                let start = i;
                while bytes.get(i).is_some_and(|&b| !space(b) && b != b'>') {
                    i += 1;
                }
                (start, i, None)
            }
        };
        if (start..end).contains(&hole) {
            in_value = Some((name_start, name_end, quote));
        }
    }
}

/// The start of the end tag that closes the raw text element `name`.
fn end_tag(text: &str, mut i: usize, name: &str) -> Option<usize> {
    loop {
        let at = i + text[i..].find("</")?;
        let after = at + 2 + name.len();
        if text
            .get(at + 2..after)
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name))
            && text
                .as_bytes()
                .get(after)
                .is_none_or(|&b| space(b) || b == b'/' || b == b'>')
        {
            return Some(at);
        }
        i = at + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::{HoleContext, hole_context};

    fn context(template: &str) -> Option<HoleContext<'_>> {
        hole_context(template)
    }

    #[test]
    fn html_vocabulary_is_required() {
        for (template, html) in [
            ("<p>Hi \u{FFFF}</p>", true),
            ("<div class='notice'>\u{FFFF}</div>", true),
            ("<script>var user = \"\u{FFFF}\";</script>", true),
            ("<html><!-- q: \u{FFFF} --><body></body></html>", true),
            ("<svg><text x='1'>\u{FFFF}</text></svg>", true),
            ("<!DOCTYPE html>\u{FFFF}", true),
            ("<script>if (a<b) x = '\u{FFFF}';</script>", true),
            ("<response><msg>\u{FFFF}</msg></response>", false),
            ("<?xml version='1.0'?><p>\u{FFFF}</p>", false),
            ("<soap:Envelope><p>\u{FFFF}</p></soap:Envelope>", false),
            ("<title>\u{FFFF}</title>", false),
            ("<data><time>\u{FFFF}</time></data>", false),
            ("<section>\u{FFFF}</section>", true),
            ("a < b: \u{FFFF}", false),
            ("{\"html\": \"<p>\u{FFFF}</p>\"}", false),
            ("<p>\u{FFFF}", true),
            ("<a href='\u{FFFF}", false),
            ("<!DOCTYPE note SYSTEM 'n.dtd'><p>\u{FFFF}</p>", false),
            ("<![CDATA[\u{FFFF}]]>", false),
            ("<my-card>\u{FFFF}</my-card>", false),
            ("<div><my-card>\u{FFFF}</my-card></div>", true),
        ] {
            assert_eq!(context(template).is_some(), html, "{template}");
        }
    }

    #[test]
    fn attribute_values_carry_their_tag() {
        let template = "<html><meta http-equiv='refresh' content='0;url=\u{FFFF}'></html>";
        assert_eq!(
            context(template),
            Some(HoleContext::Attribute {
                tag: "<meta http-equiv='refresh' content='0;url=\u{FFFF}'>"
            })
        );
        assert_eq!(
            context("<a title=\u{FFFF}>x</a>"),
            Some(HoleContext::Attribute {
                tag: "<a title=\u{FFFF}>"
            })
        );
        assert_eq!(
            context("<!-- <meta http-equiv=refresh content='0;url=\u{FFFF}'> --><p></p>"),
            Some(HoleContext::Markup)
        );
        assert_eq!(
            context("<script>'<a href=\"\u{FFFF}\">'</script>"),
            Some(HoleContext::Markup)
        );
    }
}
