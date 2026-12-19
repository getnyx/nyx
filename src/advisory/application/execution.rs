//! Resolve the operation executed at a Python call site. Passing an API as
//! a worker callback does not execute it on the caller's thread.

use super::{
    HTTP, Index, MAX_DEPTH, Origin, Resolved, SLEEP, blocking_api, children,
    repeated_http_client::{client_declaration, is_awaited},
    unwrap_parentheses,
};
use tree_sitter::Node;

impl<'tree> Index<'_, 'tree> {
    pub(super) fn blocking(&self, call: Node<'tree>) -> Option<&'static str> {
        let scope = self.read_scope(call)?;
        let site = unwrap_parentheses(call.child_by_field_name("function")?)?;
        let name = self.qualified_api(site, scope)?;
        blocking_api(&name)?;
        if name == "time.sleep" {
            return (!self.sleep_patched(site) && self.blocking_delay(call, scope)?)
                .then_some(SLEEP);
        }

        let (owner, method) = name.rsplit_once('.')?;
        if self.direct_http_call_is_patched(site, scope, &name)
            || self.http_namespace_patched(site, owner)
        {
            return None;
        }
        let client = matches!(owner, "requests.Session()" | "httpx.Client()");
        if client {
            self.sync_client(site, owner, scope)?;
        }
        let input = match (owner, method) {
            ("urllib.request", "urlopen") => {
                self.bind_args(arguments(call)?, ["url", "data", "timeout", "context"], 3)?[0]?
            }
            ("requests.Session()", "send") => self.bind_args(
                arguments(call)?,
                [
                    "request",
                    "stream",
                    "timeout",
                    "verify",
                    "cert",
                    "proxies",
                    "allow_redirects",
                ],
                1,
            )?[0]?,
            ("httpx.Client()", "send") => self.bind_args(
                arguments(call)?,
                ["request", "stream", "auth", "follow_redirects"],
                1,
            )?[0]?,
            ("requests" | "requests.api" | "requests.Session()", _) => {
                let args = self.requests_arguments(call, site, &name, client)?;
                if self.requests_rejects_before_send(&args, scope) {
                    return None;
                }
                args.url?
            }
            ("httpx" | "httpx.Client()", _) => self.httpx_arguments(call, !client, method)?.url?,
            _ => return None,
        };
        if let Some(value) = self.literal_binding_value(input, scope) {
            if matches!(
                value.kind(),
                "none"
                    | "integer"
                    | "float"
                    | "true"
                    | "false"
                    | "dictionary"
                    | "list"
                    | "tuple"
                    | "set"
            ) || method == "send" && value.kind() == "string"
            {
                return None;
            }
            if matches!(owner, "httpx" | "urllib.request")
                && let Some(url) = self.literal_string(value)
                && !super::repeated_http_args::absolute_http_url(url)
            {
                return None;
            }
        }
        Some(HTTP)
    }

    fn blocking_delay(&self, call: Node<'tree>, scope: usize) -> Option<bool> {
        let mut args = arguments(call)?;
        let arg = unwrap_parentheses(args.next()?)?;
        if args.next().is_some() {
            return None;
        }
        let value = self.literal_binding_value(arg, scope).unwrap_or(arg);
        if let Some(seconds) = self.integer_literal(value) {
            return Some(seconds > 0);
        }
        Some(match value.kind() {
            "float" => self
                .text(value)
                .replace('_', "")
                .parse::<f64>()
                .is_ok_and(|n| n.is_finite() && n > 0.0),
            "identifier" | "attribute" | "subscript" | "call" | "binary_operator" => true,
            _ => false,
        })
    }

    /// The qualified name alone cannot distinguish an invalid constructor,
    /// a replaced method or a client that has left its context manager.
    fn sync_client(&self, site: Node<'tree>, owner: &str, scope: usize) -> Option<()> {
        if self.tracked_http_client(site, scope, None).is_some() {
            return Some(());
        }
        let receiver = unwrap_parentheses(site.child_by_field_name("object")?)?;
        let constructor = if receiver.kind() == "identifier" {
            let (_, binding) = self.binding(scope, self.text(receiver), receiver.start_byte())?;
            let value = match binding.origin {
                Origin::Parameter(Some(_)) => return Some(()),
                Origin::ClientInitializer(value) | Origin::Alias(value) => value,
                _ => return None,
            };
            client_declaration(value, receiver, false)?;
            unwrap_parentheses(value)?
        } else {
            receiver
        };
        let mut args = arguments(constructor)?.peekable();
        if args.peek().is_none() {
            // Local default clients must pass the tracked-client checks.
            return (receiver == constructor).then_some(());
        }
        if owner != "httpx.Client()" {
            return None;
        }
        self.bind_args(
            args,
            [
                "base_url",
                "timeout",
                "headers",
                "auth",
                "params",
                "cookies",
                "follow_redirects",
                "verify",
                "trust_env",
                "limits",
                "http1",
                "http2",
                "proxy",
                "cert",
                "max_redirects",
            ],
            0,
        )?;
        Some(())
    }

    pub(super) fn async_file_read(&self, call: Node<'tree>) -> Option<Node<'tree>> {
        if !is_awaited(call) {
            return None;
        }
        let scope = self.read_scope(call)?;
        let site = unwrap_parentheses(call.child_by_field_name("function")?)?;
        let Resolved::Qualified(worker) = self.resolve(site, scope, 0)? else {
            return None;
        };
        if !matches!(
            worker.as_str(),
            "asyncio.to_thread" | "asyncio.threads.to_thread"
        ) || self.lexical_patch_matches(site, |target| target == worker)
        {
            return None;
        }
        let mut args = arguments(call)?;
        let callback = unwrap_parentheses(args.next()?)?;
        let resolved = self.resolve(callback, scope, 0);
        let (method, input) = match &resolved {
            Some(Resolved::Qualified(name)) => {
                let method = name.strip_prefix("pathlib.Path.")?;
                let path = unwrap_parentheses(args.next()?)?;
                let input = self.path_input(path, scope, true)?;
                (method, input)
            }
            _ => {
                let method = self.text(callback.child_by_field_name("attribute")?);
                let path = callback.child_by_field_name("object")?;
                (method, self.path_input(path, scope, false)?)
            }
        };
        match method {
            "read_text" => {
                self.bind_args(args, ["encoding", "errors", "newline"], 3)?;
            }
            "read_bytes" if args.next().is_none() => {}
            _ => return None,
        }
        Some(input)
    }

    /// Only the path drives the file read. Encoding and other options
    /// should never establish a dependency on a loop item.
    fn path_input(
        &self,
        mut path: Node<'tree>,
        mut scope: usize,
        explicit: bool,
    ) -> Option<Node<'tree>> {
        for _ in 0..MAX_DEPTH {
            path = unwrap_parentheses(path)?;
            if path.kind() == "call" {
                let Resolved::Qualified(name) =
                    self.resolve(path.child_by_field_name("function")?, scope, 0)?
                else {
                    return None;
                };
                let mut args = arguments(path)?;
                let arg = unwrap_parentheses(args.next()?)?;
                return (name == "pathlib.Path"
                    && args.next().is_none()
                    && !matches!(
                        arg.kind(),
                        "keyword_argument" | "dictionary_splat" | "list_splat"
                    ))
                .then_some(arg);
            }
            if path.kind() != "identifier" {
                return (explicit && matches!(path.kind(), "attribute" | "subscript"))
                    .then_some(path);
            }
            let (owner, binding) = self.binding(scope, self.text(path), path.start_byte())?;
            match binding.origin {
                Origin::Alias(value) | Origin::ClientInitializer(value) => {
                    client_declaration(value, path, false)?;
                    if let Some(ty) = value.parent()?.child_by_field_name("type") {
                        self.path_annotation(ty, owner)?;
                    }
                    path = value;
                    scope = owner;
                }
                Origin::Parameter(Some(ty)) => {
                    self.path_annotation(ty, self.scopes[owner].definition_scope?)?;
                    return Some(path);
                }
                Origin::LoopItem(node) => {
                    // Python evaluates a comprehension's first iterable
                    // outside the scope in which its target is bound.
                    let (container, enclosing) = if node.kind() == "for_in_clause" {
                        (node.parent()?, self.scopes[owner].parent?)
                    } else {
                        (node, owner)
                    };
                    if !container
                        .child_by_field_name("body")?
                        .byte_range()
                        .contains(&path.start_byte())
                    {
                        return None;
                    }
                    self.path_list(node.child_by_field_name("right")?, enclosing, explicit)?;
                    return Some(path);
                }
                Origin::Parameter(None) if explicit => return Some(path),
                _ => return None,
            }
        }
        None
    }

    fn path_annotation(&self, ty: Node<'tree>, defining: usize) -> Option<()> {
        let Resolved::Qualified(name) = self.resolve(ty.named_child(0)?, defining, 0)? else {
            return None;
        };
        (name == "pathlib.Path").then_some(())
    }

    fn path_list(&self, source: Node<'tree>, scope: usize, explicit: bool) -> Option<()> {
        let source = unwrap_parentheses(source)?;
        if source.kind() != "identifier" {
            return None;
        }
        let (owner, binding) = self.binding(scope, self.text(source), source.start_byte())?;
        let (ty, defining) = match binding.origin {
            Origin::Parameter(Some(ty)) => (ty, self.scopes[owner].definition_scope?),
            Origin::Parameter(None) if explicit => return Some(()),
            Origin::Alias(value) | Origin::ClientInitializer(value) => {
                client_declaration(value, source, false)?;
                (value.parent()?.child_by_field_name("type")?, owner)
            }
            _ => return None,
        };
        let generic = ty.named_child(0)?;
        if generic.kind() != "generic_type"
            || self.text(generic.named_child(0)?) != "list"
            || !self.unshadowed_builtin(defining, "list")
        {
            return None;
        }
        let types = generic.named_child(1)?;
        if types.named_child_count() != 1 {
            return None;
        }
        self.path_annotation(types.named_child(0)?, defining)
    }

    fn bind_args<const N: usize>(
        &self,
        args: impl Iterator<Item = Node<'tree>>,
        parameters: [&str; N],
        positional: usize,
    ) -> Option<[Option<Node<'tree>>; N]> {
        let mut bound = [None; N];
        let mut keywords = false;
        for (i, arg) in args.enumerate() {
            let (slot, value) = match arg.kind() {
                "keyword_argument" => {
                    keywords = true;
                    let key = self.text(arg.child_by_field_name("name")?);
                    let index = parameters.iter().position(|&param| key == param)?;
                    (index, arg.child_by_field_name("value")?)
                }
                "list_splat" | "dictionary_splat" => return None,
                _ if !keywords && i < positional => (i, arg),
                _ => return None,
            };
            if bound.get_mut(slot)?.replace(value).is_some() {
                return None;
            }
        }
        Some(bound)
    }
}

fn arguments(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    let args = call.child_by_field_name("arguments")?;
    (args.kind() == "argument_list").then(|| children(args).filter(|arg| !arg.is_extra()))
}

#[cfg(test)]
mod tests {
    use super::super::{PythonReadSites, PythonReads};
    use super::*;

    fn sites(source: &str) -> Vec<(usize, &str)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error(), "invalid Python fixture");
        let bytes = source.as_bytes();
        let sites = PythonReads::new(root, bytes);
        let mut pending = vec![root];
        let mut found = Vec::new();
        while let Some(call) = pending.pop() {
            pending.extend(children(call));
            if call.kind() != "call" {
                continue;
            }
            let line = call.start_position().row + 1;
            if let Some(id) = sites.blocking(call) {
                found.push((line, id));
            }
            if let Some(input) = sites.async_file_read(call) {
                found.push((line, input.utf8_text(bytes).unwrap()));
            }
        }
        found.sort_unstable();
        found
    }

    #[test]
    fn resolved_sleep_and_http_sites_in_helpers_and_coroutines() {
        let found = sites(
            r#"import httpx
from requests import Session as S, post
from urllib.request import urlopen as open_url
from time import sleep as delay

def fetch(url, duration, typed: httpx.Client):
    delay(duration)
    with S() as session:
        session.request("GET", url)
    submit = post
    submit(url, timeout=1)
    open_url(url)
    typed.head(url)
    client = httpx.Client()
    client.put(url)
    with httpx.Client(base_url="https://example.org") as configured:
        configured.get("/path")
    S().get(url)
async def direct(url):
    delay(0.02)
    httpx.get(url)
"#,
        );
        assert_eq!(
            found,
            [
                (7, SLEEP),
                (9, HTTP),
                (11, HTTP),
                (12, HTTP),
                (13, HTTP),
                (15, HTTP),
                (17, HTTP),
                (18, HTTP),
                (20, SLEEP),
                (21, HTTP)
            ]
        );
    }

    #[test]
    fn skips_shadowed_lazy_and_worker_callbacks_but_keeps_eager_arguments() {
        let found = sites(
            r#"import asyncio
import httpx
import time
import requests
from unittest.mock import patch

def shadow(time, url):
    time.sleep(2)
    requests.get(url)
    requests = other
def generate(url):
    yield requests.get(url)
async def job(url, delay=time.sleep(1)):
    await asyncio.to_thread(time.sleep, 1)
    await asyncio.to_thread(lambda: requests.get(url))
    await loop.run_in_executor(None, requests.get, url)
    await asyncio.to_thread(requests.get(url))
    await asyncio.sleep(1)
    with patch("time.sleep"):
        time.sleep(1)
    async with httpx.AsyncClient() as client:
        await client.get(url)
    return (time.sleep(1) for _ in rows)
"#,
        );
        assert_eq!(found, [(17, HTTP)]);
    }

    #[test]
    fn rejects_invalid_arguments_and_unavailable_clients() {
        assert!(
            sites(
                r#"import time
import requests
import httpx
def bad(url, opts):
    time.sleep()
    time.sleep(-1)
    time.sleep(0.0)
    time.sleep("1")
    time.sleep(1, 2)
    time.sleep(seconds=2)
    requests.get("/relative")
    requests.get(url, **opts)
    requests.get(url, headers={" bad": "value"})
    requests.Session(timeout=2).get(url)
    with requests.Session() as session:
        session.mount("https://", adapter)
        session.get(url)
    session.get(url)
    httpx.get()
    httpx.Client().post(url, url=url)
    httpx.get("bad")
"#
            )
            .is_empty()
        );
    }

    #[test]
    fn awaited_file_workers_expose_only_the_resolved_path() {
        let found = sites(
            r#"import asyncio as aio
import pathlib
from asyncio import to_thread as offload
from pathlib import Path as P

async def read(path: P, item, paths, other):
    await offload(path.read_text, encoding=item)
    await aio.to_thread(P(item).read_bytes)
    for entry in paths:
        await offload(pathlib.Path.read_text, entry)
        local = P(entry)
        await offload(local.read_text)
    await offload(P.read_bytes, P(item))
    await offload(other.read_text)
    await offload(path.read_bytes, item)
    await offload(P.read_text)
    offload(path.read_bytes)
    await aio.to_thread(path.write_text, item)
async def shadow(path: P, aio, P, item):
    await aio.to_thread(path.read_text)
    await offload(P(item).read_text)
"#,
        );
        assert_eq!(
            found,
            [
                (7, "path"),
                (8, "item"),
                (10, "entry"),
                (12, "entry"),
                (13, "item")
            ]
        );
    }

    #[test]
    fn bound_loop_callbacks_require_a_proven_path_list() {
        let found = sites(
            r#"from asyncio import to_thread
from pathlib import Path as P
async def read(paths: list[P], strings: list[str], other):
    for path in paths:
        await to_thread(path.read_text)
    for s in strings:
        await to_thread(s.read_text)
    for item in other:
        await to_thread(item.read_bytes)
    for member in paths:
        member = other
        await to_thread(member.read_bytes)
async def shadow(paths: list[other.Path]):
    for path in paths:
        await to_thread(path.read_bytes)
"#,
        );
        assert_eq!(found, [(5, "path")]);
    }

    #[test]
    fn direct_and_bound_file_workers_respect_conflicting_annotations() {
        let found = sites(
            r#"from asyncio import to_thread
import pathlib
from pathlib import Path
async def read(paths: list[pathlib.Path], names: list[str], name: str, data):
    [await to_thread(p.read_bytes) for p in paths]
    [await to_thread(Path.read_text, p) for p in paths]
    [await to_thread(Path.read_bytes, p) for p in names]
    [await to_thread(p.read_text) for p in names]
    [await to_thread(Path(p).read_text) for p in names]
    for s in names:
        await to_thread(Path.read_bytes, s)
    await to_thread(Path.read_text, name)
    text: str = data
    await to_thread(Path.read_text, text)
    strings: list[str] = data
    [await to_thread(Path.read_bytes, p) for p in strings]
    files: list[Path] = data
    [await to_thread(p.read_text) for p in files]
    await to_thread(Path.read_text, data)
"#,
        );
        assert_eq!(
            found,
            [(5, "p"), (6, "p"), (9, "p"), (18, "p"), (19, "data")]
        );
    }
}
