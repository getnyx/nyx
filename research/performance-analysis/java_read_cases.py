"""Paired Java sources for synchronous file, HTTP and JDBC read qualification."""


def _method(params, body, result="void"):
    return f"static {result} SELF({params}) throws Exception {{ {body} }}"


def _case(name, params, body, original, replacement, result="void"):
    source = _method(params, body, result)
    if source.count(original) != 1:
        raise ValueError(name)
    return name, source, source.replace(original, replacement)


def files():
    yield _case("bytes", "Path[] rows, Path fixed",
                "for (Path p : rows) Files.readAllBytes(p);",
                "(p)", "(fixed)")
    yield _case("indexed array", "String[] rows",
                "for (int i = 0; i < rows.length; ++i) "
                "java.nio.file.Files.readString(Path.of(rows[i]), StandardCharsets.UTF_8);",
                "rows[i]", "rows[0]")
    yield _case("indexed list", "List<Path> rows",
                "for (int i = 0; i < rows.size(); i++) Files.readAllLines(rows.get(i));",
                "get(i)", "get(0)")
    yield _case("path alias", "List<String> rows",
                'for (var name : rows) { Path p = Paths.get("data", name); Files.size(p); }',
                '"data", name', '"data", "fixed"')
    yield _case("metadata", "Path[] rows",
                "for (var p : rows) { Files.getLastModifiedTime(p); }",
                "Files.", "Thread.sleep(1); Files.")
    yield _case("resolved child", "String[] rows, Path base",
                "for (String name : rows) Files.readString(base.resolve(name));",
                "resolve(name)", 'resolve("manifest")')
    yield _case("cache guard", "List<Path> rows, Map<Path, String> cache",
                "for (Path p : rows) { Files.readString(p); }",
                "Files.", "if (cache.containsKey(p)) continue; Files.")
    yield ("charset only",
           _method("Path[] rows", "for (var p : rows) Files.readString(p, StandardCharsets.UTF_8);"),
           _method("java.nio.charset.Charset[] rows, Path fixed", "for (var c : rows) Files.readString(fixed, c);"))
    collect = "for (var p : rows) out.add(Files.readAllBytes(p)); return out;"
    yield ("fresh output",
           _method("List<Path> rows", "var out = new ArrayList<byte[]>(rows.size()); " + collect, "List<byte[]>"),
           _method("List<Path> rows, List<byte[]> out", collect, "List<byte[]>"))
    yield _case("ordered effect", "Path[] rows",
                "var out = new ArrayList<String>(); "
                "for (var p : rows) { String s = Files.readString(p); out.add(s); } return out;",
                "out.add(s)", "System.out.println(s); out.add(s)", "List<String>")


def http():
    params = "URI[] rows, HttpClient client"
    handler = "HttpResponse.BodyHandlers.ofString()"
    request = "HttpRequest.newBuilder(uri).build()"
    send = f"client.send({request}, {handler});"
    loop = "for (URI uri : rows) "
    yield _case("async send", params, loop + send, "client.send", "client.sendAsync")
    yield _case("explicit GET", params, loop + send.replace("(uri)", "().uri(uri).GET()"),
                ".GET()", ".DELETE()")
    yield _case("constructed client", "URI[] rows",
                "var client = HttpClient.newHttpClient(); " + loop + send,
                ".build()", ".POST(HttpRequest.BodyPublishers.noBody()).build()")
    yield _case("request alias", params,
                loop + f"{{ var req = {request}; client.send(req, {handler}); }}",
                "client.send", "Thread.sleep(1); client.send")
    yield _case("last URI", params + ", URI fixed",
                loop + send.replace("(uri)", "(fixed).uri(uri)"),
                "(fixed).uri(uri)", "(uri).uri(fixed)")
    yield _case("header only", "String[] rows, HttpClient client, URI fixed",
                "for (var key : rows) client.send(HttpRequest.newBuilder(URI.create(key))"
                f'.header("X-Key", key).build(), {handler});',
                "URI.create(key)", "fixed")
    yield _case("URI alias", "List<String> rows, HttpClient client",
                'for (String id : rows) { URI uri = new URI("https://example.test/" + id); ' + send + " }",
                "URI uri =", 'id = "fixed"; URI uri =')
    yield _case("client factory", "String[] rows, URI base",
                "var client = HttpClient.newBuilder().build(); for (var name : rows) " +
                send.replace("(uri)", "(base.resolve(name))"),
                "resolve(name)", 'resolve("fixed")')
    yield _case("cached URI", params + ", Map<URI, String> cache",
                loop + "{ " + send + " }", "client.send", "if (cache.containsKey(uri)) continue; client.send")
    yield _case("indexed URL", "List<URI> rows, HttpClient client",
                "for (int i = 0; i < rows.size(); i++) " + send.replace("(uri)", "(rows.get(i))"),
                "get(i)", "get(0)")


def queries():
    def lookup(name, kind, predicate, bind, original, replacement, execute="q.executeQuery();"):
        return _case(name, f"{kind}[] rows, Connection db",
                     f'try (var q = db.prepareStatement("SELECT name FROM users WHERE {predicate}")) {{ '
                     f"for (var id : rows) {{ {bind} {execute} }} }}", original, replacement)

    key = "q.setInt(1, id);"
    yield lookup("constant key", "int", "id=?", key, "(1, id)", "(1, 7)")
    yield lookup("locked rows", "long", "id=?", "q.setLong(1, id);",
                 "id=?", "id=? FOR UPDATE", "q.executeQuery().close();")
    yield lookup("bulk lookup", "String", "code=?", "q.setString(1, id);",
                 "code=?", "code IN (?)")
    yield lookup("pagination", "int", "active=1 AND id=? ORDER BY name LIMIT 1", key,
                 "AND id=? ORDER BY name LIMIT 1", "ORDER BY name LIMIT 1 OFFSET ?")
    yield lookup("overwritten key", "String", "name=? AND active=1", "q.setNString(1, id);",
                 "q.executeQuery()", 'q.setNString(1, "fixed"); q.executeQuery()')
    yield lookup("two positions", "int", "tenant=? AND id=?",
                 'q.setInt(2, id); q.setString(1, "local");', "(2, id)", "(2, 7)",
                 "try (ResultSet rs = q.executeQuery()) { rs.next(); }")
    yield lookup("no execution", "short", "id=? LIMIT 1", "q.setShort(1, id);",
                 "q.executeQuery();", "q.addBatch();")
    yield lookup("conditional setter", "long", "id=? ORDER BY name", "q.setObject(1, id);",
                 "q.setObject(1, id);", "if (id > 0) q.setObject(1, id); else q.setObject(1, 7);")
    yield _case("SQL alias", "List<String> rows, Connection db",
                'String sql = "SELECT name FROM users WHERE code=?"; '
                "for (var code : rows) { var q = db.prepareStatement(sql); "
                "q.setString(1, code); ResultSet rs = q.executeQuery(); rs.close(); q.close(); }",
                "code=?", "code=? FOR UPDATE")
    yield _case("statement identity", "int[] rows, Connection db",
                'String sql = "SELECT name FROM users WHERE id=?"; '
                "try (PreparedStatement q = db.prepareStatement(sql); var other = db.prepareStatement(sql)) { "
                "other.setInt(1, 7); for (int id : rows) { q.setInt(1, id); q.executeQuery(); } }",
                "q.executeQuery()", "other.executeQuery()")
