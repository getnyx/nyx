"""PHP source pairs for file, HTTP and PDO read qualification."""


def _case(name, body, original, replacement, extra=""):
    source = f"function SELF(array $rows{extra}) {{ {body} }}"
    if source.count(original) != 1:
        raise ValueError(name)
    return name, source, source.replace(original, replacement)


def files():
    loop = "foreach ($rows as $id) "
    read = r"\file_get_contents('/docs/' . $id);"
    yield _case("absolute path", loop + read, ". $id", ". 'fixed'")
    yield _case("relative path", loop + r'\file_get_contents("./pages/$id.txt");',
                '"./pages/$id.txt"', "$id")
    yield _case("directory constant", loop + r"\file_get_contents(__DIR__ . '/' . $id);",
                "__DIR__ . '/'", "'php://filter/'")
    yield _case("subscript", loop + r"\file_get_contents('docs/' . $id['name']);",
                "$id['name']", "'manifest'")
    yield _case("indexed array", r"for ($i = 0; $i < \count($rows); $i++) "
                r"\file_get_contents('../' . $rows[$i]);", "$rows[$i]", "$rows[0]")
    yield _case("path alias", loop + r"{ $p = '/docs/' . $id; \file_get_contents($p); }",
                r"\file_get_contents", r"$p = '/fixed'; \file_get_contents")
    yield _case("pacing", loop + "{ " + read + " }", read, read + r" \usleep(20);")
    yield _case("cache", loop + "{ " + read + " }", read,
                "if (isset($cache[$id])) continue; " + read, ", array $cache")
    collect = loop + "$out[] = " + read + " return $out;"
    yield _case("fresh output", "$out = []; " + collect,
                "$rows) { $out = [];", "$rows, array &$out) {")
    yield _case("ordered effect", "$out = []; " + loop + "{ $v = " + read +
                " $out[] = $v; } return $out;", "$out[]", "echo $v; $out[]")


def http():
    loop = "foreach ($rows as $id) "
    read = r"\file_get_contents('https://example.test/items/' . $id);"
    yield _case("constant URL", loop + read, ". $id", ". 'fixed'")
    yield _case("context", loop + r'\file_get_contents("https://example.test/$id", false);',
                "false)", "false, $context)", ", $context")
    yield _case("fragment", loop + r'\file_get_contents("http://example.test/?id=$id");',
                "?id=", "#id=")
    yield _case("encoded key", loop + r"\file_get_contents('https://example.test/' . \rawurlencode($id));",
                r"\rawurlencode", "transform")
    yield _case("indexed array", r"for ($i = 0; $i < \count($rows); ++$i) " +
                read.replace("$id", "$rows[$i]"), "$rows[$i]", "$rows[0]")
    yield _case("URL alias", loop + r"{ $u = 'https://example.test/' . $id; \file_get_contents($u); }",
                r"\file_get_contents", r"$u = 'https://example.test/'; \file_get_contents")
    yield _case("pacing", "$base = 'https://example.test/'; " + loop +
                r"{ \file_get_contents($base . $id); }", r"\file_get_contents",
                r"\sleep(1); \file_get_contents")
    yield _case("coalescing", loop + r"\FILE_GET_CONTENTS('http://example.test/' . $id);",
                r"\FILE_GET_CONTENTS", r"$cache[$id] ??= \FILE_GET_CONTENTS", ", array $cache")
    yield _case("deferred", loop + "$body = " + read, read, "fn() => " + read)
    yield _case("batches", loop + read.replace(". $id", ". $id[0]"),
                "foreach ($rows", r"foreach (\array_chunk($rows, 10)")


def queries():
    def lookup(name, predicate, values, original, replacement):
        return _case(name, f"$q = $db->prepare('SELECT name FROM people WHERE {predicate}'); "
                     f"foreach ($rows as $id) $q->execute({values});",
                     original, replacement, r", \PDO $db")

    yield lookup("position", "id=?", "[$id]", "[$id]", "[7]")
    yield lookup("locked rows", "id=:key", "['key' => $id]", "id=:key", "id=:key FOR UPDATE")
    yield lookup("batch", "id=?", "array($id)", "id=?", "id IN (?)")
    yield lookup("pagination", "id=? ORDER BY name LIMIT 1", "[$id]",
                 "id=? ORDER BY name LIMIT 1", "active=1 ORDER BY name LIMIT ?")
    yield lookup("binding count", "tenant=? AND id=?", "[1, $id]", "[1, $id]", "[$id]")
    yield lookup("named key", "id=:key AND tenant=:tenant",
                 "['tenant' => 7, ':key' => $id]", "':key'", "':other'")
    yield lookup("duplicate key", "code=:key", "['key' => $id['code']]",
                 "=> $id['code']", "=> $id['code'], 'key' => 7")
    yield _case("statement type", r"$db = new \PDO('sqlite:test.db'); "
                "$q = $db->prepare('SELECT code FROM t WHERE id=?'); "
                "foreach ($rows as $id) $q->execute([$id]);", r"\PDO", "Other")
    yield lookup("no execution", "id=? LIMIT 1", "[$id]", "$q->execute([$id])", "$q->bindValue(1, $id)")
    yield _case("SQL alias", "$sql = 'SELECT name FROM people WHERE id=?'; "
                "foreach ($rows as $id) { $q = $db->prepare($sql); $q->execute([$id]); }",
                "SELECT name FROM", "DELETE FROM", r", \PDO $db")
