"""Paired C read fixtures. The generated C is syntax checked only."""

HEADERS = """#include <stdio.h>
#include <curl/curl.h>
#include <sqlite3.h>
"""


def stubs(root):
    """Local declarations for clang -fsyntax-only, outside the scanned source."""
    (root / "curl").mkdir(exist_ok=True)
    (root / "curl" / "curl.h").write_text("""
typedef void CURL;
enum { CURLOPT_URL, CURLOPT_PROTOCOLS_STR, CURLOPT_HTTPGET, CURLOPT_POST,
       CURLOPT_CUSTOMREQUEST, CURLOPT_WRITEDATA };
CURL *curl_easy_init(void);
int curl_easy_setopt(CURL *, int, ...);
int curl_easy_perform(CURL *);
void curl_easy_cleanup(CURL *);
""")
    (root / "sqlite3.h").write_text("""
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef void (*sqlite3_destructor_type)(void *);
#define SQLITE_STATIC ((sqlite3_destructor_type)0)
#define SQLITE_TRANSIENT ((sqlite3_destructor_type)-1)
int sqlite3_prepare_v2(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
int sqlite3_bind_text(sqlite3_stmt *, int, const char *, int, sqlite3_destructor_type);
int sqlite3_bind_int(sqlite3_stmt *, int, int);
int sqlite3_bind_int64(sqlite3_stmt *, int, long long);
int sqlite3_step(sqlite3_stmt *);
int sqlite3_reset(sqlite3_stmt *);
int sqlite3_finalize(sqlite3_stmt *);
""")


def _case(name, source, original, replacement):
    if source.count(original) != 1:
        raise ValueError(name)
    return name, source, source.replace(original, replacement)


def _loop(params, body, setup="", finish=""):
    return (f"void SELF({params}, size_t n) {{ {setup}"
            f"for (size_t i = 0; i < n; ++i) {{ {body} }} {finish}}}")


def files():
    op = 'FILE *f = fopen(paths[i], "r");'
    read = op + " if (f) { fgetc(f); fclose(f); }"
    scan = _loop("const char **paths", read)
    yield _case("fixed path", scan, "paths[i]", '"manifest"')
    yield _case("binary mode", scan.replace('"r"', '"rb"'), '"rb"', '"wb"')
    yield _case("update mode", scan, '"r"', '"r+"')
    yield _case("constant index", _loop("const char **paths", op + " if (f) fclose(f);"),
                "paths[i]", "paths[0]")
    alias = "const char *p = paths[i]; " + read.replace("paths[i]", "p")
    yield _case("alias", _loop("const char **paths", alias), "FILE *f", 'p = "fixed"; FILE *f')
    yield _case("ordered output", scan, "fgetc(f);", "putchar(fgetc(f));")
    yield _case("cache", _loop("const char **paths, const int *seen", read),
                op, "if (seen[i]) continue; " + op)
    yield _case("early exit", scan, "fclose(f);", "fclose(f); break;")
    yield _case("shared stream", scan, "FILE *f", "static FILE *f; f")
    yield _case("small bound", scan, "i < n", "i < 4")


def http():
    init = "CURL *h = curl_easy_init(); "
    protocols = 'curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https"); '
    get = "curl_easy_setopt(h, CURLOPT_HTTPGET, 1L); "
    url = "curl_easy_setopt(h, CURLOPT_URL, urls[i]); "
    send = "curl_easy_perform(h);"
    close = "curl_easy_cleanup(h);"
    params = "const char **urls"
    scan = _loop(params, init + protocols + url + send + " " + close)
    shared = _loop(params, url + send, init + protocols + get, close)
    yield _case("fixed URL", scan, "urls[i]", '"https://example.test/"')
    yield _case("non-HTTP protocol", scan, '"https"', '"file"')
    yield _case("method", shared, "CURLOPT_HTTPGET", "CURLOPT_POST")
    yield _case("custom method", scan, send,
                'curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, "PUT"); ' + send)
    yield _case("set only", scan, send, "")
    yield _case("unrestricted handle", shared, protocols, "")
    yield _case("URL overwritten", shared, send, url.replace("urls[i]", "urls[0]") + send)
    yield _case("cache", _loop(params + ", int *seen", url + send, init + protocols, close),
                url, "if (seen[i]) continue; " + url)
    alias = "const char *u = urls[i]; " + url.replace("urls[i]", "u") + send
    yield _case("URL alias", _loop(params, alias, init + protocols, close),
                "urls[i]", "urls[0]")
    yield _case("option only", scan.replace('"https"', '"http,https"'),
                url, 'curl_easy_setopt(h, CURLOPT_URL, "https://example.test/"); '
                'curl_easy_setopt(h, CURLOPT_WRITEDATA, urls[i]); ')


def queries():
    def lookup(bind, *, predicate="id=?", keys="const int *keys", fresh=False):
        setup = ('sqlite3_stmt *s = NULL; sqlite3_prepare_v2(db, "SELECT name FROM people '
                 f'WHERE {predicate}", -1, &s, NULL); ')
        step = bind + " sqlite3_step(s); "
        close = "sqlite3_finalize(s);"
        params = f"sqlite3 *db, {keys}"
        if fresh:
            return _loop(params, setup + step + close)
        return _loop(params, step + "sqlite3_reset(s);", setup, close)

    bind = "sqlite3_bind_int(s, 1, keys[i]);"
    scan = lookup(bind)
    yield _case("fixed key", scan, "keys[i]", "keys[0]")
    yield _case("wrong slot", scan, "s, 1, keys", "s, 2, keys")
    yield _case("batch", scan, "id=?", "id IN (?)")
    yield _case("pagination", lookup(bind, predicate="id=? ORDER BY name LIMIT 1"),
                "id=? ORDER BY name LIMIT 1", "active=1 ORDER BY name LIMIT ?")
    yield _case("missing binding", scan, "id=?", "tenant=? AND id=?")
    yield _case("no execution", lookup(bind, fresh=True), "sqlite3_step(s);", "")
    yield _case("duplicate binding", scan, bind, bind + " sqlite3_bind_int(s, 1, 42);")
    yield _case("no reset", scan, "sqlite3_reset(s);", "")
    yield _case("non-select", lookup(bind.replace("_int(", "_int64("), fresh=True),
                "SELECT name FROM", "DELETE FROM")
    text = "sqlite3_bind_text(s, 1, keys[i], -1, SQLITE_TRANSIENT);"
    yield _case("text length", lookup(text, keys="const char **keys"),
                "keys[i], -1", "keys[i], 0")
