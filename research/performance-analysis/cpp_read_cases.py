"""Paired C++17 read checks. Clang uses the same curl and SQLite stubs as C."""

from c_read_cases import stubs as stubs

HEADERS = """#include <fstream>
#include <string>
#include <vector>
#include <curl/curl.h>
#include <sqlite3.h>
"""


def _case(name, source, original, replacement):
    if source.count(original) != 1:
        raise ValueError(name)
    return name, source, source.replace(original, replacement)


def _loop(item, body, before="", after="", *, element="std::string", params=""):
    return (f"void SELF({params}const std::vector<{element}>& rows) {{ {before}"
            f"for ({item} : rows) {{ {body} }} {after}}}")


def files():
    def read(body):
        return _loop("const auto& path", body)

    opened = "std::ifstream f(path);"
    binary = "std::ifstream f{path, std::ios::binary};"
    explicit = "std::ifstream f; f.open(path); f.peek(); f.close();"
    yield _case("constant path", read(opened), "f(path)", 'f("manifest")')
    yield _case("function declaration", read(opened), "f(path)", "f(std::string)")
    yield _case("output stream", read("std::ifstream f{path};"), "ifstream", "ofstream")
    yield _case("write mode", read(binary), "::binary", "::out")
    yield _case("shared stream", read(binary + " f.get();"), "std::ifstream", "static std::ifstream")
    yield _case("ordered output", read(opened + " f.get();"), "f.get();",
                "std::ofstream out{\"log\"}; out.put(f.get());")
    yield _case("early exit", read(opened + " if (f) f.get();"), "f.get();", "break;")
    yield _case("conditional open", read(explicit), "f.open", "if (!path.empty()) f.open")
    yield _case("no open", read(explicit), "f.open(path); ", "")
    yield _case("C string", read("std::ifstream f(path.c_str(), std::ios::in);"),
                "path.c_str()", "rows.front().c_str()")


def http():
    init = "CURL *h = curl_easy_init(); "
    protocols = 'curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https"); '
    get = "curl_easy_setopt(h, CURLOPT_HTTPGET, 1L); "
    url = "curl_easy_setopt(h, CURLOPT_URL, url.c_str()); "
    send = "curl_easy_perform(h);"
    close = "curl_easy_cleanup(h);"
    item = "const auto& url"
    fresh = _loop(item, init + protocols + url + send + " " + close)
    shared = _loop(item, url + send, init + protocols + get, close)
    yield _case("constant URL", fresh, "url.c_str()", '"https://example.test/"')
    yield _case("non-HTTP protocol", fresh, '"https"', '"ftp"')
    yield _case("method", shared, "CURLOPT_HTTPGET", "CURLOPT_POST")
    yield _case("custom method", fresh, send,
                'curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, "PUT"); ' + send)
    yield _case("no transfer", fresh.replace("CURL *", "auto *"), send, "")
    yield _case("unrestricted handle", shared, protocols, "")
    yield _case("overwritten URL", shared, send,
                'curl_easy_setopt(h, CURLOPT_URL, "https://example.test/"); ' + send)
    yield _case("conditional transfer", shared, send, "if (!url.empty()) " + send)
    yield _case("wrong option", fresh.replace('"https"', '"http,https"'), url,
                'curl_easy_setopt(h, CURLOPT_URL, "https://example.test/"); '
                'curl_easy_setopt(h, CURLOPT_WRITEDATA, url.c_str()); ')
    yield _case("integer as URL", shared.replace(".c_str()", ".data()"), ".data()", ".size()")


def queries():
    def lookup(bind, element="int", fresh=False):
        setup = ('sqlite3_stmt *s = nullptr; sqlite3_prepare_v2(db, "SELECT name FROM people '
                 'WHERE id=?", -1, &s, nullptr); ')
        step = bind + " sqlite3_step(s); "
        close = "sqlite3_finalize(s);"
        item = "int key" if element == "int" else "const auto& key"
        if fresh:
            return _loop(item, setup + step + close, element=element, params="sqlite3 *db, ")
        return _loop(item, step + "sqlite3_reset(s);", setup, close,
                     element=element, params="sqlite3 *db, ")

    bind = "sqlite3_bind_int(s, 1, key);"
    shared = lookup(bind)
    fresh = lookup(bind.replace("_int(", "_int64("), fresh=True)
    yield _case("constant key", shared, ", key)", ", 42)")
    yield _case("wrong slot", shared, "s, 1,", "s, 2,")
    yield _case("batch", shared, "id=?", "id IN (?)")
    yield _case("pagination", shared, "id=?", "active=1 LIMIT ?")
    yield _case("missing binding", fresh, "id=?", "tenant=? AND id=?")
    yield _case("no execution", fresh, "sqlite3_step(s);", "")
    yield _case("duplicate binding", shared, bind, bind + " sqlite3_bind_int(s, 1, 42);")
    yield _case("no reset", shared, "sqlite3_reset(s);", "")
    yield _case("non-select", fresh, "SELECT name FROM", "DELETE FROM")
    text = "sqlite3_bind_text(s, 1, key.c_str(), -1, SQLITE_TRANSIENT);"
    yield _case("text length", lookup(text, "std::string"), "c_str(), -1", "c_str(), 0")
