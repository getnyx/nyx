"""Ruby source pairs for synchronous file, HTTP and ActiveRecord reads."""


def _case(name, body, original, replacement, extra=""):
    source = f"def SELF(rows{extra}); {body}; end"
    if source.count(original) != 1:
        raise ValueError(name)
    return name, source, source.replace(original, replacement)


def files():
    read = "File.read(path)"
    loop = "rows.map { |path| " + read + " }"
    yield _case("constant file", loop, read, "File.read('manifest')")
    yield _case("binary", 'rows.each { |id| ::File.binread("data/#{id}") }',
                '"data/#{id}"', "'data/blob', id")
    yield _case("path join", "rows.map { |path| File.read(File.join(base, path)) }",
                "File.join", "compose", ", base")
    yield _case("field", "rows.map { |r| File.binread(r[:path]) }",
                "r[:path]", "transform(r[:path])")
    yield _case("command", "rows.each do |leaf| File.read 'docs/' + leaf end",
                "File.read", "other.read", ", other")
    yield _case("local path", 'rows.map { |id| p = "data/#{id}"; File.read(p) }',
                "File.read", "p = 'index'; File.read")
    yield _case("local results", "out = []; rows.each { |path| out << File.read(path) }; out",
                "rows); out = [];", "rows, out);")
    yield _case("ordered effect", loop, read, "puts path; " + read)
    yield _case("pacing", "for path in rows; File.binread(path); end",
                "binread(path)", "binread(path); sleep(1)")
    yield _case("deferred", "return " + loop, read, "-> { " + read + " }")


def http():
    uri = 'URI("https://example.test/items/#{id}")'
    request = f"Net::HTTP.get({uri})"
    loop = "rows.each { |id| " + request + " }"
    yield _case("constant URL", loop, "#{id}", "index")
    yield _case("fragment", loop.replace("URI(", "::URI.parse("), "items/", "#items/")
    yield _case("response", 'rows.map { |url| ::Net::HTTP.get_response(URI(url)) }',
                "::Net::HTTP", "client", ", client")
    yield _case("encoded key", "rows.map { |r| Net::HTTP.get(URI.parse(" +
                "'https://example.test/?q=' + URI.encode_www_form_component(r[:name]))) }",
                "URI.encode_www_form_component", "transform")
    yield _case("literal host", 'rows.map { |id| Net::HTTP.get("example.test", "/#{id}") }',
                '"/#{id}"', '"/index"')
    yield _case("URI alias", "rows.map { |id| u = " + uri + "; Net::HTTP.get(u) }",
                "Net::HTTP.get", "u = URI('https://example.test/'); Net::HTTP.get")
    yield _case("pacing", loop, request, request + "; limiter.wait", ", limiter")
    yield _case("memoized", loop, request, "cache[id] ||= " + request, ", cache")
    yield _case("deferred", loop, request, "proc { " + request + " }")
    yield _case("batched", loop, "rows.each", "rows.each_slice(10)")


def queries():
    read = "ReadUser.find(id)"
    loop = "rows.each { |id| " + read + " }"
    yield _case("constant key", loop, read, "ReadUser.find(42)")
    yield _case("batch", loop, read, "ReadUser.find([id, 1])")
    yield _case("lazy relation", "rows.map { |id| ReadUser.find_by(id: id) }",
                "find_by", "where")
    yield _case("field", "rows.map { |r| ReadUser.find_by!(id: r[:user_id]) }",
                "id: r", "name: r")
    yield _case("symbol key", "rows.each { |row| ReadUser.find_by(:id => row[0]) }",
                "ReadUser.", "Unknown.")
    yield _case("qualified model", "for id in rows; ::ReadUser.find(id); end",
                "::ReadUser", "collection", ", collection")
    yield _case("local key", "rows.map { |r| key = r[:id]; ReadUser.find(key) }",
                "ReadUser", "key = 7; ReadUser")
    yield _case("block search", loop, read, read + " { |user| user.id == id }")
    yield _case("cache hit", loop, read, "next if cache.key?(id); " + read, ", cache")
    yield _case("deferred", loop, read, "-> { " + read + " }")
