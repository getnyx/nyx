//! A write to a declared C++ standard container stores the argument its
//! overload keeps: the value after an insert position or count, the element
//! arguments of an emplace.  A position or count is never stored, and a
//! project class with the same method names keeps the name-only model.

use nyx_scanner::{labels::Cap, scan_no_index, utils::Config};
use std::fs;

const HEADERS: &str = "#include <cstdio>
#include <cstdlib>
#include <list>
#include <map>
#include <set>
#include <string>
#include <vector>
";

/// Whether a scan of `body` reports input reaching a shell command.
fn command_flow(body: &str) -> bool {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("jobs.cpp"), format!("{HEADERS}{body}")).unwrap();
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    scan_no_index(dir.path(), &cfg).unwrap().iter().any(|f| {
        f.id.starts_with("taint-")
            && f.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & Cap::SHELL_ESCAPE.bits() != 0)
    })
}

#[test]
fn inserted_value_reaches_a_later_read() {
    for (write, read) in [
        ("jobs.insert(jobs.end(), line);", "jobs.back()"),
        ("jobs.insert(jobs.begin(), 2, line);", "jobs.front()"),
        ("jobs.emplace(jobs.end(), line);", "jobs.back()"),
        ("jobs.insert(jobs.end(), {\"date\", line});", "jobs[1]"),
        ("jobs.assign(3, line);", "jobs.at(0)"),
    ] {
        let src = format!(
            "void run(FILE *in) {{
    char line[64];
    if (!fgets(line, sizeof line, in)) return;
    std::vector<const char *> jobs;
    {write}
    system({read});
}}
"
        );
        assert!(command_flow(&src), "{write}");
    }
}

#[test]
fn position_and_count_arguments_are_not_stored() {
    for write in [
        "jobs.insert(jobs.begin() + n, \"date\");",
        "jobs.insert(jobs.begin(), n, \"date\");",
        "jobs.emplace(jobs.begin() + n, \"date\");",
        "jobs.assign(n, \"date\");",
    ] {
        let src = format!(
            "void run(FILE *in) {{
    char line[64];
    if (!fgets(line, sizeof line, in)) return;
    int n = atoi(line);
    std::vector<const char *> jobs;
    jobs.push_back(\"uptime\");
    {write}
    system(jobs.back());
}}
"
        );
        assert!(!command_flow(&src), "{write}");
    }
}

#[test]
fn container_passed_to_another_function_carries_the_inserted_value() {
    let src = |value: &str| {
        format!(
            "using namespace std;
static void run_third(vector<char *> items) {{
    char *cmd = items[2];
    system(cmd);
}}
void collect(FILE *in) {{
    char line[64] = \"date\";
    char fixed[8] = \"date\";
    if (!fgets(line, sizeof line, in)) return;
    vector<char *> items;
    items.insert(items.end(), 1, {value});
    items.insert(items.end(), 1, {value});
    items.insert(items.end(), 1, {value});
    run_third(items);
}}
"
        )
    };
    assert!(command_flow(&src("line")));
    assert!(!command_flow(&src("fixed")));
}

#[test]
fn keyed_and_list_writes_store_their_value() {
    for (decl, write, read) in [
        (
            "std::set<std::string> jobs;",
            "jobs.insert(jobs.end(), std::string(line));",
            "std::string first = *jobs.begin();\n    system(first.c_str());",
        ),
        (
            "std::map<int, std::string> jobs;",
            "jobs.emplace_hint(jobs.end(), 1, line);",
            "system(jobs[1].c_str());",
        ),
        (
            "std::list<std::string> jobs;",
            "jobs.push_front(line);",
            "system(jobs.front().c_str());",
        ),
    ] {
        let src = format!(
            "void run(FILE *in) {{
    char line[64];
    if (!fgets(line, sizeof line, in)) return;
    {decl}
    {write}
    {read}
}}
"
        );
        assert!(command_flow(&src), "{write}");
    }
}

#[test]
fn only_the_container_that_received_the_value_is_tainted() {
    let src = "void run(FILE *in) {
    char line[64];
    if (!fgets(line, sizeof line, in)) return;
    std::vector<const char *> seen;
    std::vector<const char *> jobs;
    seen.insert(seen.end(), line);
    jobs.insert(jobs.end(), \"date\");
    system(jobs.back());
}
";
    assert!(!command_flow(src));
}

#[test]
fn project_class_with_container_method_names_keeps_its_model() {
    // `Queue` is not a standard container, so `insert` keeps the
    // name-only model, which stores the first argument.
    let src = |args: &str| {
        format!(
            "class Queue {{
public:
    void insert(const char *a, const char *b);
    const char *back();
}};
void run(FILE *in) {{
    char line[64];
    if (!fgets(line, sizeof line, in)) return;
    Queue jobs;
    jobs.insert({args});
    system(jobs.back());
}}
"
        )
    };
    assert!(command_flow(&src("line, \"date\"")));
    assert!(!command_flow(&src("\"date\", line")));
}

#[test]
fn clearing_a_container_drops_what_it_held() {
    let src = |first: &str, second: &str| {
        format!(
            "void run(FILE *in) {{
    char line[64];
    if (!fgets(line, sizeof line, in)) return;
    std::vector<const char *> jobs;
    jobs.push_back({first});
    jobs.clear();
    jobs.insert(jobs.end(), {second});
    system(jobs.back());
}}
"
        )
    };
    assert!(!command_flow(&src("line", "\"date\"")));
    assert!(command_flow(&src("\"date\"", "line")));
}
