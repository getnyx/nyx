//! C++ references: a local reference names its referent, and a function
//! writes its caller's object through a reference parameter.

use nyx_scanner::{labels::Cap, scan_no_index, utils::Config};
use std::fs;

/// Whether scanning `files` reports a command-injection taint flow.
fn command_flow(files: &[(&str, &str)]) -> bool {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        fs::write(dir.path().join(name), text).unwrap();
    }
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &cfg).unwrap();
    findings.iter().any(|f| {
        f.id.starts_with("taint-")
            && f.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & Cap::SHELL_ESCAPE.bits() != 0)
    })
}

fn one(text: &str) -> bool {
    command_flow(&[("main.cpp", text)])
}

#[test]
fn read_through_local_reference_sees_later_write() {
    assert!(one(r#"#include <stdio.h>
#include <stdlib.h>
void run() {
    char *cmd;
    char *&view = cmd;
    char line[100] = "";
    cmd = line;
    fgets(cmd, 100, stdin);
    system(view);
}
"#));
    // The reference names another object.
    assert!(!one(r#"#include <stdio.h>
#include <stdlib.h>
void run() {
    char line[100] = "";
    char safe[8] = "ls";
    char *cmd = line;
    char *fixed = safe;
    char *&view = fixed;
    fgets(cmd, 100, stdin);
    system(view);
}
"#));
}

#[test]
fn write_through_local_reference_reaches_referent() {
    assert!(one(r#"#include <stdio.h>
#include <stdlib.h>
void run() {
    char line[100] = "";
    char *cmd = NULL;
    char *&slot = cmd;
    slot = line;
    fgets(slot, 100, stdin);
    system(cmd);
}
"#));
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
void run() {
    std::string cmd;
    std::string &alias = cmd;
    std::getline(std::cin, alias);
    system(cmd.c_str());
}
"#));
    // Overwriting through the reference replaces the referent's value.
    assert!(!one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
void run() {
    std::string cmd;
    std::string &alias = cmd;
    std::getline(std::cin, cmd);
    alias = "ls";
    system(cmd.c_str());
}
"#));
}

#[test]
fn replacement_through_referent_name_reaches_reference() {
    assert!(!one(r#"#include <stdio.h>
#include <stdlib.h>
void run() {
    char line[100] = "";
    char fixed[8] = "ls";
    char *cmd = line;
    char *&view = cmd;
    fgets(cmd, 100, stdin);
    cmd = fixed;
    system(view);
}
"#));
}

#[test]
fn inner_declaration_initialised_from_reference_reads_referent() {
    assert!(one(r#"#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void run() {
    char buffer[100] = "";
    char *data = buffer;
    char *&dataRef = data;
    size_t len = strlen(data);
    fgets(data + len, (int)(100 - len), stdin);
    {
        char *data = dataRef;
        system(data);
    }
}
"#));
    assert!(!one(r#"#include <stdio.h>
#include <stdlib.h>
void run() {
    char buffer[100] = "";
    char fixed[8] = "ls";
    char *data = buffer;
    char *&dataRef = data;
    fgets(buffer, 100, stdin);
    data = fixed;
    {
        char *data = dataRef;
        system(data);
    }
}
"#));
}

#[test]
fn const_and_temporary_references_change_nothing() {
    assert!(!one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void log_line(const std::string &label) {
    std::string scratch;
    std::getline(std::cin, scratch);
    std::cout << label.size() << scratch.size() << std::endl;
}
void run() {
    std::string cmd = "ls";
    log_line(cmd);
    system(cmd.c_str());
}
"#));
    assert!(!one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
void run() {
    std::string input;
    std::getline(std::cin, input);
    const std::string &fixed = std::string("ls");
    system(fixed.c_str());
}
"#));
}

const FILL: &str = r#"#include <stdio.h>
void read_into(char *&out) {
    fgets(out, 100, stdin);
}
"#;

const FILL_CALLER: &str = r#"#include <stdlib.h>
void read_into(char *&out);
void run() {
    char line[100] = "";
    char *cmd = line;
    read_into(cmd);
    system(cmd);
}
"#;

#[test]
fn reference_parameter_write_reaches_caller() {
    assert!(command_flow(&[(
        "main.cpp",
        &format!("{FILL}{FILL_CALLER}")
    )]));
    assert!(command_flow(&[
        ("fill.cpp", FILL),
        ("main.cpp", FILL_CALLER)
    ]));
    assert!(one(r#"#include <stdio.h>
#include <stdlib.h>
static char input_line[100];
static void pick_line(char *&out) {
    fgets(input_line, 100, stdin);
    out = input_line;
}
void run() {
    char *cmd = (char *)"ls";
    pick_line(cmd);
    system(cmd);
}
"#));
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void read_command(std::string &out) {
    std::getline(std::cin, out);
}
void run() {
    std::string cmd;
    read_command(cmd);
    system(cmd.c_str());
}
"#));
}

#[test]
fn reference_parameter_written_on_one_branch_reaches_caller() {
    assert!(one(r#"#include <stdio.h>
#include <stdlib.h>
static void maybe_read(char *&out, int interactive) {
    if (interactive) {
        fgets(out, 100, stdin);
    }
}
void run(int interactive) {
    char line[100] = "ls";
    char *cmd = line;
    maybe_read(cmd, interactive);
    system(cmd);
}
"#));
}

#[test]
fn reference_parameter_left_alone_stays_clean() {
    assert!(!one(r#"#include <stdio.h>
#include <stdlib.h>
static void count_input(char *&out, int *n) {
    char scratch[100];
    if (fgets(scratch, 100, stdin) != NULL) {
        *n = 1;
    }
    (void)out;
}
void run() {
    char line[8] = "ls";
    char *cmd = line;
    int n = 0;
    count_input(cmd, &n);
    system(cmd);
}
"#));
}

#[test]
fn tainted_argument_reaches_sink_through_reference_parameter() {
    assert!(one(r#"#include <stdio.h>
#include <stdlib.h>
static void execute(char *&cmd) {
    system(cmd);
}
void run() {
    char line[100] = "";
    char *cmd = line;
    fgets(cmd, 100, stdin);
    execute(cmd);
}
"#));
}

#[test]
fn reference_parameter_given_a_number_stays_clean() {
    assert!(!one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void read_count(std::string &out) {
    std::string line;
    std::getline(std::cin, line);
    out = std::to_string(atoi(line.c_str()));
}
void run() {
    std::string cmd = "ls";
    read_count(cmd);
    system(cmd.c_str());
}
"#));
}

#[test]
fn branch_check_through_reference_matches_check_on_referent() {
    let direct = r#"#include <iostream>
#include <string>
#include <stdlib.h>
int run() {
    std::string cmd;
    std::getline(std::cin, cmd);
    if (cmd != "ls" && cmd != "date") {
        return 1;
    }
    return system(cmd.c_str());
}
"#;
    let checked_through_reference = r#"#include <iostream>
#include <string>
#include <stdlib.h>
int run() {
    std::string cmd;
    std::getline(std::cin, cmd);
    std::string &view = cmd;
    if (view != "ls" && view != "date") {
        return 1;
    }
    return system(cmd.c_str());
}
"#;
    let used_through_reference = r#"#include <iostream>
#include <string>
#include <stdlib.h>
int run() {
    std::string cmd;
    std::getline(std::cin, cmd);
    std::string &view = cmd;
    if (cmd != "ls" && cmd != "date") {
        return 1;
    }
    return system(view.c_str());
}
"#;
    // Only the static build proves the allow-list; the default build
    // reports all three alike.
    #[cfg(not(feature = "dynamic"))]
    assert!(!one(direct));
    assert_eq!(one(checked_through_reference), one(direct));
    assert_eq!(one(used_through_reference), one(direct));
}

const LOAD: &str = r#"#include <iostream>
#include <string>
void load_line(std::string &dst) {
    std::getline(std::cin, dst);
}
"#;

const LOAD_CALLER: &str = r#"#include <stdlib.h>
#include <string>
void load_line(std::string &dst);
int run() {
    std::string line = "uptime";
    std::string kept = line;
    load_line(line);
    return system(SINK_ARG.c_str());
}
"#;

#[test]
fn copy_taken_before_reference_write_keeps_its_value() {
    // A copy of a string is another object: the call writes only `line`.
    assert!(!one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void load_line(std::string &dst) {
    std::getline(std::cin, dst);
}
int run() {
    std::string line = "uptime";
    std::string kept = line;
    load_line(line);
    return system(kept.c_str());
}
"#));
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void load_line(std::string &dst) {
    std::getline(std::cin, dst);
}
int run() {
    std::string line = "uptime";
    std::string kept = line;
    load_line(line);
    return system(line.c_str());
}
"#));
    // The same through a member function and through a parameter flow.
    assert!(!one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
class Reader {
public:
    void next(std::string &dst) { std::getline(std::cin, dst); }
};
int run(Reader &reader) {
    std::string line = "uptime";
    std::string kept = line;
    reader.next(line);
    return system(kept.c_str());
}
"#));
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
class Reader {
public:
    void next(std::string &dst) { std::getline(std::cin, dst); }
};
int run(Reader &reader) {
    std::string line = "uptime";
    std::string kept = line;
    reader.next(line);
    return system(line.c_str());
}
"#));
    assert!(!one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void assign(const std::string &src, std::string &dst) {
    dst = src;
}
int run() {
    std::string input;
    std::getline(std::cin, input);
    std::string line = "uptime";
    std::string kept = line;
    assign(input, line);
    return system(kept.c_str());
}
"#));
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void assign(const std::string &src, std::string &dst) {
    dst = src;
}
int run() {
    std::string input;
    std::getline(std::cin, input);
    std::string line = "uptime";
    std::string kept = line;
    assign(input, line);
    return system(line.c_str());
}
"#));
    // Defined in another file and declared here.
    assert!(!command_flow(&[
        ("load.cpp", LOAD),
        ("main.cpp", &LOAD_CALLER.replace("SINK_ARG", "kept"))
    ]));
    assert!(command_flow(&[
        ("load.cpp", LOAD),
        ("main.cpp", &LOAD_CALLER.replace("SINK_ARG", "line"))
    ]));
}

#[test]
fn reference_call_writes_the_shadowing_binding() {
    let caller = r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void read_line(std::string &output) {
    std::getline(std::cin, output);
}
int run() {
    std::string line = "pwd";
    std::string &outer = line;
    {
        std::string line = "date";
        std::string saved = line;
        read_line(line);
        if (outer.empty()) return 1;
        return system(SINK_ARG.c_str());
    }
}
"#;
    assert!(!one(&caller.replace("SINK_ARG", "saved")));
    assert!(!one(&caller.replace("SINK_ARG", "outer")));
    assert!(one(&caller.replace("SINK_ARG", "line")));
}

#[test]
fn second_reference_argument_writes_the_same_variable() {
    let caller = r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void read_second(std::string &first, std::string &output) {
    std::getline(std::cin, output);
}
int run() {
    std::string line = "uptime";
    std::string saved = line;
    std::string &view = line;
    read_second(FIRST_ARG, line);
    return system(SINK_ARG.c_str());
}
"#;
    // The first argument can be the same object, a reference to it, or a
    // separate copy with the same value. Only the old copy stays clean.
    for first_arg in ["line", "view", "saved"] {
        let program = caller.replace("FIRST_ARG", first_arg);
        assert!(!one(&program.replace("SINK_ARG", "saved")), "{first_arg}");
        assert!(one(&program.replace("SINK_ARG", "line")), "{first_arg}");
    }
}

#[test]
fn reference_write_reaches_later_readers_and_aliases() {
    // A reference bound before the call names the written object.
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void load_line(std::string &dst) {
    std::getline(std::cin, dst);
}
int run() {
    std::string line = "uptime";
    std::string &other = line;
    load_line(line);
    return system(other.c_str());
}
"#));
    // A copy taken after the call.
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void load_line(std::string &dst) {
    std::getline(std::cin, dst);
}
int run() {
    std::string line = "uptime";
    load_line(line);
    std::string later = line;
    return system(later.c_str());
}
"#));
    // A copy taken in the next iteration, after the previous call.
    assert!(one(r#"#include <iostream>
#include <string>
#include <stdlib.h>
static void load_line(std::string &dst) {
    std::getline(std::cin, dst);
}
int run(int rounds) {
    std::string line = "uptime";
    int rc = 0;
    for (int i = 0; i < rounds; i++) {
        std::string kept = line;
        rc += system(kept.c_str());
        load_line(line);
    }
    return rc;
}
"#));
}

#[test]
fn pointer_copy_follows_the_buffer_not_the_rebound_pointer() {
    // The callee points the caller's pointer at a new buffer: an earlier
    // copy still points at the old one.
    let rebind = r#"#include <stdio.h>
#include <stdlib.h>
static void take_line(char *&slot) {
    slot = (char *)malloc(64);
    if (slot == NULL) exit(1);
    if (fgets(slot, 64, stdin) == NULL) slot[0] = '\0';
}
int run() {
    char fixed[] = "uptime";
    char *cur = fixed;
    char *old = cur;
    take_line(cur);
    int rc = system(SINK_ARG);
    free(cur);
    return rc;
}
"#;
    assert!(!one(&rebind.replace("SINK_ARG", "old")));
    assert!(one(&rebind.replace("SINK_ARG", "cur")));
    // The callee writes into the buffer the pointer addresses, which every
    // copy of the pointer and the array itself share.
    let through = r#"#include <stdio.h>
#include <stdlib.h>
static void fill_line(char *&slot) {
    if (fgets(slot, 64, stdin) == NULL) slot[0] = '\0';
}
int run() {
    char area[64] = "uptime";
    char *cur = area;
    char *old = cur;
    fill_line(cur);
    return system(SINK_ARG);
}
"#;
    assert!(one(&through.replace("SINK_ARG", "old")));
    assert!(one(&through.replace("SINK_ARG", "cur")));
    assert!(one(&through.replace("SINK_ARG", "area")));
}

#[test]
fn copy_taken_before_getline_keeps_its_value() {
    let text = r#"#include <iostream>
#include <string>
#include <stdlib.h>
int run() {
    std::string line = "uptime";
    std::string kept = line;
    std::getline(std::cin, line);
    return system(SINK_ARG.c_str());
}
"#;
    assert!(!one(&text.replace("SINK_ARG", "kept")));
    assert!(one(&text.replace("SINK_ARG", "line")));
    // Through a reference bound before the copy.
    let alias = r#"#include <iostream>
#include <string>
#include <stdlib.h>
int run() {
    std::string line = "uptime";
    std::string &view = line;
    std::string kept = line;
    std::getline(std::cin, view);
    return system(SINK_ARG.c_str());
}
"#;
    assert!(!one(&alias.replace("SINK_ARG", "kept")));
    assert!(one(&alias.replace("SINK_ARG", "line")));
    assert!(one(&alias.replace("SINK_ARG", "view")));
}

#[test]
fn reference_declared_in_an_included_header_keeps_earlier_copies() {
    let caller = LOAD_CALLER.replace("void load_line(std::string &dst);", "#include \"load.hpp\"");
    let header = "#ifndef LOAD_HPP\n#define LOAD_HPP\n#include <string>\nvoid load_line(std::string &);\n#endif\n";
    for (sink_arg, expected) in [("kept", false), ("line", true)] {
        assert_eq!(
            command_flow(&[
                ("load.hpp", header),
                ("load.cpp", LOAD),
                ("main.cpp", &caller.replace("SINK_ARG", sink_arg)),
            ]),
            expected,
            "{sink_arg}"
        );
    }
}

#[test]
fn pointer_copy_shares_buffer_after_no_op_reference_call() {
    let caller = r#"#include <stdio.h>
#include <stdlib.h>
namespace unrelated { struct inspect {}; }
static void inspect(char *&a, char *&b) { INSPECT_BODY }
int run() {
    char line[64] = "uptime";
    char fixed[64] = "date";
    char *cur = line;
    char *saved = cur;
    char *unrelated = fixed;
    inspect(cur, cur);
    fgets(cur, 64, stdin);
    return system(SINK_ARG);
}
"#;
    for body in ["", "(void) a; (void) b;"] {
        let caller = caller.replace("INSPECT_BODY", body);
        assert!(one(&caller.replace("SINK_ARG", "saved")), "{body}");
        assert!(one(&caller.replace("SINK_ARG", "cur")), "{body}");
        assert!(!one(&caller.replace("SINK_ARG", "unrelated")), "{body}");
    }
}

#[test]
fn pointer_copy_shares_buffer_after_read_only_selector() {
    let caller = r#"#include <stdio.h>
#include <stdlib.h>
static char *choose(bool flag, char *&left, char *&right) {
    SELECTOR_BODY
}
int run() {
    char line[64] = "uptime";
    char other[64] = "date";
    char *current = line;
    char *fixed = other;
    char *saved = current;
    choose(/* selector */ true, current, fixed);
    fgets(current, 64, stdin);
    return system(SINK_ARG);
}
"#;
    for (body, saved_flows) in [
        ("if (flag) { return left; } return right;", true),
        ("if (flag) { left = right; } return left;", false),
    ] {
        let caller = caller.replace("SELECTOR_BODY", body);
        assert_eq!(one(&caller.replace("SINK_ARG", "saved")), saved_flows);
        assert!(one(&caller.replace("SINK_ARG", "current")));
    }
}

#[test]
fn indirect_reference_call_preserves_pointer_copies() {
    let includes = "#include <stdio.h>\n#include <stdlib.h>\n";
    let body = r#"static void inspect(char *&p) { (void)p; }
int run() {
    char line[64] = "date";
    char *cur = line;
    char *saved = cur;
    void (*callback)(char *&) = &inspect;
    callback(cur);
    fgets(cur, 64, stdin);
    return system(saved);
}
"#;
    assert!(one(&format!("{includes}{body}")));
    assert!(command_flow(&[
        ("marker.hpp", "#pragma once\n"),
        (
            "main.cpp",
            &format!("{includes}#include \"marker.hpp\"\n{body}")
        ),
    ]));
    assert!(one(&format!("{includes}namespace example {{\n{body}}}\n")));
    let extra_argument = body
        .replace("char *&p)", "char *&p, int)")
        .replace("callback)(char *&)", "callback)(char *&, int)")
        .replace("callback(cur);", "(*callback)(cur, 0);");
    assert!(one(&format!("{includes}{extra_argument}")));
    let labeled = body
        .replace("(*callback)", "(*popen)")
        .replace("callback(cur)", "popen(cur)");
    assert!(one(&format!(
        "{includes}namespace unrelated {{ void popen(char *&); }}\n{labeled}"
    )));
}

#[test]
fn out_of_scope_pointer_preserves_direct_labeled_reference_call() {
    let caller = r#"#include <stdio.h>
#include <stdlib.h>
static void inspect(char *&p) { (void)p; }
static void popen(char *&dst) {
    dst = (char *)malloc(64);
    if (!dst) exit(1);
    fgets(dst, 64, stdin);
}
int run() {
    char line[64] = "date";
    char *cur = line;
    char *saved = cur;
    BEFORE
    popen(cur);
    AFTER
    int result = system(SINK_ARG);
    free(cur);
    return result;
}
"#;
    let unrelated = "{ void (*popen)(char *&) = &inspect; (void)popen; }";
    let prototype = format!("void popen(char *&); {unrelated}");
    let callers = [
        caller.replace("BEFORE", unrelated).replace("AFTER", ""),
        caller.replace("BEFORE", "").replace("AFTER", unrelated),
        caller.replace("BEFORE", &prototype).replace("AFTER", ""),
        caller
            .replace("int run()", "int run(bool flag)")
            .replace("BEFORE", "")
            .replace(
                "popen(cur);",
                "if (flag) void (*popen)(char *&) = &inspect; else popen(cur);",
            )
            .replace("AFTER", ""),
    ];
    for caller in callers {
        assert!(one(&caller.replace("SINK_ARG", "cur")));
        assert!(!one(&caller.replace("SINK_ARG", "saved")));
    }
}

#[test]
fn header_reference_overload_does_not_split_a_pointer_copy() {
    let caller = r#"#include <stdio.h>
#include <stdlib.h>
#include "inspect.hpp"
BY_VALUE_OVERLOAD
int run() {
    char line[64] = "uptime";
    char *cur = line;
    char *saved = cur;
    inspect(cur);
    fgets(cur, 64, stdin);
    return system(saved);
}
"#;
    let reference = "#pragma once\nstruct Marker {};\nvoid inspect(Marker &);\n";
    let by_value = "inline void inspect(char *value) { (void) value; }\n";
    // The same overload is visible from the caller file or a second header.
    assert!(command_flow(&[
        ("main.cpp", &caller.replace("BY_VALUE_OVERLOAD", by_value)),
        ("inspect.hpp", reference),
    ]));
    let header_caller = caller.replace("BY_VALUE_OVERLOAD", "#include \"value.hpp\"");
    for header in [by_value, "void unrelated(), inspect(char *value);\n"] {
        assert!(
            command_flow(&[
                ("main.cpp", &header_caller),
                ("inspect.hpp", reference),
                ("value.hpp", header),
            ]),
            "{header}"
        );
    }

    // A reference declared in the caller can also compete with a by-value
    // overload declared only in a header.
    let reverse = caller
        .replace(
            "#include \"inspect.hpp\"",
            "struct Marker {};\nvoid inspect(Marker &);",
        )
        .replace("BY_VALUE_OVERLOAD", "#include \"value.hpp\"");
    assert!(command_flow(&[
        ("main.cpp", &reverse),
        ("value.hpp", by_value)
    ]));
    assert!(!command_flow(&[
        (
            "main.cpp",
            &reverse.replace(
                "char *saved = cur;",
                "char fixed[] = \"date\";\n    char *saved = fixed;"
            )
        ),
        ("value.hpp", by_value),
    ]));
}

#[test]
fn header_overload_keeps_an_exact_pointer_reference_writeback() {
    let caller = r#"#include <stdio.h>
#include <stdlib.h>
#include "overload.hpp"
static void take_line(char *&slot) {
    slot = (char *)malloc(64);
    if (slot == NULL) exit(1);
    if (fgets(slot, 64, stdin) == NULL) slot[0] = '\0';
}
int run() {
    char fixed[] = "uptime";
    char *cur = fixed;
    char *old = cur;
    take_line(cur);
    int rc = system(SINK_ARG);
    free(cur);
    return rc;
}
"#;
    for marker in ["struct Marker {};", "struct Marker { Marker(char *); };"] {
        let header = format!("#pragma once\n{marker}\nvoid take_line(Marker);\n");
        for (sink_arg, expected) in [("old", false), ("cur", true)] {
            assert_eq!(
                command_flow(&[
                    ("main.cpp", &caller.replace("SINK_ARG", sink_arg)),
                    ("overload.hpp", &header),
                ]),
                expected,
                "{marker}: {sink_arg}"
            );
        }
    }
}
