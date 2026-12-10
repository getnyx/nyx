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
