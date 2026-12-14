//! Python eval, exec, os.system, subprocess shell, pickle.loads and
//! yaml.load matches stay silent only when the payload is proven constant.
//! Each safe function has a twin that one write, branch or binding makes
//! non-constant; the twin keeps its finding.

use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, scan_no_index, utils::config::Config};

const RULES: &[&str] = &[
    "py.code_exec.eval",
    "py.code_exec.exec",
    "py.cmdi.os_system",
    "py.cmdi.os_popen",
    "py.cmdi.subprocess_shell",
    "py.deser.pickle_loads",
    "py.deser.yaml_load",
];

fn marked_lines(source: &str) -> Vec<usize> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("# finding").then_some(index + 1))
        .collect()
}

/// Lines of the payload rules a full scan reports for `source`.
fn scanned_lines(source: &str) -> Vec<usize> {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("jobs.py"), source).unwrap();
    let mut lines: Vec<_> = scan_no_index(temp.path(), &Config::default())
        .unwrap()
        .into_iter()
        .filter(|diag| RULES.contains(&diag.id.as_str()))
        .map(|diag| diag.line)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn assert_scan(source: &str) {
    assert_eq!(scanned_lines(source), marked_lines(source));
}

/// Lines the syntax-only pass reports, before any control flow is built.
fn pattern_lines(source: &str) -> Vec<usize> {
    let mut lines: Vec<_> = bench_run_ast_queries(
        source.as_bytes(),
        Path::new("src/jobs.py"),
        &Config::default(),
    )
    .into_iter()
    .filter(|diag| RULES.contains(&diag.id.as_str()))
    .map(|diag| diag.line)
    .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn constant_branches_select_the_payload() {
    assert_scan(
        r#"import pickle
import subprocess
import yaml

def match_on_constant(value):
    choices = "ABC"
    choice = choices[1]
    match choice:
        case 'A':
            code = value
        case 'B':
            code = '1 + 2'
        case _:
            code = value
    return eval(code)

def match_selects_value(value):
    choices = "ABC"
    choice = choices[0]
    match choice:
        case 'A':
            code = value
        case 'B':
            code = '1 + 2'
        case _:
            code = '3'
    return eval(code)  # finding

def dead_branch(value):
    limit = 86
    if 7 * 42 - limit > 200:
        document = 'a: 1'
    else:
        document = value
    return yaml.load(document, Loader=yaml.Loader)

def live_branch(value):
    limit = 86
    if 7 * 42 - limit > 300:
        document = 'a: 1'
    else:
        document = value
    return yaml.load(document, Loader=yaml.Loader)  # finding

def limit_written_twice(value, count):
    limit = 86
    limit = count
    if 7 * 42 - limit > 200:
        document = 'a: 1'
    else:
        document = value
    return yaml.load(document, Loader=yaml.Loader)  # finding

def limit_written_after_branch(value, count, flag):
    limit = count
    if flag:
        limit = count + 1
    if 7 * 42 - limit > 200:
        document = 'a: 1'
    else:
        document = value
    limit = 86
    return yaml.load(document, Loader=yaml.Loader)  # finding

def shift_is_not_folded(value):
    if (1 << 63) < 0:
        document = 'a: 1'
    else:
        document = value
    return yaml.load(document, Loader=yaml.Loader)  # finding

def division_is_not_folded(value):
    if 3 / 2 == 1:
        command = 'echo ok'
    else:
        command = value
    subprocess.run(command, shell=True)  # finding

def both_arms_fixed(flag):
    if flag:
        command = 'ls -l '
    else:
        command = 'ls '
    command += f"{'/tmp'}"
    subprocess.run(command, shell=True, capture_output=True, text=True)

def one_arm_open(flag, value):
    if flag:
        command = 'ls -l '
    else:
        command = value
    command += 'x'
    subprocess.run(command, shell=True, capture_output=True, text=True)  # finding

def guarded_default(flag):
    data = b'\x80\x04N.'
    if flag:
        data = b'\x80\x04K\x01.'
    return pickle.loads(data)

def guarded_default_open(flag, value):
    data = b'\x80\x04N.'
    if flag:
        data = value
    return pickle.loads(data)  # finding
"#,
    );
}

#[test]
fn local_containers_and_config_reads() {
    assert_scan(
        r#"import base64
import configparser
import os
import pickle

def slot_written_with_literal(value):
    options = {}
    options['fixed'] = 'echo ok'
    options['user'] = value
    command = options['fixed']
    os.system(command)

def slot_written_with_parameter(value):
    options = {}
    options['fixed'] = 'echo ok'
    options['user'] = value
    command = options['user']
    os.system(command)  # finding

def popen_slot_with_literal(value):
    options = {}
    options['fixed'] = 'uptime'
    options['user'] = value
    return os.popen(options['fixed']).read()

def popen_slot_with_parameter(value):
    options = {}
    options['fixed'] = 'uptime'
    options['user'] = value
    return os.popen(options['user']).read()  # finding

def list_after_pop(value, flag):
    blob = b'gARLAS4='
    if flag:
        items = []
        items.append(b'gARLAS4=')
        items.append(value)
        items.append(b'gARLAi4=')
        items.pop(0)
        blob = items[1]
    return pickle.loads(base64.b64decode(blob))

def list_slot_of_parameter(value, flag):
    blob = b'gARLAS4='
    if flag:
        items = []
        items.append(b'gARLAS4=')
        items.append(value)
        items.pop(0)
        blob = items[0]
    return pickle.loads(base64.b64decode(blob))  # finding

def config_key_with_literal(value):
    parser = configparser.ConfigParser()
    parser.add_section('jobs')
    parser.set('jobs', 'fixed', '1 + 2')
    parser.set('jobs', 'user', value)
    code = parser.get('jobs', 'fixed')
    exec(code)

def config_key_with_parameter(value):
    parser = configparser.ConfigParser()
    parser.add_section('jobs')
    parser.set('jobs', 'fixed', '1 + 2')
    parser.set('jobs', 'user', value)
    code = parser.get('jobs', 'user')
    exec(code)  # finding

def config_interpolates_parameter(value):
    parser = configparser.ConfigParser()
    parser.add_section('jobs')
    parser.set('jobs', 'fixed', '%(user)s')
    parser.set('jobs', 'user', value)
    code = parser.get('jobs', 'fixed')
    exec(code)  # finding
"#,
    );
}

#[test]
fn helpers_copies_and_text_transforms() {
    assert_scan(
        r#"import os
import subprocess

def fixed_command(kind):
    if kind:
        return 'uptime'
    return 'date'

def open_command(kind):
    if kind:
        return 'uptime'
    return os.environ.get('JOB_COMMAND', 'date')

async def async_command():
    return 'uptime'

def generated_command():
    yield 'uptime'

def helper_on_every_path(kind):
    command = fixed_command(kind)
    subprocess.call(command, shell=True)

def helper_with_open_return(kind):
    command = open_command(kind)
    subprocess.call(command, shell=True)  # finding

def coroutine_helper():
    command = async_command()
    subprocess.call(command, shell=True)  # finding

def generator_helper():
    command = generated_command()
    subprocess.call(command, shell=True)  # finding

def copy_then_append(value):
    first = ''
    copy = first
    first += value
    copy += 'date'
    subprocess.call(copy, shell=True)

def append_parameter(value):
    first = ''
    copy = first
    copy += value
    subprocess.call(copy, shell=True)  # finding

def text_methods(value):
    command = ' UPTIME '.strip().lower()
    subprocess.call(command[0:6], shell=True)

def text_method_of_parameter(value):
    command = value.strip().lower()
    subprocess.call(command[0:6], shell=True)  # finding

def output_keywords_only():
    subprocess.run('uptime', shell=True, check=True, timeout=5, stdout=subprocess.PIPE)

def program_from_parameter(value):
    subprocess.run('uptime', shell=True, executable=value)  # finding

def input_from_parameter(value):
    subprocess.run('sh', shell=True, input=value)  # finding

def directory_from_parameter(value):
    subprocess.run('./build.sh', shell=True, cwd=value)  # finding
"#,
    );
}

#[test]
fn writes_the_graph_cannot_order_keep_the_finding() {
    assert_scan(
        r#"import contextlib
import yaml

COMMAND = 'a: 1'

def reassigned_later(value):
    document = 'a: 1'
    document = value
    return yaml.load(document, Loader=yaml.Loader)  # finding

def rebound_by_nested_function(value):
    script = 'a: 1'
    def update():
        nonlocal script
        script = value
    update()
    return yaml.load(script, Loader=yaml.Loader)  # finding

def rebound_by_global_statement(value):
    global COMMAND
    COMMAND = value

def reads_module_global():
    return yaml.load(COMMAND, Loader=yaml.Loader)  # finding

def skipped_by_exception(value, check):
    document = value
    try:
        check()
        document = 'a: 1'
    except ValueError:
        pass
    return yaml.load(document, Loader=yaml.Loader)  # finding

def skipped_by_context_manager(value, check):
    document = value
    with contextlib.suppress(ValueError):
        check()
        document = 'a: 1'
    return yaml.load(document, Loader=yaml.Loader)  # finding

def rebound_by_walrus(value, flag):
    document = 'a: 1'
    if flag and (document := value):
        pass
    return yaml.load(document, Loader=yaml.Loader)  # finding

def rebound_in_loop(values):
    document = 'a: 1'
    for value in values:
        yaml.load(document, Loader=yaml.Loader)  # finding
        document = value

def attribute_value(job):
    document = job.document
    return yaml.load(document, Loader=yaml.Loader)  # finding

def environment_value():
    import os
    document = os.environ['JOB']
    return yaml.load(document, Loader=yaml.Loader)  # finding

def file_stream():
    return yaml.load(open('job.yml'), Loader=yaml.Loader)  # finding

def literal_stream():
    return yaml.load('a: 1', Loader=yaml.Loader)

def walrus_runs_first(value):
    document = 'a: 1'
    return yaml.load(document, Loader=yaml.Loader) if (document := value) else None  # finding

def exception_alias(value, check):
    document = 'a: 1'
    try:
        check()
    except ValueError as document:
        return yaml.load(document, Loader=yaml.Loader)  # finding

def written_in_while_else(value, count):
    document = 'a: 1'
    while count > 0:
        count -= 1
        if count == 3:
            break
    else:
        document = value
    return yaml.load(document, Loader=yaml.Loader)  # finding

def while_else_writes_another_name(value, count, flag):
    if flag:
        document = 'a: 1'
    else:
        document = 'b: 2'
    while count > 0:
        count -= 1
    else:
        other = value
    return yaml.load(document, Loader=yaml.Loader)

def written_in_for_else(value, items):
    document = 'a: 1'
    for item in items:
        if item == 3:
            break
    else:
        document = value
    return yaml.load(document, Loader=yaml.Loader)  # finding

def read_in_while_else(value, count):
    while count > 0:
        count -= 1
    else:
        document = value
        return yaml.load(document, Loader=yaml.Loader)  # finding
"#,
    );
}

#[test]
fn syntax_pass_proves_straight_line_payloads() {
    let source = r#"import base64
import configparser
import os
import pickle
import yaml

def straight_line(value):
    options = {}
    options['fixed'] = b'gARLAS4='
    options['user'] = value
    blob = options['user']
    blob = options['fixed']
    return pickle.loads(base64.urlsafe_b64decode(blob))

def straight_line_open(value):
    options = {}
    options['fixed'] = b'gARLAS4='
    options['user'] = value
    blob = options['fixed']
    blob = options['user']
    return pickle.loads(base64.urlsafe_b64decode(blob))  # finding

def ternary(value):
    limit = 106
    document = 'a: 1' if 7 * 18 + limit > 200 else value
    return yaml.load(document, Loader=yaml.Loader)

def either_literal(flag):
    os.system('clear' if os.name == flag else 'cls')

def either_open(flag, value):
    os.system('clear' if os.name == flag else value)  # finding

def ternary_open(value):
    limit = 106
    document = value if 7 * 18 + limit > 200 else 'a: 1'
    return yaml.load(document, Loader=yaml.Loader)  # finding

def pickle_file(path):
    with open(path, 'rb') as handle:
        return pickle.load(handle)  # finding
"#;
    assert_eq!(pattern_lines(source), marked_lines(source));
    assert_scan(source);
}

#[test]
fn matches_in_one_function_are_each_judged() {
    assert_scan(
        r#"import os

def several_calls(value, flag):
    first = value
    os.system(first)  # finding
    second = 'uptime'
    if flag:
        second = 'date'
    os.system(second)
    third = second + value
    os.popen(third)  # finding
    os.popen(second)

def two_functions(value):
    command = 'uptime'
    os.system(command)

def two_functions_open(value):
    command = value
    os.system(command)  # finding
"#,
    );
}
