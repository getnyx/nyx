use nyx_scanner::{scan_no_index, utils::Config};
use std::{collections::BTreeSet, fs};

#[test]
fn reports_indexed_writes_before_a_local_array() {
    let dir = tempfile::tempdir().unwrap();
    for file in ["rows.c", "columns.cpp"] {
        let code = r#"
void record_rows(int choice, unsigned char *caller) {
    unsigned char cells[32];
    unsigned char *cursor = cells - 2;
    for (int n = 0; n < 4; ++n) cursor[n] = 0; // before

    unsigned char *one_based = cells - 1;
    for (int n = 1; n < 4; ++n) one_based[n] = 0;

    unsigned char *inside = cells + 5;
    unsigned char *back = inside - 3;
    for (int n = 0; n < 3; ++n) back[n] = 0;

    unsigned char *incoming = caller - 2;
    for (int n = 0; n < 2; ++n) incoming[n] = 0;

    unsigned char *joined;
    if (choice) joined = cells - 3;
    else joined = cells;
    for (int n = 0; n < 2; ++n) joined[n] = 0;
}
"#;
        fs::write(dir.path().join(file), code).unwrap();
    }
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &cfg).unwrap();
    let found: BTreeSet<_> = findings
        .iter()
        .filter(|f| f.id == "cfg-buffer-underwrite")
        .map(|f| {
            (
                std::path::Path::new(&f.path)
                    .file_name()
                    .unwrap()
                    .to_owned(),
                f.line,
            )
        })
        .collect();
    let expected = ["rows.c", "columns.cpp"]
        .into_iter()
        .map(|file| (std::ffi::OsString::from(file), 5))
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn checks_converted_loop_entry_and_macro_effects() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = r#"
#include <stdint.h>
#define advance() (p = origin + 4)
#define strlen(x) break
void empty(void) {
    char origin[16];
    char *p = origin - 2;
    for (int i = 0; i < (uint8_t)256; ++i) p[i] = 1;
}
void adjusted(void) {
    char origin[16];
    char *p = origin - 2;
    advance();
    for (int i = 0; i < 4; ++i) p[i] = 1;
}
void exited(void) {
    char origin[16];
    char *p = origin - 2;
    for (int i = 0; i < 4; ++i) { strlen(origin); p[i] = 1; }
}
void wrapped(void) {
    char origin[16];
    char *p = origin - 6;
    for (uint8_t i = 260; i < 8; ++i) p[i] = 1;
}
void counted(void) {
    char origin[16];
    char *p = origin - 2;
    for (int i = 0; i < sizeof(origin) / sizeof(*origin); ++i) p[i] = 1;
}
void local_bound(void) {
    char origin[16];
    char *p = (char *)(origin - 1);
    int end = 3;
    for (int i = 0; i < end; ++i) p[i] = 1;
}
void changed_units(void) {
    int origin[16];
    char *p = (char *)(origin + 2) - 2;
    int end = 3;
    for (int i = 0; i < end; ++i) p[i] = 1;
}
"#;
    for ext in ["c", "cpp"] {
        fs::write(dir.path().join(format!("entries.{ext}")), fixture).unwrap();
    }
    let mut config = Config::default();
    config.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &config).unwrap();
    let actual: BTreeSet<_> = findings
        .iter()
        .filter(|f| f.id == "cfg-buffer-underwrite")
        .map(|f| {
            (
                std::path::Path::new(&f.path)
                    .extension()
                    .unwrap()
                    .to_owned(),
                f.line,
                f.message.clone().expect("underwrite finding has a message"),
            )
        })
        .collect();
    let expected: BTreeSet<_> = ["c", "cpp"]
        .into_iter()
        .flat_map(|ext| {
            [(24, "2 elements"), (29, "2 elements"), (35, "1 element")].map(|(line, distance)| {
                (std::ffi::OsString::from(ext), line,
                 format!("The first indexed write through `p` is at least {distance} before its array"))
            })
        })
        .collect();
    assert_eq!(actual, expected);
}

/// Lines of `fixture` marked `/* below */`, numbered as the scanner does.
fn marked_lines(fixture: &str) -> BTreeSet<usize> {
    fixture
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("/* below */"))
        .map(|(n, _)| n + 1)
        .collect()
}

fn underwrite_lines(dir: &std::path::Path, file: &str) -> BTreeSet<usize> {
    let mut config = Config::default();
    config.scanner.verify = false;
    scan_no_index(dir, &config)
        .unwrap()
        .iter()
        .filter(|f| f.id == "cfg-buffer-underwrite")
        .filter(|f| std::path::Path::new(&f.path).file_name() == Some(std::ffi::OsStr::new(file)))
        .map(|f| f.line)
        .collect()
}

#[test]
fn reports_writes_from_pointers_below_arrays_and_allocations() {
    let fixture = r#"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

char shared[64];
char *lookup(int key);
int inside(const char *base, size_t len, const char *ptr);
void require_inside(const char *base, const char *ptr);
void fill(char *area);
void show(const char *text);
static const int enabled = 1;
static int toggled = 1;
void bump(void) { toggled = 0; }

void stack_copy(const char *msg) {
    char frame[64];
    char *cursor = frame - 4;
    memcpy(cursor, msg, 16); /* below */
}
void heap_move(const char *msg) {
    char *block = (char *)malloc(64);
    if (block == NULL) return;
    char *cursor = block - 2;
    memmove(cursor, msg, 8); /* below */
}
void heap_copy(const char *msg) {
    char *block = malloc(32);
    char *cursor;
    cursor = block - 1;
    strncpy(cursor, msg, 31); /* below */
}
void named(void) {
    char name[16];
    char *at = name - 3;
    strcpy(at, "abc"); /* below */
}
void wide(void) {
    wchar_t text[32];
    wchar_t *w = text - 5;
    wcscpy(w, L"hello"); /* below */
}
void zeroed(void) {
    wchar_t *cells = (wchar_t *)calloc(8, sizeof(wchar_t));
    wchar_t *w = cells - 2;
    wmemset(w, L'x', 4); /* below */
}
void stores(void) {
    unsigned char bytes[8];
    unsigned char *q = bytes - 1;
    *q = 7; /* below */
    int slots[8];
    int *s = slots - 4;
    s[2] = 1; /* below */
    s[4] = 1;
}
void taken_branch(const char *msg) {
    char frame[64];
    char *cursor;
    if (1) {
        cursor = frame - 8;
    }
    memcpy(cursor, msg, 16); /* below */
}
void constant_branch(const char *msg) {
    char frame[64];
    char *cursor = NULL;
    if (enabled) {
        cursor = frame - 8;
    }
    for (int i = 0; i < 10; i++) cursor[i] = 'a'; /* below */
}
void once(const char *msg) {
    char frame[64];
    char *cursor;
    for (int k = 0; k < 1; k++) {
        cursor = frame - 8;
    }
    strncpy(cursor, msg, 10); /* below */
}

void moved_back(const char *msg) {
    char frame[64];
    char *cursor = frame - 8;
    cursor += 8;
    memcpy(cursor, msg, 16);
}
void middle(const char *msg) {
    char frame[64];
    char *mid = frame + 16;
    char *cursor = mid - 8;
    memcpy(cursor, msg, 16);
}
void unknown(char *incoming, const char *msg) {
    char *a = incoming - 8;
    memcpy(a, msg, 16);
    char *b = shared - 8;
    memcpy(b, msg, 16);
    char *c = lookup(3) - 8;
    memcpy(c, msg, 16);
}
void guarded(const char *msg) {
    char frame[64];
    char *cursor = frame - 8;
    if (cursor >= frame) memcpy(cursor, msg, 16);
}
void empty(const char *msg) {
    char frame[64];
    char *cursor = frame - 8;
    memcpy(cursor, msg, 0);
    cursor = frame;
    strcpy(cursor, "ok");
}
void difference(const char *msg) {
    char frame[64];
    char *end = frame + 40;
    char *start = end - 8;
    memcpy(frame, msg, end - start);
}
void pruned(const char *msg) {
    char frame[64];
    char *cursor;
    if (0) {
        cursor = frame - 8;
    } else {
        cursor = frame;
    }
    memcpy(cursor, msg, 16);
    if (0) {
        char *dead = frame - 8;
        memcpy(dead, msg, 16);
    }
}
void undecided(const char *msg, int flag) {
    char frame[64];
    char *cursor = frame;
    if (flag) cursor = frame - 8;
    memcpy(cursor, msg, 16);
    char *other = frame;
    if (toggled) other = frame - 8;
    memcpy(other, msg, 16);
}
void helper_checked(const char *msg) {
    char frame[64];
    char *cursor = frame - 8;
    if (inside(frame, sizeof frame, cursor)) memcpy(cursor, msg, 16);
    char *other = frame - 8;
    require_inside(frame, other);
    other[0] = 'a';
}
void array_calls(const char *msg) {
    char frame[64];
    fill(frame);
    char *cursor = frame - 8;
    memcpy(cursor, msg, 4); /* below */
    memcpy(cursor, msg, 8); /* below */
    show(cursor);
}
void header(void) {
    char *raw = malloc(64 + 16);
    char *payload = raw + 16;
    char *hdr = payload - 16;
    memcpy(hdr, "0123456789abcdef", 16);
}
"#;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("below.c"), fixture).unwrap();
    assert_eq!(
        underwrite_lines(dir.path(), "below.c"),
        marked_lines(fixture)
    );
}

#[test]
fn reports_writes_below_cpp_array_allocations_only() {
    let fixture = r#"
#include <cstring>
#include <cwchar>
#include <vector>

void array_new(const char *msg) {
    char *block = new char[50];
    char *p = block - 8;
    for (size_t i = 0; i < 50; i++) {
        p[i] = msg[i]; /* below */
    }
    delete[] block;
}
void wide_new(const wchar_t *msg) {
    wchar_t *block = new wchar_t[50];
    wchar_t *p = block - 8;
    wmemcpy(p, msg, 20); /* below */
}
void qualified(const char *msg) {
    char frame[32];
    char *p = frame - 1;
    std::memcpy(p, msg, 4); /* below */
}
void containers(std::vector<char> &v, const char *msg) {
    auto it = v.begin() + 4;
    auto back = it - 2;
    *back = 'a';
    char *p = v.data() - 1;
    std::memcpy(p, msg, 1);
}
void placement(const char *msg) {
    alignas(8) char storage[64];
    char *p = new (storage + 16) char[8];
    char *q = p - 8;
    std::memcpy(q, msg, 4);
}
"#;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("below.cpp"), fixture).unwrap();
    assert_eq!(
        underwrite_lines(dir.path(), "below.cpp"),
        marked_lines(fixture)
    );
}
