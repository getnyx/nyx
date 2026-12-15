use super::*;

fn graph(source: &str, lang: &str) -> Cfg {
    let ts_lang = if lang == "cpp" {
        Language::from(tree_sitter_cpp::LANGUAGE)
    } else {
        Language::from(tree_sitter_c::LANGUAGE)
    };
    with_pointer_on(|| parse_and_build(source.as_bytes(), lang, ts_lang).0)
}

fn observation_args(graph: &Cfg) -> Vec<Vec<String>> {
    graph
        .node_weights()
        .filter(|info| info.call.callee.as_deref() == Some("observe"))
        .flat_map(|info| info.call.arg_uses.clone())
        .collect()
}

#[test]
fn aliased_read_and_store_use_the_same_storage_as_direct_access() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(char *input, char *other) {
                char *value = other;
                char **pointer = &value;
                char ***indirect = &pointer;
                **indirect = input;
                observe(value);
                value = other;
                observe(**indirect);
            }"#,
            lang,
        );
        assert!(graph.node_weights().any(|info| {
            info.taint.defines.as_deref() == Some("value") && info.taint.uses == ["input"]
        }));
        assert_eq!(observation_args(&graph), [vec!["value"], vec!["value"]]);
    }
}

#[test]
fn pointer_rebinding_selects_the_current_pointee() {
    let graph = graph(
        r#"void inspect(int choose) {
            char *left = 0;
            char *right = 0;
            char **ptr = &left;
            char ***alias = &ptr;
            if (choose) *alias = &right;
            else ptr = &right;
            observe(**alias);
            ptr = &left;
            observe(**alias);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["right"], vec!["left"]]);
}

#[test]
fn aliased_field_and_array_offset_keep_distinct_locations() {
    let graph = graph(
        r#"struct Pair { char *first; char *second; };
        void inspect(char *value) {
            struct Pair pair;
            struct Pair *pointer = &pair;
            struct Pair **alias = &pointer;
            (*alias)->first = value;
            observe(pointer->second);
            char *items[4];
            char **base = &items[0];
            char **element = base + 2;
            *element = value;
            observe(*(base + 2));
        }"#,
        "c",
    );
    assert!(graph.node_weights().any(|info| {
        info.taint.defines.as_deref() == Some("pair.first") && info.taint.uses == ["value"]
    }));
    let mut array_accesses = graph.node_weights().filter(|info| {
        info.call.receiver.as_deref() == Some("items")
            && info
                .call
                .arg_string_literals
                .first()
                .and_then(Option::as_deref)
                == Some("2")
    });
    let write = array_accesses.find(|info| info.call.callee.as_deref() == Some("__index_set__"));
    assert!(write.is_some_and(|info| info.call.arg_uses[1] == ["value"]));
    let read = array_accesses.find(|info| info.call.callee.as_deref() == Some("__index_get__"));
    let element = read.and_then(|info| info.taint.defines.as_deref()).unwrap();
    assert_eq!(
        observation_args(&graph),
        [vec!["pair.second"], vec![element]]
    );
}

#[test]
fn unknown_writeback_does_not_keep_a_stale_local_address() {
    let graph = graph(
        r#"void inspect(void) {
            char *value = 0;
            char **pointer = &value;
            replace(&pointer);
            observe(*pointer);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["pointer"]]);
}

#[test]
fn differing_branch_addresses_do_not_create_a_must_alias() {
    let graph = graph(
        r#"void inspect(int choose, char *value) {
            char *left = 0;
            char *right = 0;
            char **ptr = &left;
            if (choose) ptr = &right;
            *ptr = value;
            observe(*ptr);
        }"#,
        "c",
    );
    assert!(!graph.node_weights().any(|info| {
        matches!(info.taint.defines.as_deref(), Some("left" | "right"))
            && info.taint.uses == ["value"]
    }));
    assert_eq!(observation_args(&graph), [vec!["ptr"]]);
}

#[test]
fn an_address_stored_externally_can_be_modified_by_a_later_call() {
    let graph = graph(
        r#"char ***external;
        void inspect(void) {
            char *value = 0;
            char **pointer = &value;
            external = &pointer;
            replace_externally();
            observe(*pointer);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["pointer"]]);
}

#[test]
fn cpp_class_array_address_operator_is_not_assumed_builtin() {
    let graph = graph(
        r#"struct Item { Item *operator&(); };
        void inspect() {
            Item values[2];
            Item *pointer = &values[0];
            observe(*(pointer + 1));
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["pointer"]]);
}

#[test]
fn rhs_calls_cannot_turn_a_rebound_pointer_into_a_strong_store() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"char *sample(void);
            char *replace(char ***slot);
            void inspect(void) {
                char *value = 0;
                char **pointer = &value;
                *pointer = sample();
                *pointer = replace(&pointer);
                observe(*pointer);
            }"#,
            lang,
        );
        let sample = find_node_with_callee(&graph, "sample").unwrap();
        let replace = find_node_with_callee(&graph, "replace").unwrap();
        assert_eq!(sample.taint.defines.as_deref(), Some("value"));
        assert_ne!(replace.taint.defines.as_deref(), Some("value"));
        assert_eq!(observation_args(&graph), [vec!["pointer"]]);
    }
}
