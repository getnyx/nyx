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

#[test]
fn unknown_index_writes_invalidate_pointer_slots() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(int index) {
                char *initial = 0;
                char *replacement = 0;
                char **slots[2];
                slots[1] = &initial;
                slots[index] = &replacement;
                char **chosen = slots[1];
                observe(*chosen);
            }"#,
            lang,
        );
        assert_eq!(observation_args(&graph), [vec!["chosen"]]);
    }
}

#[test]
fn a_cast_does_not_hide_writeback_to_a_local_pointer() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(void) {
                char *initial = 0;
                char *replacement = 0;
                char **stored = &initial;
                void *opaque = (void *) &stored;
                *(char ***) opaque = &replacement;
                observe(*stored);
                stored = &initial;
                rewrite((void *) &stored);
                observe(*stored);
            }"#,
            lang,
        );
        assert_eq!(observation_args(&graph), [vec!["stored"], vec!["stored"]]);
    }
}

#[test]
fn passing_an_element_address_exposes_sibling_pointer_slots() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(void) {
                char *initial = 0;
                char **slots[2];
                slots[1] = &initial;
                rewrite(&slots[0]);
                char **chosen = slots[1];
                observe(*chosen);
            }"#,
            lang,
        );
        assert_eq!(observation_args(&graph), [vec!["chosen"]]);
    }
}

#[test]
fn a_by_value_c_record_still_exposes_its_pointer_fields() {
    let graph = graph(
        r#"struct Wrapper { char ***slot; };
        void inspect(void) {
            char *initial = 0;
            char **stored = &initial;
            struct Wrapper wrapper;
            wrapper.slot = &stored;
            rewrite(wrapper);
            observe(*stored);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["stored"]]);
}

#[test]
fn a_cpp_method_may_use_the_receivers_saved_pointer() {
    let graph = graph(
        r#"struct Wrapper { char ***slot; void rewrite(); };
        void inspect() {
            char *initial = 0;
            char **stored = &initial;
            Wrapper wrapper;
            wrapper.slot = &stored;
            wrapper.rewrite();
            observe(*stored);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["stored"]]);
}

#[test]
fn cpp_overloaded_address_of_does_not_bind_the_original_record() {
    let graph = graph(
        r#"struct Item { Item *operator&(); char *value; };
        void inspect() {
            Item item;
            Item *pointer = &item;
            observe(pointer->value);
        }"#,
        "cpp",
    );
    let args = observation_args(&graph);
    assert!(args[0].iter().any(|name| name == "pointer"));
    assert!(args[0].iter().all(|name| name != "item.value"));
}

#[test]
fn pointer_facts_do_not_outlive_the_target_binding() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(void) {
                char **stored;
                {
                    char *temporary = 0;
                    stored = &temporary;
                    observe(*stored);
                }
                observe(*stored);
            }"#,
            lang,
        );
        assert_eq!(
            observation_args(&graph),
            [vec!["temporary"], vec!["stored"]]
        );
    }
}

#[test]
fn overlapping_c_fields_do_not_keep_old_pointer_facts() {
    let graph = graph(
        r#"typedef union { char **left; char **right; } Slots;
        void inspect(void) {
            char *initial = 0;
            char *replacement = 0;
            Slots slots;
            slots.left = &initial;
            slots.right = &replacement;
            observe(*slots.left);
        }"#,
        "c",
    );
    let args = observation_args(&graph);
    assert!(args[0].iter().any(|name| name == "slots.left"));
    assert!(args[0].iter().all(|name| name != "initial"));
}

#[test]
fn indirect_cpp_reference_can_rebind_a_local_pointer() {
    let graph = graph(
        r#"void inspect() {
            char *initial = 0;
            char *replacement = 0;
            char **stored = &initial;
            char ***alias = &stored;
            char **&reference = *alias;
            reference = &replacement;
            observe(*stored);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["stored"]]);
}

#[test]
fn reads_in_an_effectful_expression_do_not_use_incoming_pointer_facts() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(void) {
                char *initial = 0;
                char *replacement = 0;
                char **current = &initial;
                observe(((current = &replacement), *current));
                current = &initial;
                observe((rebind(&current), *current));
                current = &initial;
                observe(((initial = replacement), *current));
                char **stable = &initial;
                observe(*stable);
            }"#,
            lang,
        );
        let observations: Vec<_> = graph
            .node_weights()
            .filter(|info| info.call.callee.as_deref() == Some("observe"))
            .collect();
        assert_eq!(observations.len(), 4, "{lang}");
        for observation in &observations[..3] {
            assert!(observation.c_data_pointer_accesses.is_none(), "{lang}");
            assert!(
                observation.call.arg_uses[0]
                    .iter()
                    .any(|name| name == "current"),
                "{lang}"
            );
        }
        assert_eq!(observations[3].call.arg_uses, [vec!["initial"]], "{lang}");
    }
}

#[test]
fn nested_rebinding_does_not_leave_a_stale_pointee_on_the_next_node() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(void) {
                char *first = 0;
                char *second = 0;
                char *third = 0;
                char **left = &first;
                char **right = &second;
                char ***alias = &left;
                ((alias = &right), (*alias = &third));
                observe(*right);
            }"#,
            lang,
        );
        assert_eq!(observation_args(&graph), [vec!["right"]], "{lang}");
    }
}

#[test]
fn ambiguous_addresses_and_their_copies_still_reach_call_side_effects() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(int choose) {
                char *first = 0;
                char *second = 0;
                char *replacement = 0;
                char **left = &first;
                char **right = &second;
                char ***slot;
                if (choose) slot = &left;
                else slot = &right;
                char ***copy = slot;
                slot = &right;
                rewrite(copy, &replacement);
                observe(*left);
            }"#,
            lang,
        );
        assert_eq!(observation_args(&graph), [vec!["left"]], "{lang}");
    }
}

#[test]
fn definite_rebinding_replaces_obsolete_possible_targets() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void inspect(int choose) {
                char *first = 0;
                char *second = 0;
                char *replacement = 0;
                char **left = &first;
                char **right = &second;
                char ***slot;
                if (choose) slot = &left;
                else slot = &right;
                slot = &right;
                rewrite(slot, &replacement);
                observe(*left);
            }"#,
            lang,
        );
        assert_eq!(observation_args(&graph), [vec!["first"]], "{lang}");
    }
}

#[test]
fn value_capture_can_keep_a_pointee_reachable() {
    for (capture, arg) in [("slot", "slot"), ("copied = slot", "copied")] {
        let source = format!(
            r#"void inspect() {{
                char *initial = 0;
                char **current = &initial;
                char ***slot = &current;
                auto update = [{capture}]() {{ *{arg} = 0; }};
                update();
                observe(*current);
            }}"#
        );
        let graph = graph(&source, "cpp");
        assert_eq!(observation_args(&graph), [vec!["current"]], "{capture}");
    }
}

#[test]
fn a_local_cpp_object_can_write_through_a_pointer_after_a_rebind() {
    let graph = graph(
        r#"struct Setter { char ***slot; ~Setter(); };
        void inspect() {
            char *initial = 0;
            char **current = &initial;
            {
                Setter setter{&current};
                current = &initial;
            }
            observe(*current);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["current"]]);
}

#[test]
fn overlapping_field_writes_invalidate_an_alias_to_a_different_member() {
    let graph = graph(
        r#"typedef union { int left; int right; } Value;
        void inspect(void) {
            Value value;
            int *pointer = &value.left;
            value.left = 1;
            observe(*pointer);
            value.right = 2;
            observe(*pointer);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["pointer"], vec!["pointer"]]);
}

#[test]
fn an_implicit_void_pointer_round_trip_cannot_normalize_a_byte_store() {
    let graph = graph(
        r#"void inspect(unsigned long input) {
            unsigned long value = input;
            void *erased = &value;
            unsigned char *byte = erased;
            *byte = 0;
            observe(value);
        }"#,
        "c",
    );
    assert_eq!(
        graph
            .node_weights()
            .filter(|info| info.taint.defines.as_deref() == Some("value"))
            .count(),
        1
    );
    assert_eq!(observation_args(&graph), [vec!["value"]]);
}

#[test]
fn cpp_deduced_native_pointer_keeps_an_exact_pointee() {
    let graph = graph(
        r#"void inspect() {
            char *initial = 0;
            auto pointer = &initial;
            observe(*pointer);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["initial"]]);
}

#[test]
fn rebinding_storage_held_by_a_cpp_object_exposes_new_pointees() {
    let graph = graph(
        r#"struct Setter { char ****slot; ~Setter(); };
        void inspect() {
            char *initial = 0;
            char *replacement = 0;
            char **left = &initial;
            char **right = &replacement;
            char ***current = &left;
            {
                Setter setter{&current};
                current = &right;
                right = &replacement;
            }
            observe(*right);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["right"]]);
}

#[test]
fn a_late_alias_does_not_prove_a_typedef_union_field() {
    let graph = graph(
        r#"typedef union { int left; int right; } Value;
        void inspect(void) {
            Value value;
            value.left = 1;
            value.right = 2;
            int *pointer = &value.left;
            observe(*pointer);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["pointer"]]);
}

#[test]
fn an_alias_to_a_struct_does_not_prove_nested_union_fields() {
    let graph = graph(
        r#"struct Record { union { int left; int right; } payload; };
        void inspect(void) {
            struct Record record;
            struct Record *pointer = &record;
            pointer->payload.left = 1;
            pointer->payload.right = 2;
            observe(pointer->payload.left);
        }"#,
        "c",
    );
    let args = observation_args(&graph);
    assert!(args[0].iter().all(|name| name != "record.payload.left"));
}

#[test]
fn distinct_members_of_a_proven_struct_keep_their_aliases() {
    let graph = graph(
        r#"struct Record { int left; int right; };
        void inspect(void) {
            struct Record record;
            int *pointer = &record.left;
            record.right = 2;
            observe(*pointer);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["record.left"]]);
}

#[test]
fn postincrement_passes_the_old_pointer_to_an_opaque_callee() {
    let graph = graph(
        r#"void inspect(void) {
            char *initial = 0;
            char **current = &initial;
            char ***slot = &current;
            retain(slot++);
            current = &initial;
            rewrite_retained();
            observe(*current);
        }"#,
        "c",
    );
    assert_eq!(observation_args(&graph), [vec!["current"]]);
}

#[test]
fn cpp_heap_object_can_retain_an_address_from_its_constructor() {
    let graph = graph(
        r#"struct Setter { Setter(char ***); ~Setter(); };
        void inspect() {
            char *initial = 0;
            char **current = &initial;
            Setter *setter = new Setter(&current);
            current = &initial;
            delete setter;
            observe(*current);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["current"]]);
}

#[test]
fn a_captured_cpp_pointer_slot_cannot_regain_an_exact_alias() {
    let graph = graph(
        r#"struct Setter { Setter(); };
        void inspect() {
            char *value = 0;
            char **pointer = &value;
            retain(&pointer);
            pointer = &value;
            new Setter();
            observe(*pointer);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["pointer"]]);
}

#[test]
fn a_cpp_pointer_slot_saved_by_a_member_cannot_regain_an_exact_alias() {
    let graph = graph(
        r#"struct Setter { char ***slot; ~Setter(); };
        void inspect() {
            char *value = 0;
            char **pointer = &value;
            {
                Setter setter;
                setter.slot = &pointer;
                pointer = &value;
            }
            observe(*pointer);
        }"#,
        "cpp",
    );
    assert_eq!(observation_args(&graph), [vec!["pointer"]]);
}

#[test]
fn pointers_to_void_pointer_slots_retain_exact_array_locations() {
    for lang in ["c", "cpp"] {
        let graph = graph(
            r#"void *sample(void);
            void inspect(void) {
                void *values[2];
                void **pointer = &values[1];
                *pointer = sample();
                observe(values[1]);
            }"#,
            lang,
        );
        assert!(
            graph.node_weights().any(|info| {
                info.call.callee.as_deref() == Some("__index_set__")
                    && info.call.receiver.as_deref() == Some("values")
                    && info
                        .call
                        .arg_string_literals
                        .first()
                        .and_then(Option::as_deref)
                        == Some("1")
            }),
            "{lang}"
        );
    }
}
