use crate::taint::ssa_transfer::branch::validation::{clear_cap_alias_aware, clear_value_cap};
use crate::taint::ssa_transfer::flow::abstract_values::has_source_label_on_node;
use crate::taint::ssa_transfer::*;

/// Same-host guard on a parsed URL: `const u = new URL(x, base); if (u.host
/// === Y) { sink(x) }`.
///
/// On the edge where the hosts are equal, the parsed URL resolves to the host
/// `Y`, so neither `u` nor the string `x` it was parsed from can steer a
/// request or a redirect to another host.  Clears `Cap::OPEN_REDIRECT` and
/// `Cap::SSRF` from both there; every other capability keeps its taint.
///
/// The guard only counts when
/// * the subject's reaching definition is a call to the `URL` constructor
///   (a bare `.host` field comparison proves nothing), and
/// * the compared operand `Y` cannot be attacker data: no tainted variable
///   in it and no source-labelled member path (`req.query.host`).
///
/// The narrowing is skipped when either condition is unproven.
pub(in crate::taint::ssa_transfer) fn apply_url_host_compare_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    exit_state: &SsaTaintState,
    hc: &crate::taint::path_state::UrlHostCompare,
    cond_info: &NodeInfo,
    ssa: &SsaBody,
    cfg: &Cfg,
    block: BlockId,
    transfer: &SsaTaintTransfer,
) {
    const CAPS: Cap = Cap::OPEN_REDIRECT.union(Cap::SSRF);
    let Some(subject_val) = reaching_def_at_block_end(&hc.subject, ssa, block) else {
        return;
    };
    let Some(def_inst) = find_inst_for_value(subject_val, ssa) else {
        return;
    };
    let SsaOp::Call { callee, args, .. } = &def_inst.op else {
        return;
    };
    if !matches!(
        callee.as_str(),
        "URL" | "new URL" | "window.URL" | "globalThis.URL" | "self.URL" | "URL.parse"
    ) {
        return;
    }

    // The other operand must not be attacker-controlled.
    let lang = transfer.lang.as_str();
    for word in hc
        .rhs
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.')))
        .filter(|w| !w.is_empty())
    {
        let mut candidate = word;
        loop {
            if matches!(
                crate::labels::classify(lang, candidate, transfer.extra_labels),
                Some(DataLabel::Source(_))
            ) {
                return;
            }
            match candidate.rsplit_once('.') {
                Some((prefix, _)) => candidate = prefix,
                None => break,
            }
        }
        let root = word.split('.').next().unwrap_or(word);
        if let Some(v) = reaching_def_at_block_end(root, ssa, block)
            && exit_state.get(v).is_some_and(|t| !t.caps.is_empty())
        {
            return;
        }
    }

    // Edge on which the comparison held.
    let eq_on_true = hc.is_eq != cond_info.condition_negated;
    let state = if eq_on_true { true_state } else { false_state };

    let mut targets: SmallVec<[SsaValue; 4]> = smallvec::smallvec![subject_val];
    // The string the URL was parsed from is pinned only when it is passed as
    // a bare name: `new URL('./' + basename(x), base)` says nothing about x.
    if let Some(parsed) = bare_name_arg(&cfg[def_inst.cfg_node], callee, args, 0) {
        targets.push(parsed);
    }
    if !host_pinned_uses_are_forwarding(&targets, def_inst.value, ssa, cfg, CAPS) {
        return;
    }
    for val in targets {
        if let Some(name) = ssa
            .value_defs
            .get(val.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
        {
            clear_cap_alias_aware(state, name, CAPS, ssa, transfer.base_aliases);
        }
        if let Some(taint) = state.get(val).cloned() {
            let caps = taint.caps & !CAPS;
            if caps.is_empty() {
                state.remove(val);
            } else {
                state.set(val, VarTaint { caps, ..taint });
            }
        }
    }
}

/// Go host allowlist on a parsed URL: `u, err := url.Parse(raw); if
/// !allowed[u.Hostname()] { return }` (see [`crate::cfg::GoHostAllowlist`]
/// for the literal-set proof the condition node carries).
///
/// On the edge where the host is listed, `u` and the string `raw` it was
/// parsed from can only reach one of the listed hosts, so `Cap::SSRF` and
/// `Cap::OPEN_REDIRECT` are cleared from both; every other capability keeps
/// its taint.  The subject must be bound by SSA to a `Parse` /
/// `ParseRequestURI` call at the branch (the CFG pass has checked that every
/// assignment to it is one), and every later use must keep the host as
/// checked (see [`go_host_pinned_uses_stay_on_host`]).
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn apply_go_host_allowlist_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    fact: &crate::cfg::GoHostAllowlist,
    ssa: &SsaBody,
    cfg: &Cfg,
    block: BlockId,
) {
    const CAPS: Cap = Cap::OPEN_REDIRECT.union(Cap::SSRF);
    let Some(subject_val) = reaching_def_at_block_end(&fact.subject, ssa, block) else {
        return;
    };
    let Some(def_inst) = find_inst_for_value(subject_val, ssa) else {
        return;
    };
    let SsaOp::Call { callee, args, .. } = &def_inst.op else {
        return;
    };
    if !matches!(
        crate::labels::bare_method_name(callee),
        "Parse" | "ParseRequestURI"
    ) {
        return;
    }
    let mut targets: SmallVec<[SsaValue; 2]> = smallvec::smallvec![subject_val];
    if let Some(parsed) = bare_name_arg(&cfg[def_inst.cfg_node], callee, args, 0) {
        targets.push(parsed);
    }
    if !go_host_pinned_uses_stay_on_host(&targets, subject_val, def_inst.cfg_node, ssa, cfg) {
        return;
    }
    let state = if fact.holds_on_true {
        true_state
    } else {
        false_state
    };
    for val in targets {
        clear_value_cap(state, val, CAPS);
    }
}

/// Go request and redirect sinks that only act on `http` and `https` URLs
/// and parse them with `net/url`, so the host they use is the host checked.
fn go_http_url_sink(info: &NodeInfo, callee: &str) -> bool {
    info.taint.labels.iter().any(
        |l| matches!(l, DataLabel::Sink(c) if c.intersects(Cap::OPEN_REDIRECT.union(Cap::SSRF))),
    ) && matches!(
        crate::labels::bare_method_name(callee),
        "Get"
            | "Head"
            | "Post"
            | "PostForm"
            | "Do"
            | "NewRequest"
            | "NewRequestWithContext"
            | "Redirect"
            | "NewSingleHostReverseProxy"
    )
}

/// Whether the parsed URL `name` occurs in a node only as the receiver of
/// a method that hands out its host (`Hostname`) or, unless `hostname_only`,
/// its whole text as an entire argument of the node's own call
/// (`http.Get(u.String())`).  A field path (`u.Path`) or a bare `u` fails.
fn go_url_only_via_methods(info: &NodeInfo, name: &str, hostname_only: bool) -> bool {
    let Some(tree) = info.call.nested_calls.as_deref() else {
        return false;
    };
    let mut any = false;
    let dotted = |t: &str| t.strip_prefix(name).is_some_and(|r| r.starts_with('.'));
    tree.uses
        .iter()
        .filter(|u| u.text == name || dotted(&u.text))
        .all(|u| {
            any = true;
            u.text == name
                && u.slot == crate::cfg::CallSlot::Receiver
                && u.call
                    .and_then(|c| tree.calls.get(c as usize))
                    .is_some_and(|call| match crate::labels::bare_method_name(&call.callee) {
                        "Hostname" => true,
                        "String" => {
                            !hostname_only
                                && call.exact_arg
                                && tree.anchor.is_some()
                                && call.parent == tree.anchor
                        }
                        _ => false,
                    })
        })
        && any
}

/// Whether the values the Go host check pins keep their host wherever they
/// are used.
///
/// `targets` are the parsed URL (`url_value`) and the string it was parsed
/// from; uses on `parse_node` (the parse itself and its `err` result) are
/// skipped.  Every other use of a target, or of another SSA value of the same
/// variable, must be one of:
/// * a phi;
/// * a read of `Host`, or of another field whose value reaches no request or
///   redirect sink;
/// * `Hostname()` on the parsed URL; `String()` whose result is only passed to
///   `net/http` request or redirect sinks (see [`go_http_url_sink`]); any
///   other method whose result reaches no request or redirect sink
///   (`UnmarshalBinary` rewrites the URL and never counts);
/// * an argument of a `net/http` request or redirect sink: the string as a
///   bare name spelled as its own variable, or `u.String()` as a whole
///   argument;
/// * an argument of any other request or redirect sink only through
///   `u.Hostname()`;
/// * an argument of a call that is no sink, whose result reaches no request
///   or redirect sink, with the parsed URL only as the receiver of
///   `Hostname()` or `String()` there: a pointer to it handed to another
///   function may be written through.
///
/// Concatenation, copies into other variables and helper calls feeding a
/// sink keep the taint: `raw + "@evil.com"` names another host.
fn go_host_pinned_uses_stay_on_host(
    targets: &[SsaValue],
    url_value: SsaValue,
    parse_node: NodeIndex,
    ssa: &SsaBody,
    cfg: &Cfg,
) -> bool {
    const CAPS: Cap = Cap::OPEN_REDIRECT.union(Cap::SSRF);
    let name_of = |v: SsaValue| {
        ssa.value_defs
            .get(v.0 as usize)
            .and_then(|d| d.var_name.as_deref())
    };
    let mut names: SmallVec<[&str; 2]> = SmallVec::new();
    for t in targets {
        if let Some(n) = name_of(*t)
            && !names.contains(&n)
        {
            names.push(n);
        }
    }
    let Some(url_name) = name_of(url_value) else {
        return false;
    };
    let is_checked =
        |v: SsaValue| targets.contains(&v) || name_of(v).is_some_and(|n| names.contains(&n));
    let is_url = |v: SsaValue| v == url_value || name_of(v) == Some(url_name);
    let is_caps_sink = |info: &NodeInfo| {
        info.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(CAPS)))
    };
    // Every use of a `String()` result is an argument of a `net/http` sink,
    // or computes nothing a request or redirect sink reads.
    let string_result_ok = |res: SsaValue| {
        ssa.blocks.iter().all(|b| {
            b.phis.iter().chain(b.body.iter()).all(|i| {
                if !i.uses_iter().contains(&res) {
                    return true;
                }
                let info = &cfg[i.cfg_node];
                match &i.op {
                    SsaOp::Call {
                        callee, receiver, ..
                    } if *receiver != Some(res) && is_caps_sink(info) => {
                        go_http_url_sink(info, callee)
                    }
                    _ => !value_reaches_sink(i.value, ssa, cfg, CAPS),
                }
            })
        })
    };
    for b in &ssa.blocks {
        for inst in b.phis.iter().chain(b.body.iter()) {
            if inst.cfg_node == parse_node || !inst.uses_iter().iter().any(|v| is_checked(*v)) {
                continue;
            }
            match &inst.op {
                SsaOp::Phi(_) => {}
                SsaOp::FieldProj {
                    receiver, field, ..
                } if is_url(*receiver) => {
                    if ssa.field_name(*field) != "Host"
                        && value_reaches_sink(inst.value, ssa, cfg, CAPS)
                    {
                        return false;
                    }
                }
                SsaOp::Call {
                    callee,
                    args,
                    receiver,
                    ..
                } => {
                    let info = &cfg[inst.cfg_node];
                    if receiver.is_some_and(is_url) {
                        let ok = match crate::labels::bare_method_name(callee) {
                            "Hostname" => true,
                            "String" => string_result_ok(inst.value),
                            "UnmarshalBinary" => false,
                            _ => !value_reaches_sink(inst.value, ssa, cfg, CAPS),
                        };
                        if !ok {
                            return false;
                        }
                    } else if receiver.is_some_and(&is_checked)
                        && value_reaches_sink(inst.value, ssa, cfg, CAPS)
                    {
                        return false;
                    }
                    let http_sink = go_http_url_sink(info, callee);
                    let caps_sink = is_caps_sink(info);
                    let mut via_string = false;
                    for (i, group) in args.iter().enumerate() {
                        if !group.iter().any(|v| is_checked(*v)) {
                            continue;
                        }
                        let has_url = group.iter().any(|v| is_url(*v));
                        let has_text = group.iter().any(|v| is_checked(*v) && !is_url(*v));
                        let bare_text = !has_url
                            && i < 64
                            && info.call.arg_bare_names & (1u64 << i) != 0
                            && node_describes_call(info, callee)
                            && info.call.arg_uses.get(i).is_some_and(|u| {
                                u.first()
                                    .is_some_and(|first| names.contains(&first.as_str()))
                            });
                        let ok = if http_sink {
                            bare_text || !has_text && go_url_only_via_methods(info, url_name, false)
                        } else if caps_sink {
                            !has_text && go_url_only_via_methods(info, url_name, true)
                        } else {
                            let url_ok = !has_url || go_url_only_via_methods(info, url_name, false);
                            via_string |= has_text
                                || has_url && !go_url_only_via_methods(info, url_name, true);
                            url_ok
                        };
                        if !ok {
                            return false;
                        }
                    }
                    if !caps_sink && via_string && value_reaches_sink(inst.value, ssa, cfg, CAPS) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

/// Go keyed-MAC check on a request value: `mac := hmac.New(sha256.New,
/// key); mac.Write([]byte(v)); if !hmac.Equal(sig, mac.Sum(nil)) { return }`
/// (see [`crate::cfg::GoMacVerified`] for what the condition node proves
/// about the MAC, the key and the comparison).
///
/// Where the codes match, the value of `v` the MAC covers is one the server
/// signed, so `Cap::SSRF` and `Cap::OPEN_REDIRECT` are cleared from it; every
/// other capability keeps its taint.  The value is bound by SSA: it must be
/// the value of `v` live at the branch, and the MAC write must read that very
/// value.  The code compared with the MAC must carry request taint at the
/// branch.  Every use of the value must forward it unchanged (see
/// [`mac_value_reaches_sinks_unchanged`]).
pub(in crate::taint::ssa_transfer) fn apply_go_mac_verified_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    fact: &crate::cfg::GoMacVerified,
    ssa: &SsaBody,
    cfg: &Cfg,
    block: BlockId,
) {
    const CAPS: Cap = Cap::OPEN_REDIRECT.union(Cap::SSRF);
    let Some(value) = reaching_def_at_block_end(&fact.value, ssa, block) else {
        return;
    };
    let Some(client) = reaching_def_at_block_end(&fact.client, ssa, block) else {
        return;
    };
    if true_state.get(client).is_none() {
        return;
    }
    let in_write = |inst: &SsaInst| {
        let (start, end) = cfg[inst.cfg_node].ast.span;
        start >= fact.write_span.0 && end <= fact.write_span.1
    };
    let written = ssa
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter().chain(b.body.iter()))
        .any(|i| in_write(i) && i.uses_iter().contains(&value));
    if !written || !mac_value_reaches_sinks_unchanged(value, &in_write, ssa, cfg) {
        return;
    }
    let state = if fact.holds_on_true {
        true_state
    } else {
        false_state
    };
    clear_value_cap(state, value, CAPS);
}

/// Whether every use of the authenticated `value`, other than the MAC write,
/// keeps request and redirect sinks on exactly that value.
///
/// The MAC covers `value` itself, not text built from it: `value + "@x"`, a
/// decode or a parse of it may name another destination.  Because the
/// narrowing clears taint on `value`, anything derived from it would inherit
/// the cleared state, so the narrowing holds only when each use of `value`
/// (or of a phi that selects it) is
/// * a phi;
/// * an argument of a request or redirect sink spelled as the variable's own
///   name, never the receiver; or
/// * any other instruction, with `value` passed to a call only as a whole
///   argument, whose result reaches no call other than a sink for another
///   class (see [`derived_values_reach_calls`]).
fn mac_value_reaches_sinks_unchanged(
    value: SsaValue,
    in_write: &dyn Fn(&SsaInst) -> bool,
    ssa: &SsaBody,
    cfg: &Cfg,
) -> bool {
    const CAPS: Cap = Cap::OPEN_REDIRECT.union(Cap::SSRF);
    let mut pinned: Vec<SsaValue> = vec![value];
    let mut derived: Vec<SsaValue> = Vec::new();
    let mut next = 0;
    while let Some(&cur) = pinned.get(next) {
        next += 1;
        for inst in ssa
            .blocks
            .iter()
            .flat_map(|b| b.phis.iter().chain(b.body.iter()))
        {
            if in_write(inst) || !inst.uses_iter().contains(&cur) {
                continue;
            }
            match &inst.op {
                SsaOp::Phi(_) => {
                    if !pinned.contains(&inst.value) {
                        pinned.push(inst.value);
                    }
                }
                SsaOp::Call {
                    callee,
                    args,
                    receiver,
                    ..
                } => {
                    if *receiver == Some(cur) {
                        derived.push(inst.value);
                        continue;
                    }
                    let info = &cfg[inst.cfg_node];
                    let whole = args.iter().enumerate().all(|(i, group)| {
                        !group.contains(&cur) || bare_name_arg(info, callee, args, i) == Some(cur)
                    });
                    if !whole {
                        return false;
                    }
                    let sink = info
                        .taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(CAPS)));
                    if !sink {
                        derived.push(inst.value);
                    }
                }
                _ => derived.push(inst.value),
            }
        }
    }
    !derived_values_reach_calls(&derived, ssa, cfg, CAPS)
}

/// Whether any of `seeds`, or any value computed from them, is an argument
/// or receiver of a call other than a sink for a class outside `caps`.
///
/// A value computed from the authenticated one is not what the MAC covers.
/// A call that is not a labelled sink may be a project helper that sends it
/// on to a request or redirect, and the cleared state would hide that flow,
/// so any such call counts.
fn derived_values_reach_calls(seeds: &[SsaValue], ssa: &SsaBody, cfg: &Cfg, caps: Cap) -> bool {
    if seeds.is_empty() {
        return false;
    }
    let mut derived: HashSet<SsaValue> = seeds.iter().copied().collect();
    let mut changed = true;
    while changed {
        changed = false;
        for b in &ssa.blocks {
            for inst in b.phis.iter().chain(b.body.iter()) {
                if derived.contains(&inst.value)
                    || !inst.uses_iter().iter().any(|v| derived.contains(v))
                {
                    continue;
                }
                if matches!(inst.op, SsaOp::Call { .. }) {
                    let mut sink_caps = Cap::empty();
                    for l in &cfg[inst.cfg_node].taint.labels {
                        if let DataLabel::Sink(c) = l {
                            sink_caps |= *c;
                        }
                    }
                    if sink_caps.is_empty() || sink_caps.intersects(caps) {
                        return true;
                    }
                }
                derived.insert(inst.value);
                changed = true;
            }
        }
    }
    false
}

/// Whether `seed`, or any value computed from it, is an argument or receiver
/// of a call labelled as a sink for `caps`.
fn value_reaches_sink(seed: SsaValue, ssa: &SsaBody, cfg: &Cfg, caps: Cap) -> bool {
    values_reach_sink(&[seed], ssa, cfg, caps)
}

/// Whether any of `seeds`, or any value computed from them, is an argument
/// or receiver of a call labelled as a sink for `caps`.
fn values_reach_sink(seeds: &[SsaValue], ssa: &SsaBody, cfg: &Cfg, caps: Cap) -> bool {
    if seeds.is_empty() {
        return false;
    }
    let mut derived: HashSet<SsaValue> = seeds.iter().copied().collect();
    let mut changed = true;
    while changed {
        changed = false;
        for b in &ssa.blocks {
            for inst in b.phis.iter().chain(b.body.iter()) {
                if derived.contains(&inst.value)
                    || !inst.uses_iter().iter().any(|v| derived.contains(v))
                {
                    continue;
                }
                if matches!(inst.op, SsaOp::Call { .. })
                    && cfg[inst.cfg_node]
                        .taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(caps)))
                {
                    return true;
                }
                derived.insert(inst.value);
                changed = true;
            }
        }
    }
    false
}

/// Whether every later use of the host-checked values only forwards them
/// unchanged to a request or redirect.
///
/// The host check pins the string that was parsed, not strings built from it:
/// `raw + '@evil.com'` after `new URL(raw)` passed the check can name another
/// host.  Because the narrowing clears taint on the checked values, any value
/// derived from them afterwards would inherit the cleared state.  So the
/// narrowing holds only when each use of a checked value (or of another SSA
/// value of the same variable) is one of
/// * the `URL` constructor call that parsed it,
/// * a phi (it only selects an operand),
/// * a property read of the parsed URL itself (`u.href`), or
/// * a call argument spelled as the checked variable's own name (never the
///   receiver) of a call that is a redirect/SSRF sink, or whose result
///   nothing consumes.
///   Concatenation, templates, method calls on the value and helper calls whose
///   result is used keep the taint.
fn host_pinned_uses_are_forwarding(
    targets: &[SsaValue],
    url_value: SsaValue,
    ssa: &SsaBody,
    cfg: &Cfg,
    caps: Cap,
) -> bool {
    let mut names: SmallVec<[&str; 4]> = SmallVec::new();
    for t in targets {
        if let Some(n) = ssa
            .value_defs
            .get(t.0 as usize)
            .and_then(|d| d.var_name.as_deref())
            && !names.contains(&n)
        {
            names.push(n);
        }
    }
    let is_checked = |v: SsaValue| {
        targets.contains(&v)
            || ssa
                .value_defs
                .get(v.0 as usize)
                .and_then(|d| d.var_name.as_deref())
                .is_some_and(|n| names.contains(&n))
    };
    let result_consumed = |res: SsaValue| {
        ssa.blocks.iter().any(|b| {
            b.phis
                .iter()
                .chain(b.body.iter())
                .any(|i| i.uses_iter().contains(&res))
        })
    };
    for b in &ssa.blocks {
        for inst in b.phis.iter().chain(b.body.iter()) {
            if inst.value == url_value || !inst.uses_iter().iter().any(|v| is_checked(*v)) {
                continue;
            }
            match &inst.op {
                // A phi only selects one of its operands.
                SsaOp::Phi(_) => {}
                // A property of the parsed URL (`u.href`) stays on its host.
                SsaOp::FieldProj { receiver, .. } if *receiver == url_value => {}
                SsaOp::Call {
                    callee,
                    args,
                    receiver,
                    ..
                } => {
                    if *receiver == Some(url_value) {
                        // A method on the parsed URL (`u.searchParams.get(k)`)
                        // yields data read from it; that data must not end up
                        // as a redirect or request target.
                        if value_reaches_sink(inst.value, ssa, cfg, caps) {
                            return false;
                        }
                        continue;
                    }
                    if receiver.is_some_and(&is_checked) {
                        return false;
                    }
                    let info = &cfg[inst.cfg_node];
                    // Each checked value must be passed as a bare name that is
                    // the checked variable itself.  A copy-propagated
                    // `const x = raw + '@evil.com'` shows up as the value of
                    // `raw` but is spelled `x` at the call.
                    for (i, group) in args.iter().enumerate() {
                        if !group.iter().any(|v| is_checked(*v)) {
                            continue;
                        }
                        let is_bare = i < 64
                            && info.call.arg_bare_names & (1u64 << i) != 0
                            && node_describes_call(info, callee);
                        let spelled_checked = info.call.arg_uses.get(i).is_some_and(|u| {
                            u.first().is_some_and(|first| {
                                names.contains(&first.split('.').next().unwrap_or(first))
                            })
                        });
                        if !is_bare || !spelled_checked {
                            return false;
                        }
                    }
                    let is_sink = info
                        .taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(caps)));
                    if !is_sink
                        && (info.kind == crate::cfg::StmtKind::Return
                            || result_consumed(inst.value))
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

/// Look up the path-confinement positions of a callee by bare name in the
/// intra-file SSA summary map.
///
/// Returns the callee's [`SsaFuncSummary::confines_path_params`] when a
/// same-language summary whose `FuncKey.name` matches `bare_name` records at
/// least one confined parameter.  Intra-file only: confinement helpers
/// (`isSafePath`, `isOptimizedDepFile`) overwhelmingly live in the same
/// module as their caller, so the per-file `ssa_summaries` map carries them.
/// A cross-file extension would index `GlobalSummaries` by `(lang, name)`.
pub(in crate::taint::ssa_transfer) fn summary_confined_positions<'b>(
    transfer: &'b SsaTaintTransfer,
    bare_name: &str,
) -> Option<&'b [usize]> {
    let map = transfer.ssa_summaries?;
    for (key, sum) in map.iter() {
        if key.lang == transfer.lang
            && key.name == bare_name
            && !sum.confines_path_params.is_empty()
        {
            return Some(sum.confines_path_params.as_slice());
        }
    }
    None
}

/// Confined argument positions for an *assert-guard* path-confinement helper.
///
/// Mirrors [`summary_confined_positions`] but reads
/// [`crate::summary::ssa_summary::SsaFuncSummary::asserts_path_confined_params`]:
/// the callee is a `void` guard (`Assert.isTrue(p.startsWith(base))`) whose
/// *normal completion* proves the argument at each returned position is
/// contained under a fixed prefix.  Intra-file only — a path-check helper lives
/// in the same class as the handler it guards.  Motivated by CVE-2021-21234.
pub(in crate::taint::ssa_transfer) fn summary_asserts_confined_positions<'b>(
    transfer: &'b SsaTaintTransfer,
    bare_name: &str,
) -> Option<&'b [usize]> {
    let map = transfer.ssa_summaries?;
    for (key, sum) in map.iter() {
        if key.lang == transfer.lang
            && key.name == bare_name
            && !sum.asserts_path_confined_params.is_empty()
        {
            return Some(sum.asserts_path_confined_params.as_slice());
        }
    }
    None
}

/// True when the root a path-view guard compares against derives from a
/// source: one of the condition's other variables reaches a source, a tainted
/// parameter or a field of one through copies, phis, constructors and path
/// methods.  A call that is none of those (`servlet.getModule(name).getPath()`)
/// is a lookup whose result the caller does not choose, so it ends the walk.
pub(in crate::taint::ssa_transfer) fn path_view_root_from_source(
    class: &PathBranchClass,
    effective_vars: &[String],
    ssa: &SsaBody,
    block: BlockId,
    cfg: &Cfg,
    state: &SsaTaintState,
) -> bool {
    let Some(view) = class.view.as_ref() else {
        return false;
    };
    let mut seen: Vec<SsaValue> = Vec::new();
    effective_vars
        .iter()
        .filter(|name| **name != view.root)
        .filter_map(|name| reaching_def_at_block_end(name, ssa, block))
        .any(|v| value_derives_from_source(v, ssa, cfg, state, &mut seen))
}

/// True when a Rust `p.strip_prefix(root)` test compares against a root the
/// caller may choose: a condition variable other than the receiver `p`
/// carries taint.  Passing such a test proves nothing about `p`.
pub(in crate::taint::ssa_transfer) fn strip_prefix_root_tainted(
    cond_text: &str,
    effective_vars: &[String],
    ssa: &SsaBody,
    block: BlockId,
    state: &SsaTaintState,
) -> bool {
    let receiver = crate::abstract_interp::path_domain::strip_prefix_receiver(cond_text);
    effective_vars
        .iter()
        .filter(|name| Some(name.as_str()) != receiver)
        .filter_map(|name| reaching_def_at_block_end(name, ssa, block))
        .any(|v| state.get(v).is_some_and(|t| !t.caps.is_empty()))
}

fn value_derives_from_source(
    v: SsaValue,
    ssa: &SsaBody,
    cfg: &Cfg,
    state: &SsaTaintState,
    seen: &mut Vec<SsaValue>,
) -> bool {
    if seen.contains(&v) || seen.len() > 64 {
        return false;
    }
    seen.push(v);
    if state.get(v).is_none_or(|t| t.caps.is_empty()) {
        return false;
    }
    let Some(inst) = find_inst_for_value(v, ssa) else {
        return false;
    };
    match &inst.op {
        SsaOp::Source | SsaOp::Param { .. } => true,
        SsaOp::Phi(_) | SsaOp::Assign(_) | SsaOp::FieldProj { .. } => inst
            .uses_iter()
            .into_iter()
            .any(|u| value_derives_from_source(u, ssa, cfg, state, seen)),
        SsaOp::Call { callee, .. } => {
            let info = &cfg[inst.cfg_node];
            if has_source_label_on_node(info) {
                return true;
            }
            let passes_path = info.call.is_constructor
                || matches!(
                    crate::labels::bare_method_name(callee),
                    "get"
                        | "of"
                        | "toPath"
                        | "toFile"
                        | "normalize"
                        | "toAbsolutePath"
                        | "toRealPath"
                        | "getAbsoluteFile"
                        | "getAbsolutePath"
                        | "getCanonicalFile"
                        | "getCanonicalPath"
                        | "resolve"
                        | "getParent"
                        | "toString"
                        | "valueOf"
                        | "trim"
                        | "concat"
                );
            passes_path
                && inst
                    .uses_iter()
                    .into_iter()
                    .any(|u| value_derives_from_source(u, ssa, cfg, state, seen))
        }
        _ => false,
    }
}

/// Apply Rust path-rejection / path-assertion branch narrowing to the
/// true/false branch states produced by `compute_succ_states`.
///
/// Looks up each SSA value in the per-branch `abstract_state` whose
/// `var_name` matches one of the `effective_vars` (the condition's target
/// variables) and updates its [`PathFact`] according to the classified
/// rejection / assertion idiom.
///
/// `negated` reflects the effective negation of `cond_text`: when true,
/// the condition's surface form is `!<cond_text>` (or `not <cond_text>`)
/// and the True/False successor states correspond to the *rejection* /
/// *surviving* arms inverted relative to the unwrapped condition.  The
/// narrowing functions are written against the unwrapped condition; this
/// flag lets the caller route prefix-lock / rejection-axis narrowing to
/// the arm where the unwrapped condition holds.
#[cfg(test)]
pub(in crate::taint::ssa_transfer) fn apply_path_fact_branch_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    cond_text: &str,
    effective_vars: &[String],
    ssa: &SsaBody,
) {
    apply_path_fact_branch_narrowing_with_aliases(
        true_state,
        false_state,
        &classify_path_branch(cond_text),
        effective_vars,
        ssa,
        BlockId(0),
        None,
        false,
    );
}

pub(in crate::taint::ssa_transfer) fn apply_path_fact_branch_narrowing_with_aliases(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    class: &PathBranchClass,
    effective_vars: &[String],
    ssa: &SsaBody,
    block: BlockId,
    base_aliases: Option<&crate::ssa::alias::BaseAliasResult>,
    negated: bool,
) {
    use crate::abstract_interp::PathFact;
    use crate::abstract_interp::path_domain::{PathAssertion, PathRejection};

    // The (state-independent) text classification is precomputed in `class`
    // and memoized per condition node by the caller — see [`classify_path_branch`]
    // / [`BranchCondClass`].
    let rejection_axes = &class.rejection_axes;
    let assertion = &class.assertion;

    if rejection_axes.is_empty()
        && matches!(assertion, PathAssertion::None)
        && class.rejected_separators.is_empty()
    {
        return;
    }

    // Resolve the "safe arm" for the rejection axes.
    //
    // `classify_path_rejection_axes` reports axes that hold on the FALSE
    // branch of `cond_text` AS WRITTEN, with one exception: the
    // `!filepath.IsLocal(...)` Go idiom is matched at the clause level
    // and the classifier consumes the leading `!` itself (the safe arm
    // remains the FALSE branch of the whole condition).
    //
    // For polarity-blind atoms like `!path.contains("..")`, the
    // classifier ignores the leading `!` and still extracts `..`.  In
    // that shape, AST detects the unary `!` and sets
    // `condition_negated = true`, but the rejection axis's *true* safe
    // arm is the TRUE branch of the whole condition.  So when
    // `negated == true` AND no clause is the pre-negated IsLocal idiom,
    // flip the narrow target.
    let rejection_pre_negated = class.rejection_pre_negated;
    let rejection_safe_is_true = negated && !rejection_pre_negated;

    // A path-shape rejection says nothing about SQL, shell, HTML or any
    // other sink class, so it never marks the variable validated.  When
    // the condition rejects both `..` segments and absolute paths, the
    // surviving value is a relative, `..`-free path, which is the same
    // two-axis test `PathFact::is_path_traversal_safe` applies at the
    // sink.  Clear `Cap::FILE_IO` from the taint in that case so the
    // proof survives shapes the abstract state cannot follow (C
    // out-param copies such as `strncpy(buf, path, n)`).  A single axis
    // (`..` only, or `/` only) leaves taint untouched and FILE_IO is
    // decided by the PathFact narrowing below.  Restricted to a single
    // condition variable: with `a.includes("..") || b.startsWith("/")`
    // neither variable is proven safe on both axes.
    //
    // `startswith("..")` rejects the `..` axis only for a lexically
    // normalized value, whose `..` components are all leading; the reaching
    // definition's PathFact says whether that holds.
    let rejects_absolute = rejection_axes
        .iter()
        .any(|a| matches!(a, PathRejection::AbsoluteSlash | PathRejection::IsAbsolute));
    let rejects_dotdot = rejection_axes.contains(&PathRejection::DotDot)
        || (rejection_axes.contains(&PathRejection::LeadingDotDot)
            && effective_vars.len() == 1
            && reaching_def_at_block_end(&effective_vars[0], ssa, block).is_some_and(|v| {
                let safe_state: &SsaTaintState = if rejection_safe_is_true {
                    true_state
                } else {
                    false_state
                };
                safe_state.abstract_state.as_ref().is_some_and(|abs| {
                    abs.get(v).path.normalized == crate::abstract_interp::Tri::Yes
                })
            }));
    if rejects_dotdot && rejects_absolute && effective_vars.len() == 1 {
        let safe_state: &mut SsaTaintState = if rejection_safe_is_true {
            &mut *true_state
        } else {
            &mut *false_state
        };
        clear_cap_alias_aware(
            safe_state,
            &effective_vars[0],
            Cap::FILE_IO,
            ssa,
            base_aliases,
        );
    }

    // Narrow the SSA value of each condition variable that reaches the
    // branch.  A later redefinition (`p = req.query.b` after the check) is
    // a different value and must not inherit the narrowed fact.
    let mut targets: smallvec::SmallVec<[SsaValue; 2]> = smallvec::SmallVec::new();
    for var_name in effective_vars {
        if let Some(v) = reaching_def_at_block_end(var_name, ssa, block) {
            targets.push(v);
        }
    }
    if targets.is_empty() {
        return;
    }

    // Apply rejection: true branch = reject (widen to Top / leave alone),
    // false branch = narrow the axis.  The plan's polarity rule about
    // whether the enclosing block inherits the narrowing when the true
    // branch terminates is enforced by the existing CFG successor graph ,
    // when the true branch returns/panics, only the false state reaches
    // subsequent blocks and the narrowed fact propagates naturally.
    let narrow_false = |fact: &mut PathFact| {
        for axis in rejection_axes.iter() {
            match axis {
                PathRejection::DotDot => {
                    fact.dotdot = crate::abstract_interp::Tri::No;
                }
                PathRejection::AbsoluteSlash | PathRejection::IsAbsolute => {
                    fact.absolute = crate::abstract_interp::Tri::No;
                }
                // Lexical normalisation leaves `..` only at the start of a
                // relative path, so a normalized value that does not start
                // with `..` has none.  Any other value may still hold one
                // in the middle.
                PathRejection::LeadingDotDot => {
                    if fact.normalized == crate::abstract_interp::Tri::Yes {
                        fact.dotdot = crate::abstract_interp::Tri::No;
                    }
                }
                PathRejection::None => {}
            }
        }
    };

    // The confinement of a path-view receiver binds to the chain's root
    // variable alone; the other variables of the condition (the root being
    // compared against) are not narrowed.
    //
    // Confinement under a root proves nothing when the root itself is
    // attacker controlled: `f.toPath().normalize().startsWith(r)` passes for
    // any `f` when the attacker also picks `r`.  The caller sets
    // `view_root_untrusted` when the root derives from a source.
    let view_root_def = class
        .view
        .as_ref()
        .and_then(|view| reaching_def_at_block_end(&view.root, ssa, block));
    let view_clears_dotdot = !class.view_root_untrusted
        && class
            .view
            .as_ref()
            .is_some_and(|v| v.normalizes && v.path_valued);
    let assertion_targets: smallvec::SmallVec<[SsaValue; 2]> = match class.view.as_ref() {
        Some(view) if effective_vars.contains(&view.root) => view_root_def.into_iter().collect(),
        _ => targets.clone(),
    };

    // Apply assertion (positive): the branch where it holds narrows
    // prefix_lock.
    let narrow_assertion = |fact: &mut PathFact| {
        if let PathAssertion::PrefixLock(root) | PathAssertion::PrefixLockUnless(root) = assertion {
            let mut updated = fact.clone().with_prefix_lock(root);
            // A lexically normalized path holds `..` only as leading
            // components, and a path that starts with a root that is not
            // itself `..` has none.
            if updated.normalized == crate::abstract_interp::Tri::Yes && !root.starts_with("..") {
                updated.dotdot = crate::abstract_interp::Tri::No;
            }
            // `f.toPath().normalize().startsWith(root)`: the guard tested the
            // normalized view of this variable, whose `..` components are
            // all leading, so passing it proves the location stays under the
            // root.  Only a `Path` view qualifies (component-wise compare).
            if view_clears_dotdot && !root.starts_with("..") {
                updated.dotdot = crate::abstract_interp::Tri::No;
            }
            *fact = updated;
        }
    };

    // Apply rejection axes to the safe arm.  The rejection classifier
    // (`has_negated_filepath_is_local` + `classify_path_rejection_atom`)
    // reports axes that hold on the FALSE branch of `cond_text` AS
    // WRITTEN, with one exception: the `!filepath.IsLocal(...)` Go idiom
    // is matched at the clause level and the classifier consumes the
    // leading `!` itself (safe arm remains the FALSE branch).
    //
    // For polarity-blind atoms like `!path.contains("..")` the classifier
    // ignores the leading `!` but AST-level negation flips the safe arm
    // to TRUE.  Use the same `rejection_safe_is_true` resolution as the
    // FILE_IO clear above so soundness is consistent.
    let rejection_state: &mut SsaTaintState = if rejection_safe_is_true {
        &mut *true_state
    } else {
        &mut *false_state
    };
    // A rejected separator is recorded as a character the string lacks; a
    // value that holds neither `/` nor `\` has no root on any platform.
    let rejected_separators = class.rejected_separators;
    for v in &targets {
        if let Some(ref mut abs) = rejection_state.abstract_state {
            let mut av = abs.get(*v);
            narrow_false(&mut av.path);
            if !rejected_separators.is_empty() {
                av.string.absent = av.string.absent.union(rejected_separators);
                if av.string.absent.contains('/') && av.string.absent.contains('\\') {
                    av.path.absolute = crate::abstract_interp::Tri::No;
                }
            }
            if !av.is_top() {
                Arc::make_mut(abs).set(*v, av);
            }
        }
    }

    // Apply prefix-lock assertion to the cond-holds branch.  Unlike the
    // rejection classifier, `classify_path_assertion` is naive about
    // leading negation — it just searches cond_text for a
    // `starts_with`-like substring.  When `condition_negated` is true
    // (e.g. `if !target.startsWith(ROOT) { return; }`) the assertion
    // actually holds on the *false* CFG edge, where the sink is reached.
    // Flip the destination state in that case so the lock attaches to
    // the surviving block.
    // `PrefixLockUnless` (`strpos($p, $root) !== 0`) holds on the opposite
    // edge.
    let holds_on_true = !negated ^ matches!(assertion, PathAssertion::PrefixLockUnless(_));
    let assertion_state = if holds_on_true {
        &mut *true_state
    } else {
        &mut *false_state
    };
    for v in &assertion_targets {
        if let Some(ref mut abs) = assertion_state.abstract_state {
            let mut av = abs.get(*v);
            narrow_assertion(&mut av.path);
            if !av.is_top() {
                Arc::make_mut(abs).set(*v, av);
            }
        }
    }
}
