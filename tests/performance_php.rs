//! PHP array identity, positional semantics, growth and structural bounds.
use nyx_scanner::{
    ast::{analyse_file_fused, run_rules_on_bytes},
    commands::scan::Diag,
    performance::{Bound, Value, WorkBoundKind},
    utils::config::{Config, PerformanceMode},
};
use std::path::Path;

fn full() -> Config {
    let mut c = Config::default();
    c.advisory.performance = PerformanceMode::Full;
    c
}

fn scan(src: &str, c: &Config) -> Vec<Diag> {
    let mut hits = run_rules_on_bytes(src.as_bytes(), Path::new("Report.php"), c, None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("perf.php."))
        .collect::<Vec<_>>();
    hits.sort_by_key(|d| (d.line, d.col));
    hits
}

fn review(body: &str) -> Vec<Diag> {
    scan(
        &format!("<?php function report(array $rows, array $keys) {{ {body} }}"),
        &full(),
    )
}

const REPORT: &str = r"<?php
namespace Reports;
use function in_array as includes;
class Report {
    public static function missing(array $rows, array $keys): array {
        $known = $keys;
        $out = [];
        foreach ($rows as $i => $row) {
            if (!includes($row, $known, true)) $out[] = $row;
        }
        return $out;
    }
}
";

#[test]
fn strict_lookup_in_a_condition_uses_the_original_array() {
    let hits = scan(REPORT, &full());
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert_eq!(d.id, "perf.php.repeated_linear_search");
    assert_eq!(d.line, 9);
    assert!(!d.finding_id.is_empty());
    let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
    assert_eq!(w.function, "Report::missing");
    assert_eq!(w.loop_span.line, 8);
    assert_eq!(w.operation_span.line, 9);
    assert_eq!(w.work_bound.as_deref(), Some("count($rows) × count($keys)"));
    assert_eq!(w.bound_kind, WorkBoundKind::InputProduct);
    assert!(w.suggestion.contains("numeric strings"));
    let mut disabled = full();
    disabled.analysis.disabled_rules.push(d.id.clone());
    assert!(scan(REPORT, &disabled).is_empty());
    assert!(scan(REPORT, &Config::default()).is_empty());
    let mut off = Config::default();
    off.advisory.database = true;
    off.advisory.performance = PerformanceMode::Off;
    assert!(scan(REPORT, &off).is_empty());
}

#[test]
fn counted_loop_has_distinct_inputs_and_a_first_key_contract() {
    let src = "<?php function positions(array $rows, array $keys) { for($i=0;$i<count($rows);++$i) $out[]=array_search($rows[$i],$keys,true); }";
    let a =
        analyse_file_fused(src.as_bytes(), Path::new("Report.php"), &full(), None, None).unwrap();
    let f = a.summaries.iter().find(|s| s.name == "positions").unwrap();
    let facts = f.performance.as_ref().unwrap();
    assert_eq!(facts.operations[0].subject, Value::Param(1));
    assert_eq!(facts.operations[0].arguments.len(), 3);
    assert_eq!(
        facts.cost.cpu.evaluate(&|v| match v {
            Bound::Length(Value::Param(0)) => Some(9),
            Bound::Length(Value::Param(1)) => Some(8),
            _ => None,
        }),
        Some(72)
    );
    let hits = scan(src, &full());
    let [d] = hits.as_slice() else {
        panic!("{hits:?}")
    };
    assert!(d.message.as_ref().unwrap().contains("0 from false"));
    for alt in [
        src.replace("++$i", "$i--"),
        src.replace("count($rows)", "8"),
        src.replace("count($rows)", "01"),
        src.replace("$i=0", "$i=1"),
        src.replace("++$i", "++$i, --$i"),
        src.replace("$out[]=", "$i=0; $out[]="),
    ] {
        assert!(scan(&alt, &full()).is_empty(), "{alt}");
    }
}

#[test]
fn explicit_probes_require_a_strict_first_match() {
    let code = "$hits=0; foreach ($rows as $row) {foreach ($keys as $key) {if ($row === $key) { $hits++; break; }}}";
    let hits = review(code);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].id, "perf.php.repeated_linear_search");
    for alt in [
        code.replace("===", "=="),
        code.replace("break;", ""),
        code.replace("break;", "break 2;"),
        code.replace("$hits++;", "save($row);"),
        code.replace("$row ===", "$key ==="),
        code.replace("as $key", "as &$key"),
    ] {
        assert!(review(&alt).is_empty(), "{alt}");
    }
}

#[test]
fn reductions_and_read_only_copies() {
    let src = r"foreach($rows as $x){
        $out[] = \array_sum($keys);
        $out[] = MIN($keys);
        $out[] = max($keys);
        $out[] = array_product($keys);
        $out[] = array_reverse($keys)[$x];
        $out[] = count(array_keys($keys));
        $out[] = count(array_reverse($keys, true));
    }";
    let hits = review(src);
    assert_eq!(hits.len(), 7, "{hits:?}");
    for (i, d) in hits.iter().enumerate() {
        assert_eq!(
            d.id,
            if i < 4 {
                "perf.php.invariant_computation"
            } else {
                "perf.php.repeated_allocation"
            }
        );
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(w.work_bound.as_deref(), Some("count($rows) × count($keys)"));
        assert_eq!(
            w.work_unit.as_deref(),
            Some(if i < 4 {
                "element visits"
            } else {
                "elements copied"
            })
        );
    }
    for expr in [
        "array_values($keys)[0]",
        "array_reverse($keys)",
        "array_keys($keys, $x)[0]",
        "array_slice($keys, 1)[0]",
        "array_sum($x)",
        "max($keys,$x)",
        "count($keys)",
        "min(...$keys)",
    ] {
        assert!(
            review(&format!("foreach($rows as $x) $out[]={expr};")).is_empty(),
            "{expr}"
        );
    }
}

#[test]
fn rebuilding_packed_arrays_has_an_explicit_width() {
    for (rhs, factor) in [
        ("array_merge($out,[$x])", ""),
        ("[...$out,$x]", ""),
        ("array_merge($out,[$x,0])", "2 × "),
    ] {
        let code = format!("$out=[]; foreach($rows as $x) $out={rhs}; return $out;");
        let hits = review(&code);
        let [d] = hits.as_slice() else {
            panic!("{code}: {hits:?}")
        };
        assert_eq!(d.id, "perf.php.growing_concatenation");
        let w = d.evidence.as_ref().unwrap().performance.as_ref().unwrap();
        assert_eq!(
            w.work_bound.as_ref().unwrap(),
            &format!("{factor}count($rows) × (count($rows) + 1) / 2")
        );
        assert_eq!(w.work_unit.as_deref(), Some("elements copied"));
    }
    for stmt in [
        "$out[]=$x;",
        "$out.=$x;",
        "$out=array_merge($out,['k'=>$x]);",
        "$out=array_merge($out,[]);",
        "$out=array_merge([$x],$out);",
        "$out=array_merge($keys,[$x]);",
        "$out=[...$out,...$x];",
        "save($out); $out=array_merge($out,[$x]);",
    ] {
        assert!(
            review(&format!("$out=[]; foreach($rows as $x){{{stmt}}}")).is_empty(),
            "{stmt}"
        );
    }
}

#[test]
fn reject_changed_inputs_loose_membership_deferred_and_one_shot_paths() {
    let loop_ = "foreach($rows as $x) { in_array($x,$keys,true); }";
    for change in [
        "in_array($x,$keys);",
        "in_array($x,$keys,false);",
        "in_array(needle:$x,haystack:$keys,strict:true);",
        "$keys[]=1; in_array($x,$keys,true);",
        "unset($keys[0]); array_sum($keys);",
        "sort($keys); array_sum($keys);",
        "$copy=&$keys; array_sum($keys);",
        "$keys=$x; array_sum($keys);",
        "$$x=[]; array_sum($keys);",
        "$rows[]=1; array_sum($keys);",
        "$f=fn()=>array_sum($keys);",
        "$f=function() use ($keys) {return array_sum($keys);};",
        "if(false) array_sum($keys);",
        "false && array_sum($keys);",
        "true || array_sum($keys);",
        "$total ??= array_sum($keys);",
        "if(!isset($total)) $total=array_sum($keys);",
        "return array_sum($keys);",
        "array_sum($keys); break;",
        "if($x) { array_sum($keys); return; }",
        "continue; array_sum($keys);",
    ] {
        let src = loop_.replace("in_array($x,$keys,true);", change);
        assert!(review(&src).is_empty(), "{src}");
    }
    for alt in [
        loop_.replace("as $x", "as &$x"),
        loop_.replace("as $x", "as $keys"),
        loop_.replace("in_array", "Custom::in_array"),
        loop_.replace("in_array", r"\My\in_array"),
    ] {
        assert!(review(&alt).is_empty(), "{alt}");
    }
}

#[test]
fn one_shot_guards_and_unmodeled_mutators_do_not_prove_repetition() {
    for code in [
        "$s=null; foreach($rows as $x) if($s===null) $s=array_sum($keys);",
        "$s=null; foreach($rows as $x) {if($s!==null) continue; $s=array_sum($keys);}",
        "foreach($rows as $x) {if(isset($s)) continue; $s=array_sum($keys);}",
        "$s=null; foreach($rows as $x) $s===null && ($s=array_sum($keys));",
        "$enabled=false; foreach($rows as $x) if($enabled) array_sum($keys);",
        "foreach($rows as $x) if(!true) array_sum($keys);",
        "foreach($rows as $i=>$x) { if($i!==0) continue; array_sum($keys); }",
        "foreach($rows as $x) { array_sum($keys); $s=1; if(true)break; }",
        "for($i=0;$i<count($rows);++$i) { if($i>=1)break; array_sum($keys); }",
        "for($i=0;$i<count($rows);++$i) { array_sum($keys); stop($i); }",
        "for($i=0;$i<count($rows);++$i): array_sum($keys); break; endfor;",
        "foreach($rows as $x) { try{array_push($keys,$x);}catch(Exception $e){} array_sum($keys); }",
        "foreach($rows as $x) { foreach ($x as $v) array_push($keys,$v); array_sum($keys); }",
        "foreach($rows as $x) { new class($keys){function __construct(&$k){$k[]=1;}}; array_sum($keys); }",
    ] {
        assert!(review(code).is_empty(), "{code}");
    }
    let alias = r"<?php namespace N; use function extract as inject;
        function f(array $rows,array $keys){ foreach($rows as $x){inject($x); \in_array($x,$keys,true);} }";
    assert!(scan(alias, &full()).is_empty());
}

#[test]
fn unique_keys_and_counted_indices_are_distinct_from_repeated_values() {
    for src in [
        "foreach($rows as $k=>$x) { if($k!=='first')continue; array_sum($keys); }",
        "foreach($rows as $k=>$x) { if($k===$keys[0]) array_sum($keys); }",
        "for($i=0;$i<count($rows);$i++) if(!$i) array_sum($keys);",
        "for($i=0;$i<count($rows);$i++) if($i===count($rows)-1) array_sum($keys);",
        "foreach($rows as $x) { if($x){} elseif(true){} else {array_sum($keys);} }",
        "if(count($rows)===1) foreach($rows as $x) array_sum($keys);",
        "foreach($rows as $x){array_sum($keys); if(true){echo $x;break;}}",
        "foreach($rows as $x){if(true)continue; array_sum($keys);}",
    ] {
        assert!(review(src).is_empty(), "{src}");
    }
    let hits = review("foreach($rows as $x) if($x>0) array_sum($keys);");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0]
            .evidence
            .as_ref()
            .unwrap()
            .performance
            .as_ref()
            .unwrap()
            .conditional
    );
}
