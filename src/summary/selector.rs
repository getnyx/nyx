//! Exact return dependencies for a small fragment of pure helpers.
//! Bit `n` describes valuation `n`, with the first guard most significant.
//! Unused guard positions leave both bit values feasible.

use crate::ssa::{SsaBody, SsaInst, SsaOp, SsaValue};
use crate::{cfg::NodeInfo, symbol::Lang};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

#[path = "selector_syntax.rs"]
mod syntax;
pub(crate) use syntax::extract;

const TRUE: [u8; 3] = [0xf0, 0xcc, 0xaa];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selector {
    pub(crate) arity: usize,
    /// Formal positions in decision order.
    pub(crate) guards: Vec<usize>,
    /// (returned formal position, valuations that select it).
    pub(crate) returns: Vec<(usize, u8)>,
}

fn definition(ssa: &SsaBody, value: SsaValue) -> Option<&SsaInst> {
    let block = ssa.value_defs.get(value.0 as usize)?.block;
    ssa.blocks
        .get(block.0 as usize)?
        .body
        .iter()
        .find(|inst| inst.value == value)
}

fn constant_guard(caller: &SsaBody, value: SsaValue, text: &str) -> Option<bool> {
    // Copy propagation can even erase a same-name computation (`p = !p`).
    // The original definitions remain indexed after dead code elimination.
    let name = caller.value_defs.get(value.0 as usize)?.var_name.as_ref()?;
    if caller
        .value_defs
        .iter()
        .filter(|d| d.var_name.as_ref() == Some(name))
        .nth(1)
        .is_some()
    {
        return None;
    }
    match text {
        "true" | "True" => Some(true),
        "false" | "False" => Some(false),
        _ => None,
    }
}

impl Selector {
    /// A set bit represents a guard assignment consistent with the call.
    pub(crate) fn feasible(
        &self,
        caller: &SsaBody,
        args: &[SmallVec<[SsaValue; 2]>],
        info: &NodeInfo,
        lang: Lang,
    ) -> Option<u8> {
        if !(2..=8).contains(&self.arity)
            || !(1..=3).contains(&self.guards.len())
            || self
                .guards
                .iter()
                .enumerate()
                .any(|(i, &g)| g >= self.arity || self.guards[..i].contains(&g))
            || self.returns.windows(2).any(|w| w[0].0 >= w[1].0)
        {
            return None;
        }
        let call = &info.call;
        // SSA may append an implicit group containing the callee name.
        let explicit = args.get(..call.arg_uses.len())?;
        if explicit.len() != self.arity
            || call.arg_bool_literals.len() != self.arity
            || !call.kwargs.is_empty()
            || !call.kw_arg_positions.is_empty()
            || call.receiver.is_some()
            || call.is_constructor
            || self.returns.iter().any(|&(i, _)| i >= explicit.len())
        {
            return None;
        }
        // Require simple arguments throughout. Another argument expression
        // could modify a guard between reads. Check names too, since copy
        // propagation can replace a local like `neg = !p` with `p`.
        for (i, (uses, names)) in explicit.iter().zip(&call.arg_uses).enumerate() {
            match (uses.as_slice(), names.as_slice(), call.arg_bool_literals[i]) {
                ([], [], Some(_)) => (),
                // Unscoped lowering omits SSA values for formals.
                // An unreturned name is either unused or an independent
                // unknown guard. In either case it adds no constraint.
                ([], [_], None)
                    if call.arg_bare_names & (1 << i) != 0
                        && !self.returns.iter().any(|&(p, _)| p == i) => {}
                ([v], [name], None)
                    if call.arg_bare_names & (1 << i) != 0
                        && !name.contains('.')
                        && caller.value_defs.get(v.0 as usize)?.var_name.as_ref() == Some(name) => {
                }
                _ => return None,
            }
        }
        let mut feasible = u8::MAX;
        let mut unknowns: SmallVec<[(SsaValue, u8); 3]> = SmallVec::new();
        for (slot, &index) in self.guards.iter().enumerate() {
            let yes = *TRUE.get(slot)?;
            let constant = match explicit.get(index)?.as_slice() {
                [] => match call.arg_bool_literals[index] {
                    Some(value) => value,
                    None => continue,
                },
                // Boolean names can be shadowed in Go or expanded by the C
                // preprocessor. C++ assignments may use a custom conversion.
                [_] if matches!(lang, Lang::C | Lang::Go | Lang::Cpp) => continue,
                [v] => match &definition(caller, *v)?.op {
                    SsaOp::Const(Some(text)) => constant_guard(caller, *v, text)?,
                    SsaOp::Param { .. } if !caller.synthetic_externals.contains(v) => {
                        // PHP can coerce the same value differently for each
                        // formal. Python truth tests can invoke user code.
                        if matches!(
                            lang,
                            Lang::JavaScript | Lang::TypeScript | Lang::Rust | Lang::Java
                        ) {
                            if let Some((_, previous)) = unknowns.iter().find(|(u, _)| u == v) {
                                feasible &= !(previous ^ yes);
                            } else {
                                unknowns.push((*v, yes));
                            }
                        }
                        continue;
                    }
                    _ => return None,
                },
                _ => return None,
            };
            feasible &= if constant { yes } else { !yes };
        }
        (feasible != 0).then_some(feasible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cfg::BodyCfg,
        ssa::{lower_to_ssa_with_params, optimize_ssa},
        summary::SinkSiteLocator,
        symbol::Lang,
    };

    fn parse(lang: &str, code: &str) -> (tree_sitter::Tree, BodyCfg) {
        let (grammar, path) = match lang {
            "rust" => (tree_sitter_rust::LANGUAGE, "test.rs"),
            "cpp" => (tree_sitter_cpp::LANGUAGE, "test.cpp"),
            "c" => (tree_sitter_c::LANGUAGE, "test.c"),
            "go" => (tree_sitter_go::LANGUAGE, "test.go"),
            "java" => (tree_sitter_java::LANGUAGE, "Test.java"),
            "ruby" => (tree_sitter_ruby::LANGUAGE, "test.rb"),
            "php" => (tree_sitter_php::LANGUAGE_PHP, "test.php"),
            "typescript" => (tree_sitter_typescript::LANGUAGE_TYPESCRIPT, "test.ts"),
            "python" => (tree_sitter_python::LANGUAGE, "test.py"),
            "javascript" => (tree_sitter_javascript::LANGUAGE, "test.js"),
            _ => unreachable!(),
        };
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&grammar.into()).unwrap();
        let tree = parser.parse(code, None).unwrap();
        assert!(!tree.root_node().has_error(), "{code}");
        let mut file = crate::cfg::build_cfg(&tree, code.as_bytes(), lang, path, None);
        (tree, file.bodies.swap_remove(1))
    }

    fn lower(lang: &str, code: &str) -> (SsaBody, BodyCfg) {
        let (_, body) = parse(lang, code);
        let ssa = lower_to_ssa_with_params(
            &body.graph,
            body.entry,
            body.meta.name.as_deref(),
            false,
            &body.meta.params,
        )
        .unwrap();
        (ssa, body)
    }

    fn selector(lang: &str, code: &str) -> Option<Selector> {
        let (tree, body) = parse(lang, code);
        let locator = SinkSiteLocator {
            tree: &tree,
            bytes: code.as_bytes(),
            file_rel: "test",
            package_prefix_len: 0,
        };
        extract(
            &locator,
            body.meta.span,
            &body.meta.params,
            Lang::from_slug(lang).unwrap(),
        )
    }

    #[test]
    fn selectors_match_formal_positions_in_every_frontend() {
        for (lang, code) in [
            (
                "python",
                "def choose(a:bool,x,y):\n    if not a:\n        return x\n    else:\n        return y\n",
            ),
            (
                "javascript",
                "function choose(a,x,y){ if (!a) {return x;} else {return y;} }",
            ),
            (
                "typescript",
                "export function choose(a:boolean,x:string,y:string):string{ if (!a) {return x;} else {return y;} }",
            ),
            (
                "java",
                "class Test { public static String choose(boolean a,String x,String y){if(!a) return x; else return y;}}",
            ),
            (
                "go",
                "package main\nfunc choose(a bool,x,y string) string { if !a { return x } else { return y } }\n",
            ),
            (
                "ruby",
                "def choose(a,x,y)\n if !a\n  return x\n else\n  return y\n end\nend\n",
            ),
            (
                "php",
                "<?php function choose($a,$x,$y){if (!$a) {return $x;} else {return $y;}}",
            ),
            (
                "rust",
                "pub fn choose<'a>(a:bool,x:&'a str,y:&'a str)-> &'a str{ if !a {return x;} else {return y;} }",
            ),
            (
                "c",
                "const char *choose(bool a,const char *x,const char *y){if (!a) {return x;} else {return y;}}",
            ),
            (
                "cpp",
                "std::string choose(bool a,const std::string& x,const std::string& y){if (!a) {return x;} else {return y;}}",
            ),
        ] {
            let s = selector(lang, code).unwrap_or_else(|| panic!("{lang}: {code}"));
            assert_eq!(s.arity, 3);
            assert_eq!(s.guards, [0]);
            assert_eq!(s.returns, [(1, 0x0f), (2, 0xf0)]);
        }
    }

    #[test]
    fn conditional_values_and_chained_tests_share_guard_masks() {
        for (lang, code) in [
            (
                "python",
                "def choose(a,b,x,y):\n    return x if a else (y if b else x)\n",
            ),
            (
                "python",
                "def choose(a,b,x,y):\n    if a: return x\n    elif b: return y\n    else: return x\n",
            ),
            (
                "php",
                "<?php function choose($a,$b,$x,$y){if($a) return $x; elseif($b) return $y; else return $x;}",
            ),
            (
                "javascript",
                "function choose(a,b,x,y){return a ? x : (!(b) ? (x) : y);}",
            ),
            (
                "ruby",
                "def choose(a,b,x,y)\n return x if a\n b ? y : x\nend\n",
            ),
            (
                "rust",
                "fn choose(a:bool,b:bool,x:i32,y:i32)->i32{return if a {x} else if b {y} else {x};}",
            ),
        ] {
            let s = selector(lang, code).unwrap_or_else(|| panic!("{lang}: {code}"));
            assert_eq!(s.guards, [0, 1]);
            assert_eq!(s.returns, [(2, 0xf3), (3, 0x0c)]);
        }
    }

    #[test]
    fn rejects_effectful_signatures_and_hidden_initializers() {
        for (lang, code) in [
            (
                "javascript",
                "async function choose(a,x,y){ if(a) return x; return y; }",
            ),
            (
                "javascript",
                "function choose(a=true,x,y){if(a) return x; return y;}",
            ),
            (
                "javascript",
                "function choose({a},x,y){if(a) return x; return y;}",
            ),
            (
                "javascript",
                "function choose(a,x,...y){if(a) return x; return y;}",
            ),
            (
                "typescript",
                "function choose(a=true,x:string,y:string){ if(a) return x; return y; }",
            ),
            (
                "python",
                "def choose(a,x,y):\n    if a: return x,\n    return y\n",
            ),
            (
                "python",
                "def choose(a,x,y=False):\n    if a: return x\n    return y\n",
            ),
            (
                "ruby",
                "def choose(a,x,y=nil)\n if a\n return x\n end\n return y\nend\n",
            ),
            (
                "php",
                "<?php function choose(&$a,$x,$y){if($a) return $x; return $y;}",
            ),
            (
                "go",
                "package p\nfunc choose(a bool,x,y string) string { if log(); a { return x }; return y }\n",
            ),
            (
                "rust",
                "async fn choose(a:bool,x:String,y:String)->String{if a {return x;} return y;}",
            ),
            (
                "c",
                "int choose(int a,int x,int y,...){if(a) return x; return y;}",
            ),
            (
                "c",
                "int choose(volatile int a,int x,int y){if(a) return x; return y;}",
            ),
            (
                "cpp",
                "Foo choose(bool a,Foo x,Foo y){if(a) return x; return y;}",
            ),
            (
                "cpp",
                "int choose(Flag a,int x,int y){if(a) return x; return y;}",
            ),
            (
                "cpp",
                "int choose(bool a,int x,int y){if(log();a) return x; return y;}",
            ),
            (
                "java",
                "class Test { String choose(boolean a,String x,String y){if(a) return x; return y;} }",
            ),
            (
                "java",
                "class Test { static synchronized int choose(boolean a,int x,int y){if(a) return x; return y;} }",
            ),
        ] {
            assert!(selector(lang, code).is_none(), "{code}");
        }
    }

    #[test]
    fn partial_trees_allow_negation_and_shared_returns() {
        for (lang, code) in [
            (
                "python",
                "def choose(x,b,y,a):\n    if not a:\n        if b:\n            return x\n    return y\n",
            ),
            (
                "javascript",
                "function choose(x,b,y,a) { if (!a) { if (b) return x; } return y; }",
            ),
        ] {
            let s = selector(lang, code).unwrap();
            assert_eq!(s.arity, 4);
            assert_eq!(s.guards, [3, 1]);
            assert_eq!(s.returns, [(0, 0x0c), (2, 0xf3)]);
        }
        let one = selector(
            "python",
            "def choose(a,x,y):\n    if a:\n        return x\n    else:\n        return y\n",
        )
        .unwrap();
        assert_eq!(one.returns, [(1, 0xf0), (2, 0x0f)]);
    }

    #[test]
    fn rejects_effects_fallthrough_and_ambiguous_single_operand_expressions() {
        for body in [
            "if (a) return x;",
            "if (a) return [x]; return y;",
            "if (a) return x + 1; return y;",
            "if (a + 1) return x; return y;",
            "if (a.value) return x; return y;",
            "if (a) return unknown; return y;",
            "if (a) { log(); return x; } return y;",
            "if (a) { x++; return x; } return y;",
            "if (a) { if (a) return x; } return y;",
            "if (a) if (b) if (c) if (d) return x; return y;",
            "return a ? log(x) : y;",
            "return a ? x : (y, x);",
            "return !!a ? x : y;",
            "return a ? (a ? x : y) : y;",
            "a ? x : y;",
        ] {
            let code = format!("function choose(a,b,c,d,x,y) {{ {body} }}");
            assert!(selector("javascript", &code).is_none(), "{body}");
        }
        for (lang, code) in [
            (
                "python",
                "def choose(a,x,y):\n    if a:\n        del x\n        return x\n    return y\n",
            ),
            (
                "python",
                "def choose(a,x,y):\n    return (x if a else y),\n",
            ),
            ("php", "<?php function choose($a,$x,$y){return $a ?: $y;}"),
            (
                "ruby",
                "def choose(a,x,y)\n if a then x else return y end\n y\nend\n",
            ),
            (
                "ruby",
                "def choose(a,x,y)\n return (if a then x end)\n y\nend\n",
            ),
            ("rust", "fn choose(a:bool,x:i32,y:i32){if a {x;} else {y;}}"),
        ] {
            assert!(selector(lang, code).is_none(), "{code}");
        }
    }

    #[test]
    fn unscoped_guards_do_not_erase_proven_constants_or_supply_payloads() {
        let code = "def trial(p):\n    f = False\n    t = True\n    x = paint()\n    y = 'grey'\n    choose(f,p,t,x,y)\n";
        let (_, body) = lower("python", code);
        let mut caller = crate::ssa::lower_to_ssa(&body.graph, body.entry, None, true).unwrap();
        optimize_ssa(&mut caller, &body.graph, None);
        let inst = caller
            .blocks
            .iter()
            .flat_map(|b| &b.body)
            .find(|inst| matches!(&inst.op, SsaOp::Call { callee, .. } if callee == "choose"))
            .unwrap();
        let SsaOp::Call { args, .. } = &inst.op else {
            unreachable!()
        };
        let node = &body.graph[inst.cfg_node];
        assert!(args[1].is_empty());
        let mut s = Selector {
            arity: 5,
            guards: vec![0, 1, 2],
            returns: vec![(3, 0x01), (4, 0xfe)],
        };
        assert_eq!(s.feasible(&caller, args, node, Lang::Go), Some(0xff));
        assert_eq!(
            s.feasible(&caller, args, node, Lang::JavaScript),
            Some(0x0a)
        );
        assert_eq!(s.feasible(&caller, args, node, Lang::Python), Some(0x0a));
        s.returns[0].0 = 1;
        assert_eq!(s.feasible(&caller, args, node, Lang::Python), None);
        s.guards = vec![0, 2];
        s.returns = vec![(3, 0x0c), (4, 0xf3)];
        assert_eq!(s.feasible(&caller, args, node, Lang::Python), Some(0x0c));
    }

    #[test]
    fn caller_arguments_are_checked_even_after_optimization() {
        let s = selector(
            "javascript",
            "function choose(a,b,c,x,y) {
            if (a) { if (b) return x; else return y; }
            else { if (c) return x; else return y; }
        }",
        )
        .unwrap();
        assert_eq!(s.returns, [(3, 0xca), (4, 0x35)]);
        for (lang, code) in [
            (
                "javascript",
                "function trial(p,q,x,y,True) {
                const f = false; const t = true; const neg = !p; const str = 'false';
                choose(p,p,p,x,y); choose(p,q,p,x,y); choose(f,t,p,x,y);
                choose(false,true,false,x,y); choose(True,p,q,x,y);
                choose(str,t,p,x,y); choose(p,!p,p,x,y); choose(p,neg,p,x,y);
                choose(p.attr,p,p,x,y); choose(t,t,t,x);
                let h=false; h=!h; choose(h,t,t,x,y);
            }",
            ),
            (
                "python",
                r#"def trial(p,q,x,y,true):
    f = False
    t = True
    neg = not p
    text = 'false'
    choose(p,p,p,x,y)
    choose(p,q,p,x,y)
    choose(f,t,p,x,y)
    choose(False,True,False,x,y)
    choose(true,p,q,x,y)
    choose(text,t,p,x,y)
    choose(p,not p,p,x,y)
    choose(p,neg,p,x,y)
    choose(p.attr,p,p,x,y)
    choose(t,t,t,x)
    h = False
    h = not h
    choose(h,t,t,x,y)
"#,
            ),
        ] {
            let (mut caller, body) = lower(lang, code);
            optimize_ssa(&mut caller, &body.graph, None);
            let calls: Vec<_> = caller
                .blocks
                .iter()
                .flat_map(|b| &b.body)
                .filter_map(|inst| {
                    let SsaOp::Call { callee, args, .. } = &inst.op else {
                        return None;
                    };
                    if callee != "choose" {
                        return None;
                    }
                    let node = &body.graph[inst.cfg_node];
                    if node.call.arg_bool_literals.first() == Some(&Some(false)) {
                        assert_eq!(s.feasible(&caller, args, node, Lang::Go), Some(0x04));
                    }
                    assert_eq!(
                        s.feasible(&caller, args, node, Lang::Cpp),
                        s.feasible(&caller, args, node, Lang::Go)
                    );
                    assert_eq!(
                        s.feasible(&caller, args, node, Lang::Php),
                        s.feasible(&caller, args, node, Lang::Python)
                    );
                    Some((
                        s.feasible(&caller, args, node, Lang::JavaScript),
                        s.feasible(&caller, args, node, Lang::Python),
                    ))
                })
                .collect();
            assert_eq!(
                calls,
                [
                    (Some(0x81), Some(0xff)),
                    (Some(0xa5), Some(0xff)),
                    (Some(0x0c), Some(0x0c)),
                    (Some(0x04), Some(0x04)),
                    (Some(0xff), Some(0xff)),
                    (None, None),
                    (None, None),
                    (None, None),
                    (None, None),
                    (None, None),
                    (None, None),
                ],
                "{lang}"
            );
        }
    }
}
