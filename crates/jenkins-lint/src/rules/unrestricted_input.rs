//! `unrestricted-input`: an `input` that any user may approve.
//!
//! `input 'Deploy to production?'` pauses the build until someone answers.
//! Without `submitter`, Jenkins lets any user answer, so an approval gate in
//! front of a deployment keeps out nobody who can reach the build.

use std::collections::HashMap;

use super::{Confidence, Finding, Persona, Rule, Severity};
use crate::ast::{visit, Arg, Expr, Node, Stmt};
use crate::diag::{Pos, Span};

pub static RULE: Rule = Rule {
    id: "unrestricted-input",
    summary: "An input step or directive has no submitter, so any user can approve it",
    severity: Severity::Medium,
};

pub fn check(stmts: &[Stmt]) -> Vec<Finding> {
    let maps = declared_maps(stmts);
    let mut findings = Vec::new();
    visit(stmts, &mut |node| {
        // A call, not a variable named `input`.
        let Node::Expr(e @ Expr::Call { .. }) = node else { return };
        let Some(section) = e.section() else { return };
        if section.name != "input" {
            return;
        }
        let (restricted, fix) = match section.body {
            // The Declarative stage directive: `input { message '...'; submitter '...' }`.
            Some(body) if section.args.is_empty() => (
                body.iter()
                    .filter_map(Stmt::section)
                    .any(|s| s.name == "submitter" && !matches!(s.args.first(), Some(Arg::Pos(v)) if is_blank(v))),
                "input { message '...'; submitter 'release-managers' }",
            ),
            // The step: `input 'Proceed?'`, `input message: '...', submitter: '...'`,
            // or its arguments in a Map, `input([message: '...', submitter: '...'])`.
            _ => (
                section.args.iter().any(|a| match a {
                    Arg::Named { key, value, .. } => key == "submitter" && !is_blank(value),
                    Arg::Pos(map @ Expr::Map { .. }) => has_submitter(map),
                    // A variable that every declaration sets to a Map with a submitter.
                    Arg::Pos(Expr::Ident { name, .. }) => maps
                        .get(name.as_str())
                        .is_some_and(|values| values.iter().all(|v| v.is_some_and(has_submitter))),
                    Arg::Pos(_) => false,
                }),
                "input message: '...', submitter: 'release-managers'",
            ),
        };
        if restricted {
            return;
        }
        findings.push(Finding {
            rule: RULE.id,
            severity: Severity::Medium,
            confidence: Confidence::High,
            persona: Persona::Pedantic,
            message: format!(
                "input has no submitter, so any user who can reach this build can approve it and let the \
                 build go on. Name the users or groups who may approve, as in {fix}."
            ),
            span: Span {
                start: section.pos,
                end: Pos {
                    col: section.pos.col + "input".len(),
                    ..section.pos
                },
            },
            stmt_line: section.pos.line,
            fix: None,
            related: Vec::new(),
            help: None,
        });
    });
    findings
}

/// An empty submitter, `''`, or `null` restricts nothing.
fn is_blank(e: &Expr) -> bool {
    match e {
        Expr::Str { value, interp: false, .. } => value.trim().is_empty(),
        Expr::Ident { name, .. } => name == "null",
        _ => false,
    }
}

/// A Map of arguments with a `submitter` that restricts who may approve.
fn has_submitter(map: &Expr) -> bool {
    let Expr::Map { entries, .. } = map else { return false };
    entries
        .iter()
        .any(|(key, value)| matches!(key, Expr::Str { value: k, .. } if k == "submitter") && !is_blank(value))
}

/// The values that each name is declared or assigned with, `Some` for a
/// Map and `None` for anything else, so that a name counts as a Map only
/// when it is never set to anything else. Changing one of its entries, as in
/// `gate.submitter = ''` or `gate.remove('submitter')`, counts as `None`.
fn declared_maps(stmts: &[Stmt]) -> HashMap<&str, Vec<Option<&Expr>>> {
    let mut maps: HashMap<&str, Vec<Option<&Expr>>> = HashMap::new();
    visit(stmts, &mut |node| match node {
        Node::Stmt(Stmt::Decl { names, value, .. }) => {
            for name in names {
                let map = match value {
                    Some(v @ Expr::Map { .. }) if names.len() == 1 => Some(v),
                    _ => None,
                };
                maps.entry(name.as_str()).or_default().push(map);
            }
        }
        Node::Expr(Expr::Assign { op, target, value, .. }) => match target.as_ref() {
            Expr::Ident { name, .. } => {
                let map = (*op == "=" && matches!(value.as_ref(), Expr::Map { .. })).then_some(value.as_ref());
                maps.entry(name.as_str()).or_default().push(map);
            }
            Expr::Prop { obj, .. } | Expr::Index { obj, .. } => {
                if let Expr::Ident { name, .. } = obj.as_ref() {
                    maps.entry(name.as_str()).or_default().push(None);
                }
            }
            _ => {}
        },
        Node::Expr(Expr::Call { callee, .. }) => {
            if let Expr::Prop { obj, name: method, .. } = callee.as_ref() {
                if let (Expr::Ident { name, .. }, "put" | "putAll" | "remove" | "clear") = (obj.as_ref(), method.as_str()) {
                    maps.entry(name.as_str()).or_default().push(None);
                }
            }
        }
        _ => {}
    });
    maps
}
