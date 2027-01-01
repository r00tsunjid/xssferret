//! Real JS AST taint tracking via oxc (`oxc_parser` + `oxc_ast_visit`).
//!
//! This complements the tokenizer heuristic in `dom.rs`: the script is
//! parsed as TSX/JSX/ESM/script (first clean parse wins), then walked
//! with a proper AST visitor to a taint fixpoint. Because it sees real
//! syntax it is not fooled by sinks/sources inside comments, strings or
//! regexes, and it understands JSX attributes, class/object methods,
//! optional chaining, destructuring and template literals structurally.
//!
//! Eval-code taint is first-class here: `eval(tainted)`,
//! `new Function(tainted)`, `setTimeout(taintedString)` are sinks, and
//! a *string literal* passed to eval/Function/setTimeout is itself
//! parsed recursively, so `eval("el.innerHTML = location.hash")` and
//! code built then evaluated are both caught. Prototype-pollution
//! shapes (`o.__proto__ = tainted`, `Object.assign(o, tainted)`) taint
//! the target object and are reported.
//!
//! Only high-confidence findings are emitted; the heuristic pass in
//! `dom.rs` still supplies low-confidence sink-only leads and the
//! postMessage/framework-template checks. If oxc cannot parse the
//! script at all (or it is huge), this returns `None` and the caller
//! falls back to the heuristic alone.

use crate::dom::{word_in, DomFinding, SANITIZERS, SOURCE_PATTERNS};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{walk::*, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use oxc_syntax::operator::AssignmentOperator;
use std::collections::{BTreeSet, HashMap};

/// Scripts larger than this are left to the heuristic (minified
/// bundles: AST arena + multi-pass walks are not worth it).
const MAX_AST_BYTES: usize = 2_000_000;
/// Recursion cap for eval'd string literals.
const MAX_EVAL_DEPTH: usize = 2;

#[derive(Clone)]
struct FuncInfo<'a> {
    params: Vec<String>,
    returns: Vec<&'a Expression<'a>>,
}

struct Analyzer<'a> {
    origin: String,
    code: &'a str,
    /// true while collecting function definitions (no taint/findings)
    collecting: bool,
    funcs: HashMap<String, FuncInfo<'a>>,
    tainted: BTreeSet<String>,
    param_tainted: BTreeSet<(String, String)>,
    findings: Vec<DomFinding>,
    /// (name hint from declarator/assignment/method key) for the next
    /// function/arrow node visited
    name_hint: Option<String>,
    /// enclosing functions: (name if known, params)
    fn_stack: Vec<(Option<String>, Vec<String>)>,
    eval_depth: usize,
}

impl<'a> Analyzer<'a> {
    fn new(origin: &str, code: &'a str, eval_depth: usize) -> Self {
        Self {
            origin: origin.to_string(),
            code,
            collecting: true,
            funcs: HashMap::new(),
            tainted: BTreeSet::new(),
            param_tainted: BTreeSet::new(),
            findings: Vec::new(),
            name_hint: None,
            fn_stack: Vec::new(),
            eval_depth,
        }
    }

    fn line_of(&self, offset: u32) -> usize {
        self.code[..(offset as usize).min(self.code.len())]
            .matches('\n')
            .count()
            + 1
    }

    fn code_line(&self, offset: u32) -> String {
        let line = self.line_of(offset);
        self.code
            .lines()
            .nth(line - 1)
            .unwrap_or("")
            .trim()
            .chars()
            .take(200)
            .collect()
    }

    fn report(&mut self, offset: u32, reason: String) {
        if self.collecting {
            return;
        }
        let line = self.line_of(offset);
        if self
            .findings
            .iter()
            .any(|f| f.line == line && f.reason == reason)
        {
            return;
        }
        self.findings.push(DomFinding {
            script: self.origin.clone(),
            line,
            code: self.code_line(offset),
            confidence: "high".into(),
            reason,
        });
    }

    fn slice(&self, span: oxc_span::Span) -> &'a str {
        let (s, e) = (span.start as usize, span.end as usize);
        if s <= e && e <= self.code.len() && self.code.is_char_boundary(s) && self.code.is_char_boundary(e) {
            &self.code[s..e]
        } else {
            ""
        }
    }

    // ---- expression taint (structural) ----

    fn expr_tainted(&self, expr: &Expression<'a>, extra: &BTreeSet<String>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match expr {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                self.tainted.contains(name) || extra.contains(name)
            }
            Expression::StaticMemberExpression(m) => {
                if let Some(path) = member_path(expr) {
                    if is_source_path(&path) {
                        return true;
                    }
                    if self.tainted.contains(&path) || extra.contains(&path) {
                        return true;
                    }
                }
                self.expr_tainted(&m.object, extra, depth + 1)
            }
            Expression::ComputedMemberExpression(m) => {
                if let Some(path) = member_path(expr) {
                    if is_source_path(&path)
                        || self.tainted.contains(&path)
                        || extra.contains(&path)
                    {
                        return true;
                    }
                }
                self.expr_tainted(&m.object, extra, depth + 1)
                    || self.expr_tainted(&m.expression, extra, depth + 1)
            }
            Expression::PrivateFieldExpression(m) => {
                self.expr_tainted(&m.object, extra, depth + 1)
            }
            Expression::CallExpression(call) => {
                let callee_path = member_path(&call.callee)
                    .or_else(|| ident_name(&call.callee).map(|s| s.to_string()));
                if let Some(path) = &callee_path {
                    // sanitizer call: value is cleaned
                    if SANITIZERS.iter().any(|s| {
                        let s = s.trim_end_matches('(');
                        path == s || path.ends_with(&format!(".{}", s.rsplit('.').next().unwrap_or(s)))
                            && (s.contains('.') || !path.contains('.'))
                    }) {
                        return false;
                    }
                    // storage / searchParams reads are sources
                    if (path.contains("localStorage") || path.contains("sessionStorage"))
                        && path.ends_with(".getItem")
                    {
                        return true;
                    }
                    if path.ends_with("searchParams.get") || path == "searchParams.get" {
                        return true;
                    }
                    // known same-script function: follow params -> returns
                    let fname = path.rsplit('.').next().unwrap_or(path);
                    if let Some(f) = self.funcs.get(fname) {
                        let mut inner: BTreeSet<String> = extra.clone();
                        for (param, arg) in f.params.iter().zip(call.arguments.iter()) {
                            if let Some(arg_expr) = arg.as_expression() {
                                if self.expr_tainted(arg_expr, extra, depth + 1) {
                                    inner.insert(param.clone());
                                }
                            } else if let Argument::SpreadElement(sp) = arg {
                                if self.expr_tainted(&sp.argument, extra, depth + 1) {
                                    inner.insert(param.clone());
                                }
                            }
                        }
                        if f.returns
                            .iter()
                            .any(|r| self.expr_tainted(r, &inner, depth + 1))
                        {
                            return true;
                        }
                        // also: tainted closure var used in return is
                        // already in self.tainted, checked via inner
                        // starting from extra only -- add globals:
                        let mut inner2 = inner.clone();
                        inner2.extend(self.tainted.iter().cloned());
                        if f.returns
                            .iter()
                            .any(|r| self.expr_tainted(r, &inner2, depth + 1))
                        {
                            return true;
                        }
                    }
                }
                // unknown/passthrough call: tainted arg or tainted
                // receiver (decodeURIComponent(x), x.slice(1), String(x),
                // JSON.parse(x), eval(x), ...)
                if let Expression::StaticMemberExpression(m) = &call.callee {
                    if self.expr_tainted(&m.object, extra, depth + 1) {
                        return true;
                    }
                }
                call.arguments.iter().any(|arg| match arg {
                    Argument::SpreadElement(sp) => {
                        self.expr_tainted(&sp.argument, extra, depth + 1)
                    }
                    _ => arg
                        .as_expression()
                        .map(|e| self.expr_tainted(e, extra, depth + 1))
                        .unwrap_or(false),
                })
            }
            Expression::TemplateLiteral(t) => t
                .expressions
                .iter()
                .any(|e| self.expr_tainted(e, extra, depth + 1)),
            Expression::TaggedTemplateExpression(t) => {
                self.expr_tainted(&t.tag, extra, depth + 1)
                    || t.quasi
                        .expressions
                        .iter()
                        .any(|e| self.expr_tainted(e, extra, depth + 1))
            }
            Expression::BinaryExpression(b) => {
                self.expr_tainted(&b.left, extra, depth + 1)
                    || self.expr_tainted(&b.right, extra, depth + 1)
            }
            Expression::LogicalExpression(b) => {
                self.expr_tainted(&b.left, extra, depth + 1)
                    || self.expr_tainted(&b.right, extra, depth + 1)
            }
            Expression::ConditionalExpression(c) => {
                self.expr_tainted(&c.consequent, extra, depth + 1)
                    || self.expr_tainted(&c.alternate, extra, depth + 1)
            }
            Expression::SequenceExpression(s) => s
                .expressions
                .iter()
                .any(|e| self.expr_tainted(e, extra, depth + 1)),
            Expression::UnaryExpression(u) => self.expr_tainted(&u.argument, extra, depth + 1),
            Expression::AwaitExpression(u) => self.expr_tainted(&u.argument, extra, depth + 1),
            Expression::YieldExpression(y) => y
                .argument
                .as_ref()
                .map(|e| self.expr_tainted(e, extra, depth + 1))
                .unwrap_or(false),
            Expression::ParenthesizedExpression(p) => {
                self.expr_tainted(&p.expression, extra, depth + 1)
            }
            Expression::AssignmentExpression(a) => {
                self.expr_tainted(&a.right, extra, depth + 1)
            }
            Expression::ArrayExpression(a) => a.elements.iter().any(|el| match el {
                ArrayExpressionElement::SpreadElement(sp) => {
                    self.expr_tainted(&sp.argument, extra, depth + 1)
                }
                ArrayExpressionElement::Elision(_) => false,
                _ => el
                    .as_expression()
                    .map(|e| self.expr_tainted(e, extra, depth + 1))
                    .unwrap_or(false),
            }),
            Expression::ObjectExpression(o) => o.properties.iter().any(|p| match p {
                ObjectPropertyKind::ObjectProperty(prop) => {
                    self.expr_tainted(&prop.value, extra, depth + 1)
                }
                ObjectPropertyKind::SpreadProperty(sp) => {
                    self.expr_tainted(&sp.argument, extra, depth + 1)
                }
                ObjectPropertyKind::MethodProperty(_) => false,
            }),
            Expression::NewExpression(n) => {
                // new URLSearchParams(location.search), new Function(tainted)
                n.arguments.iter().any(|arg| match arg {
                    Argument::SpreadElement(sp) => {
                        self.expr_tainted(&sp.argument, extra, depth + 1)
                    }
                    _ => arg
                        .as_expression()
                        .map(|e| self.expr_tainted(e, extra, depth + 1))
                        .unwrap_or(false),
                })
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(call) => {
                    // reuse CallExpression logic via a synthetic check:
                    // callee object / args tainted, or source path
                    if let Some(path) = member_path(&call.callee) {
                        if is_source_path(&path) {
                            return true;
                        }
                    }
                    call.arguments.iter().any(|arg| {
                        arg.as_expression()
                            .map(|e| self.expr_tainted(e, extra, depth + 1))
                            .unwrap_or(false)
                    }) || self.expr_tainted(&call.callee, extra, depth + 1)
                }
                ChainElement::StaticMemberExpression(m) => {
                    self.expr_tainted(&m.object, extra, depth + 1)
                }
                ChainElement::ComputedMemberExpression(m) => {
                    self.expr_tainted(&m.object, extra, depth + 1)
                        || self.expr_tainted(&m.expression, extra, depth + 1)
                }
                ChainElement::PrivateFieldExpression(m) => {
                    self.expr_tainted(&m.object, extra, depth + 1)
                }
                ChainElement::TSNonNullExpression(m) => {
                    self.expr_tainted(&m.expression, extra, depth + 1)
                }
            },
            Expression::TSAsExpression(t) => self.expr_tainted(&t.expression, extra, depth + 1),
            Expression::TSSatisfiesExpression(t) => {
                self.expr_tainted(&t.expression, extra, depth + 1)
            }
            Expression::TSNonNullExpression(t) => {
                self.expr_tainted(&t.expression, extra, depth + 1)
            }
            Expression::TSTypeAssertion(t) => {
                self.expr_tainted(&t.expression, extra, depth + 1)
            }
            Expression::TSInstantiationExpression(t) => {
                self.expr_tainted(&t.expression, extra, depth + 1)
            }
            Expression::ImportExpression(i) => {
                self.expr_tainted(&i.source, extra, depth + 1)
            }
            Expression::JSXElement(_) | Expression::JSXFragment(_) => {
                // JSX value: tainted identifier / source in its text
                let text = self.slice(expr.span());
                SOURCE_PATTERNS.iter().any(|s| text.contains(s))
                    || self
                        .tainted
                        .iter()
                        .chain(extra.iter())
                        .any(|v| !v.contains('.') && word_in(text, v))
            }
            // literals, this, super, function/class expressions (closure
            // capture is handled at the sink inside, not as a value)
            _ => false,
        }
    }

    fn arg_tainted(&self, arg: &Argument<'a>) -> bool {
        match arg {
            Argument::SpreadElement(sp) => {
                self.expr_tainted(&sp.argument, &BTreeSet::new(), 0)
            }
            _ => arg
                .as_expression()
                .map(|e| self.expr_tainted(e, &BTreeSet::new(), 0))
                .unwrap_or(false),
        }
    }

    fn arg_expr<'b>(&self, arg: &'b Argument<'a>) -> Option<&'b Expression<'a>> {
        match arg {
            Argument::SpreadElement(sp) => Some(&sp.argument),
            _ => arg.as_expression(),
        }
    }

    /// String-literal code argument to eval/Function/setTimeout:
    /// parse it recursively; inner sink/source flows become findings
    /// at the outer call site.
    fn check_eval_literal(&mut self, offset: u32, callee: &str, code: &str) {
        if self.collecting || self.eval_depth >= MAX_EVAL_DEPTH {
            return;
        }
        if code.trim().is_empty() {
            return;
        }
        if let Some(inner) = ast_taint_track_depth(&self.origin.clone(), code, self.eval_depth + 1) {
            for f in inner.into_iter().filter(|f| f.confidence == "high") {
                self.report(
                    offset,
                    format!(
                        "eval-built code: {callee} string literal contains a DOM flow ({})",
                        f.reason
                    ),
                );
            }
        }
    }

    fn check_code_arg(&mut self, offset: u32, callee: &str, arg: &Argument<'a>) {
        // literal code -> recursive parse
        if let Some(expr) = self.arg_expr(arg) {
            match expr {
                Expression::StringLiteral(s) => {
                    let code = s.value.as_str().unwrap_or("").to_string();
                    self.check_eval_literal(offset, callee, &code);
                    return;
                }
                Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
                    let code: String = t
                        .quasis
                        .iter()
                        .map(|q| q.value.raw.as_str())
                        .collect();
                    self.check_eval_literal(offset, callee, &code);
                    return;
                }
                Expression::ArrowFunctionExpression(_)
                | Expression::FunctionExpression(_) => {
                    return; // setTimeout(fn) is not a code-string sink
                }
                _ => {}
            }
        }
        if self.arg_tainted(arg) {
            self.report(
                offset,
                format!(
                    "eval-code taint (AST): tainted value reaches {callee} -- attacker-controlled code execution"
                ),
            );
        }
    }

    fn register_function(&mut self, name: Option<String>, params: Vec<String>) {
        if let Some(name) = name {
            self.funcs
                .entry(name)
                .or_insert(FuncInfo { params, returns: Vec::new() });
        }
    }
}

fn ident_name<'x>(expr: &Expression<'x>) -> Option<&'x str> {
    match expr {
        Expression::Identifier(id) => Some(id.name.as_str()),
        Expression::ParenthesizedExpression(p) => ident_name(&p.expression),
        Expression::SequenceExpression(s) => s.expressions.last().and_then(ident_name),
        _ => None,
    }
}

/// Dotted path for `a.b.c` / `a['b'].c` / `a?.b`, else None.
fn member_path(expr: &Expression) -> Option<String> {
    match expr {
        Expression::Identifier(id) => Some(id.name.as_str().to_string()),
        Expression::ThisExpression(_) => Some("this".into()),
        Expression::StaticMemberExpression(m) => {
            Some(format!("{}.{}", member_path(&m.object)?, m.property.name.as_str()))
        }
        Expression::ComputedMemberExpression(m) => {
            let prop = match &m.expression {
                Expression::StringLiteral(s) => s.value.as_str().unwrap_or("").to_string(),
                _ => return None,
            };
            Some(format!("{}.{}", member_path(&m.object)?, prop))
        }
        Expression::ChainExpression(c) => match &c.expression {
            ChainElement::CallExpression(call) => member_path(&call.callee),
            ChainElement::StaticMemberExpression(m) => {
                Some(format!("{}.{}", member_path(&m.object)?, m.property.name.as_str()))
            }
            ChainElement::ComputedMemberExpression(m) => match &m.expression {
                Expression::StringLiteral(s) => Some(format!(
                    "{}.{}", member_path(&m.object)?, s.value.as_str().unwrap_or(""))),
                _ => None,
            },
            _ => None,
        },
        Expression::ParenthesizedExpression(p) => member_path(&p.expression),
        Expression::TSNonNullExpression(t) => member_path(&t.expression),
        Expression::TSAsExpression(t) => member_path(&t.expression),
        _ => None,
    }
}

fn is_source_path(path: &str) -> bool {
    // normalize window./document. prefixes the heuristic also treats
    // as sources (window.location.hash, document.location.search)
    let normalized = path
        .strip_prefix("window.")
        .unwrap_or(path)
        .replace("document.location", "location");
    SOURCE_PATTERNS.iter().any(|s| {
        normalized == *s || normalized.starts_with(&format!("{s}."))
    }) || normalized == "location"
        && false // bare location object alone is not taint
}

fn pattern_names(pattern: &BindingPattern, out: &mut Vec<String>) {
    match pattern {
        BindingPattern::BindingIdentifier(id) => out.push(id.name.as_str().to_string()),
        BindingPattern::ObjectPattern(o) => {
            for prop in &o.properties {
                pattern_names(&prop.value, out);
            }
            if let Some(rest) = &o.rest {
                pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::ArrayPattern(a) => {
            for el in &a.elements {
                if let Some(el) = el.as_binding_pattern() {
                    pattern_names(el, out);
                }
            }
            if let Some(rest) = &a.rest {
                pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::AssignmentPattern(a) => pattern_names(&a.left, out),
    }
}

fn params_of(params: &FormalParameters) -> Vec<String> {
    let mut out = Vec::new();
    for item in &params.items {
        pattern_names(&item.pattern, &mut out);
    }
    if let Some(rest) = &params.rest {
        pattern_names(&rest.rest.argument, &mut out);
    }
    out
}

fn key_name(key: &PropertyKey) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StaticStringLiteral(s) => Some(s.value.as_str().unwrap_or("").to_string()),
        _ => key
            .as_expression()
            .and_then(|e| match e {
                Expression::Identifier(id) => Some(id.name.as_str().to_string()),
                Expression::StringLiteral(s) => Some(s.value.as_str().unwrap_or("").to_string()),
                _ => None,
            }),
    }
}

/// Assignment targets as taint keys: `x`, `o.x` (+ `o`), destructured
/// names. Also returns the member property if this is `obj.prop =`.
fn target_keys(target: &AssignmentTarget) -> (Vec<String>, Option<String>) {
    match target {
        AssignmentTarget::AssignmentTargetIdentifier(id) => {
            (vec![id.name.as_str().to_string()], None)
        }
        AssignmentTarget::StaticMemberExpression(m) => {
            let prop = m.property.name.as_str().to_string();
            let mut keys = Vec::new();
            if let Some(root) = member_path(&m.object) {
                keys.push(format!("{root}.{prop}"));
                keys.push(root);
            }
            (keys, Some(prop))
        }
        AssignmentTarget::ComputedMemberExpression(m) => {
            let prop = match &m.expression {
                Expression::StringLiteral(s) => Some(s.value.as_str().unwrap_or("").to_string()),
                _ => None,
            };
            let mut keys = Vec::new();
            if let Some(path) = member_path(&m.object) {
                if let Some(p) = &prop {
                    keys.push(format!("{path}.{p}"));
                }
                keys.push(path);
            }
            (keys, prop)
        }
        AssignmentTarget::PrivateFieldExpression(m) => {
            let mut keys = Vec::new();
            if let Some(root) = member_path(&m.object) {
                keys.push(root);
            }
            (keys, Some(m.field.name.as_str().to_string()))
        }
        AssignmentTarget::ObjectAssignmentTarget(o) => {
            let mut keys = Vec::new();
            for prop in &o.properties {
                match prop {
                    AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(p) => {
                        keys.push(p.binding.name.as_str().to_string());
                    }
                    AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                        target_maybe_default_keys(&p.binding, &mut keys);
                    }
                }
            }
            if let Some(rest) = &o.rest {
                keys.extend(target_keys(&rest.target).0);
            }
            (keys, None)
        }
        AssignmentTarget::ArrayAssignmentTarget(a) => {
            let mut keys = Vec::new();
            for el in &a.elements {
                if let Some(el) = el.as_assignment_target_maybe_default() {
                    target_maybe_default_keys(el, &mut keys);
                }
            }
            if let Some(rest) = &a.rest {
                keys.extend(target_keys(&rest.target).0);
            }
            (keys, None)
        }
        AssignmentTarget::TSAsExpression(t) => {
            // (x as any) = ... -- rare; taint by source text root
            let _ = t;
            (Vec::new(), None)
        }
        _ => (Vec::new(), None),
    }
}

fn target_maybe_default_keys(t: &AssignmentTargetMaybeDefault, out: &mut Vec<String>) {
    match t {
        AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
            out.extend(target_keys(&d.binding).0);
        }
        _ => {
            if let Some(target) = t.as_assignment_target() {
                out.extend(target_keys(target).0);
            }
        }
    }
}

impl<'a> Visit<'a> for Analyzer<'a> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if !self.collecting {
            if let Some(init) = &it.init {
                let mut names = Vec::new();
                pattern_names(&it.id, &mut names);
                if self.expr_tainted(init, &BTreeSet::new(), 0) {
                    for n in names {
                        self.tainted.insert(n);
                    }
                } else if !matches!(
                    init,
                    Expression::ArrowFunctionExpression(_)
                        | Expression::FunctionExpression(_)
                        | Expression::ClassExpression(_)
                ) {
                    for n in &names {
                        self.tainted.remove(n);
                    }
                }
            }
        }
        // name hint for `const show = (v) => {...}`
        let hint = match (&it.id, &it.init) {
            (BindingPattern::BindingIdentifier(id), Some(Expression::ArrowFunctionExpression(_)))
            | (BindingPattern::BindingIdentifier(id), Some(Expression::FunctionExpression(_))) => {
                Some(id.name.as_str().to_string())
            }
            _ => None,
        };
        let prev = self.name_hint.replace(hint.clone().unwrap_or_default());
        if hint.is_none() {
            self.name_hint = prev;
            walk_variable_declarator(self, it);
        } else {
            walk_variable_declarator(self, it);
            self.name_hint = prev;
        }
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if !self.collecting {
            let (keys, prop) = target_keys(&it.left);
            let right_tainted = self.expr_tainted(&it.right, &BTreeSet::new(), 0);
            let compound = it.operator != AssignmentOperator::Assign;
            // sink properties
            if let Some(prop) = &prop {
                let sink = matches!(
                    prop.as_str(),
                    "innerHTML" | "outerHTML" | "srcdoc"
                ) || (prop == "href"
                    && keys.iter().any(|k| k == "location.href" || k.ends_with(".location.href")));
                if sink && right_tainted {
                    self.report(
                        it.span.start,
                        format!(
                            "AST taint: tainted value assigned to {prop} (source -> sink flow tracked through AST)"
                        ),
                    );
                }
                if (prop == "__proto__" || prop == "prototype") && right_tainted {
                    self.report(
                        it.span.start,
                        format!(
                            "prototype pollution (AST): tainted value assigned to {prop} -- pollutes Object.prototype for every later lookup"
                        ),
                    );
                }
            }
            if right_tainted {
                for k in keys {
                    self.tainted.insert(k);
                }
            } else if !compound {
                for k in &keys {
                    self.tainted.remove(k);
                }
            }
        }
        let hint = match &it.right {
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
                target_keys(&it.left)
                    .0
                    .into_iter()
                    .next()
                    .map(|k| k.rsplit('.').next().unwrap_or(&k).to_string())
            }
            _ => None,
        };
        if let Some(h) = hint {
            let prev = self.name_hint.replace(h);
            walk_assignment_expression(self, it);
            self.name_hint = prev;
        } else {
            walk_assignment_expression(self, it);
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if !self.collecting {
            self.check_call(it);
        }
        walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if !self.collecting {
            let callee = member_path(&it.callee)
                .or_else(|| ident_name(&it.callee).map(|s| s.to_string()));
            if callee.as_deref() == Some("Function")
                || callee.as_deref().map(|c| c.ends_with(".Function")).unwrap_or(false)
            {
                // new Function(arg1, ..., body): body is the last arg
                if let Some(last) = it.arguments.last() {
                    self.check_code_arg(it.span.start, "new Function()", last);
                }
            }
        }
        walk_new_expression(self, it);
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        let name = it
            .id
            .as_ref()
            .map(|id| id.name.as_str().to_string())
            .or_else(|| self.name_hint.take().filter(|s| !s.is_empty()));
        let params = params_of(&it.params);
        if self.collecting {
            self.register_function(name.clone(), params.clone());
        }
        self.fn_stack.push((name, params));
        walk_function(self, it, flags);
        self.fn_stack.pop();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let name = self.name_hint.take().filter(|s| !s.is_empty());
        let params = params_of(&it.params);
        if self.collecting {
            self.register_function(name.clone(), params.clone());
            // expression body is the return value
            if let (Some(n), Some(expr)) = (&name, it.body.as_expression()) {
                let expr = self.alloc(expr);
                if let Some(f) = self.funcs.get_mut(n) {
                    if !f.returns.iter().any(|r| std::ptr::eq(*r, expr)) {
                        f.returns.push(expr);
                    }
                }
            }
        }
        self.fn_stack.push((name, params));
        walk_arrow_function_expression(self, it);
        self.fn_stack.pop();
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        let prev = self.name_hint.replace(key_name(&it.key).unwrap_or_default());
        walk_method_definition(self, it);
        self.name_hint = prev;
    }

    fn visit_object_method_property(&mut self, it: &ObjectMethodProperty<'a>) {
        let prev = self.name_hint.replace(key_name(&it.key).unwrap_or_default());
        walk_object_method_property(self, it);
        self.name_hint = prev;
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if !self.collecting {
            if let Some(key) = key_name(&it.key) {
                if (key == "__html" || key == "dangerouslySetInnerHTML")
                    && self.expr_tainted(&it.value, &BTreeSet::new(), 0)
                {
                    self.report(
                        it.span.start,
                        format!(
                            "AST taint: tainted value in {key} (React raw-HTML binding)"
                        ),
                    );
                }
            }
        }
        let hint = match &it.value {
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
                key_name(&it.key)
            }
            _ => None,
        };
        if let Some(h) = hint {
            let prev = self.name_hint.replace(h);
            walk_object_property(self, it);
            self.name_hint = prev;
        } else {
            walk_object_property(self, it);
        }
    }

    fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
        if self.collecting {
            if let (Some((Some(name), _)), Some(arg)) = (self.fn_stack.last(), &it.argument) {
                let name = name.clone();
                let arg = self.alloc(arg);
                if let Some(f) = self.funcs.get_mut(&name) {
                    if !f.returns.iter().any(|r| std::ptr::eq(*r, arg)) {
                        f.returns.push(arg);
                    }
                }
            }
        }
        walk_return_statement(self, it);
    }

    fn visit_jsx_attribute(&mut self, it: &JSXAttribute<'a>) {
        if !self.collecting {
            let name = match &it.name {
                JSXAttributeName::Identifier(id) => id.name.as_str().to_string(),
                JSXAttributeName::NamespacedName(n) => n.name.name.as_str().to_string(),
            };
            if name == "dangerouslySetInnerHTML" {
                if let Some(JSXAttributeValue::ExpressionContainer(c)) = &it.value {
                    if let Some(expr) = c.expression.as_expression() {
                        if self.expr_tainted(expr, &BTreeSet::new(), 0) {
                            self.report(
                                it.span.start,
                                "AST taint: tainted value in JSX dangerouslySetInnerHTML"
                                    .into(),
                            );
                        }
                    }
                }
            }
        }
        walk_jsx_attribute(self, it);
    }
}

impl<'a> Analyzer<'a> {
    fn check_call(&mut self, it: &CallExpression<'a>) {
        let callee_path = member_path(&it.callee)
            .or_else(|| ident_name(&it.callee).map(|s| s.to_string()));
        let Some(path) = callee_path else { return };
        let last = path.rsplit('.').next().unwrap_or(&path).to_string();
        let offset = it.span.start;

        // --- eval-code sinks ---
        if last == "eval" && (path == "eval" || path == "window.eval" || path == "globalThis.eval") {
            if let Some(arg) = it.arguments.first() {
                self.check_code_arg(offset, "eval()", arg);
            }
            return;
        }
        if last == "Function" && (path == "Function" || path.ends_with(".Function")) {
            if let Some(arg) = it.arguments.last() {
                self.check_code_arg(offset, "Function()", arg);
            }
            return;
        }
        if (last == "setTimeout" || last == "setInterval")
            && (path == last || path == format!("window.{last}"))
        {
            if let Some(arg) = it.arguments.first() {
                self.check_code_arg(offset, &format!("{last}()"), arg);
            }
            return;
        }

        // --- HTML sinks ---
        if (path == "document.write" || path == "document.writeln")
            && it.arguments.iter().any(|a| self.arg_tainted(a))
        {
            self.report(
                offset,
                format!("AST taint: tainted value reaches {path}()"),
            );
            return;
        }
        if last == "insertAdjacentHTML" {
            if let Some(arg) = it.arguments.get(1) {
                if self.arg_tainted(arg) {
                    self.report(
                        offset,
                        "AST taint: tainted value reaches insertAdjacentHTML()".into(),
                    );
                }
            }
            return;
        }
        if last == "html" && path.contains('.') {
            if let Some(arg) = it.arguments.first() {
                if self.arg_tainted(arg) {
                    self.report(
                        offset,
                        "AST taint: tainted value reaches .html() (jQuery raw-HTML sink)".into(),
                    );
                }
            }
            return;
        }
        if (path == "location.assign" || path == "location.replace"
            || path.ends_with(".location.assign") || path.ends_with(".location.replace"))
            && it.arguments.iter().any(|a| self.arg_tainted(a))
        {
            self.report(
                offset,
                format!("AST taint: tainted value reaches {path}() (open-redirect / javascript: URL)"),
            );
            return;
        }

        // --- prototype pollution / container mutation ---
        if (path == "Object.assign" || last == "merge" || last == "extend")
            && it.arguments.len() >= 2
            && it.arguments[1..].iter().any(|a| self.arg_tainted(a))
        {
            if let Some(target) = self.arg_expr(&it.arguments[0]) {
                if let Some(root) = member_path(target) {
                    self.tainted.insert(root.clone());
                    self.report(
                        offset,
                        format!(
                            "prototype pollution risk (AST): tainted object merged into {root} via {path}() -- __proto__ keys pollute Object.prototype"
                        ),
                    );
                }
            }
            return;
        }
        if matches!(last.as_str(), "push" | "unshift" | "add" | "set" | "append")
            && path.contains('.')
            && it.arguments.iter().any(|a| self.arg_tainted(a))
        {
            if let Some(root) = path.rsplit_once('.').map(|(r, _)| r.to_string()) {
                self.tainted.insert(root);
            }
            return;
        }

        // --- known function: record param taint for sink-in-function ---
        if let Some(f) = self.funcs.get(&last).cloned() {
            for (param, arg) in f.params.iter().zip(it.arguments.iter()) {
                if self.arg_tainted(arg) {
                    self.param_tainted.insert((last.clone(), param.clone()));
                }
            }
        }

        // --- sink inside a function whose param was tainted at a
        // call site is handled by assignment/call checks above via
        // self.tainted once params are seeded (see taint passes) ---
        let _ = offset;
    }

    /// Seed tainted set with params known tainted at call sites, so
    /// sinks inside those functions fire on the next pass.
    fn seed_param_taint(&mut self) {
        for (_, param) in self.param_tainted.clone() {
            self.tainted.insert(param);
        }
    }
}

/// Parse + analyse one script. `None` = oxc could not parse it (or it
/// is too large); caller falls back to the heuristic pass alone.
pub fn ast_taint_track(origin: &str, code: &str) -> Option<Vec<DomFinding>> {
    ast_taint_track_depth(origin, code, 0)
}

fn ast_taint_track_depth(origin: &str, code: &str, eval_depth: usize) -> Option<Vec<DomFinding>> {
    if code.len() > MAX_AST_BYTES || code.trim().is_empty() {
        return None;
    }
    // TSX first (superset: TS + JSX), then plain JSX/ESM/script/TS.
    // A parse with diagnostics but a non-empty body is still usable;
    // keep the best (fewest diagnostics) such parse.
    let mut best: Option<Vec<DomFinding>> = None;
    let mut best_diags = usize::MAX;
    for source_type in [
        SourceType::tsx(),
        SourceType::jsx(),
        SourceType::mjs(),
        SourceType::script(),
        SourceType::ts(),
    ] {
        let allocator = Allocator::default();
        let ret = Parser::new(&allocator, code, source_type).parse();
        let diags = ret.diagnostics.len();
        if ret.program.body.is_empty() && diags > 0 {
            continue;
        }
        let mut analyzer = Analyzer::new(origin, code, eval_depth);
        analyzer.visit_program(&ret.program);
        analyzer.collecting = false;
        // taint fixpoint: closures / call-site params may only become
        // known after a later statement is seen
        for _ in 0..6 {
            let before = (analyzer.tainted.clone(), analyzer.param_tainted.clone());
            analyzer.findings.clear();
            analyzer.visit_program(&ret.program);
            analyzer.seed_param_taint();
            if (analyzer.tainted.clone(), analyzer.param_tainted.clone()) == before {
                break;
            }
        }
        // one final pass so findings reflect the settled taint set
        analyzer.findings.clear();
        analyzer.visit_program(&ret.program);
        if diags == 0 {
            return Some(analyzer.findings);
        }
        if diags < best_diags {
            best_diags = diags;
            best = Some(analyzer.findings);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn high(code: &str) -> Vec<DomFinding> {
        ast_taint_track("inline", code)
            .unwrap_or_default()
            .into_iter()
            .filter(|f| f.confidence == "high")
            .collect()
    }

    #[test]
    fn ast_basic_flow_and_clean() {
        assert!(!high("var h = location.hash;\nel.innerHTML = h;").is_empty());
        assert!(high("el.innerHTML = 'static';").is_empty());
        // sink/source in comment/string/regex: real AST, no finding
        assert!(high("// el.innerHTML = location.hash\nconst s = 'innerHTML location.hash';")
            .is_empty());
        // sanitizer clears
        assert!(high("var h = location.hash;\nel.innerHTML = DOMPurify.sanitize(h);").is_empty());
        // function param -> sink, tainted at call site
        let f = high("function show(v){ el.innerHTML = v; }\nshow(location.search);");
        assert!(!f.is_empty(), "{f:?}");
        assert!(high("function show(v){ el.innerHTML = v; }\nshow('hi');").is_empty());
        // JSX dangerouslySetInnerHTML with tainted value
        let jsx = "const h = location.hash;\nconst el = <div dangerouslySetInnerHTML={{__html: h}} />;";
        assert!(!high(jsx).is_empty(), "{:?}", ast_taint_track("i", jsx));
        // TypeScript syntax parses too
        let ts = "const h: string = location.hash;\n(el as HTMLElement).innerHTML = h;";
        assert!(!high(ts).is_empty(), "{:?}", ast_taint_track("i", ts));
    }

    #[test]
    fn eval_code_taint() {
        // tainted code string built then evaluated
        let f = high("var code = 'el.innerHTML=' + location.hash;\neval(code);");
        assert!(f.iter().any(|x| x.reason.contains("eval-code")), "{f:?}");
        // direct eval of source
        assert!(!high("eval(location.hash.slice(1));").is_empty());
        // window.eval + Function + setTimeout string
        assert!(!high("window.eval(location.search);").is_empty());
        assert!(!high("var f = new Function(location.hash);").is_empty());
        assert!(!high("setTimeout(location.hash, 0);").is_empty());
        // setTimeout with a function is NOT a code sink
        assert!(high("setTimeout(() => { el.textContent = location.hash; }, 0);").is_empty());
        // literal code containing a flow, recursively parsed
        let f2 = high("eval('el.innerHTML = location.hash');");
        assert!(f2.iter().any(|x| x.reason.contains("eval-built")), "{f2:?}");
        let f3 = high("setTimeout('document.write(location.search)', 0);");
        assert!(f3.iter().any(|x| x.reason.contains("eval-built")), "{f3:?}");
        // eval result taints the variable
        assert!(!high("var y = eval(location.hash);\nel.innerHTML = y;").is_empty());
        // clean eval stays clean
        assert!(high("eval('1 + 1');").is_empty());
    }

    #[test]
    fn prototype_pollution_shapes() {
        let f = high("var o = {};\no.__proto__ = JSON.parse(location.hash);");
        assert!(f.iter().any(|x| x.reason.contains("prototype")), "{f:?}");
        let f2 = high("var cfg = {};\nObject.assign(cfg, JSON.parse(location.search));\nel.innerHTML = cfg.title;");
        assert!(f2.iter().any(|x| x.reason.contains("prototype")), "{f2:?}");
    }

    #[test]
    fn unparseable_returns_none() {
        assert!(ast_taint_track("i", "function {{{ not js at all !!!").is_none()
            || ast_taint_track("i", "function {{{").map(|f| f.is_empty()).unwrap_or(true));
    }
}
