// SPDX-License-Identifier: Apache-2.0

use super::normalize::{
    is_comment_kind, node_code, signature_before_node, signature_without_body, strip_trailing_semi,
};
use super::rust::with_attrs;
use std::collections::HashSet;
use tree_sitter::Node;

#[derive(Default, Clone)]
pub(super) struct TsScope {
    all_names: HashSet<String>,
    type_names: HashSet<String>,
}

impl TsScope {
    fn extend_from_block(&self, node: Node<'_>, src: &[u8]) -> Self {
        let mut next = self.clone();
        let mut cursor = node.walk();
        for raw_child in node.children(&mut cursor) {
            let child = if raw_child.kind() == "expression_statement" {
                raw_child.named_child(0).unwrap_or(raw_child)
            } else {
                raw_child
            };
            match child.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "function_signature" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        next.all_names.insert(node_code(name, src));
                    }
                }
                "class_declaration" | "abstract_class_declaration" | "enum_declaration" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        let text = node_code(name, src);
                        next.all_names.insert(text.clone());
                        next.type_names.insert(text);
                    }
                }
                "interface_declaration" | "type_alias_declaration" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        let text = node_code(name, src);
                        next.all_names.insert(text.clone());
                        next.type_names.insert(text);
                    }
                }
                "internal_module" | "module" => {
                    if let Some(name) = child.child_by_field_name("name")
                        && let Some(root_id) = leftmost_identifier(name, src)
                    {
                        next.all_names.insert(root_id.clone());
                        next.type_names.insert(root_id);
                    }
                }
                "import_statement" => {
                    let mut imported = HashSet::new();
                    collect_ts_import_names(child, src, &mut imported);
                    for name in imported {
                        next.all_names.insert(name.clone());
                        next.type_names.insert(name);
                    }
                }
                "import_alias" => {
                    if let Some(id) = child.named_child(0) {
                        let text = node_code(id, src);
                        next.all_names.insert(text.clone());
                        next.type_names.insert(text);
                    }
                }
                "lexical_declaration" | "variable_declaration" => {
                    let mut dcursor = child.walk();
                    for item in child.children(&mut dcursor) {
                        if item.kind() == "variable_declarator"
                            && let Some(name) = item.child_by_field_name("name")
                        {
                            collect_ts_pattern_names(name, src, &mut next.all_names);
                        }
                    }
                }
                _ => {}
            }
        }
        next
    }
}

pub(super) fn leftmost_identifier(root: Node<'_>, src: &[u8]) -> Option<String> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier" {
            return Some(node_code(node, src));
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    None
}

pub(super) fn collect_ts_pattern_names(root: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                out.insert(node_code(node, src));
            }
            "pair_pattern" => {
                if let Some(val) = node.child_by_field_name("value") {
                    stack.push(val);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = node.child_by_field_name("left") {
                    stack.push(left);
                }
            }
            "object_pattern" | "array_pattern" | "rest_pattern" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn collect_ts_import_names(root: Node<'_>, src: &[u8], out: &mut HashSet<String>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "import_specifier" => {
                if let Some(target) = node
                    .child_by_field_name("alias")
                    .or_else(|| node.child_by_field_name("name"))
                    && target.kind() == "identifier"
                {
                    out.insert(node_code(target, src));
                }
            }
            "identifier" => {
                out.insert(node_code(node, src));
            }
            "import_statement"
            | "import_clause"
            | "named_imports"
            | "namespace_import"
            | "import_require_clause" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn has_ts_local_ref_before(
    root: Node<'_>,
    src: &[u8],
    scope: &TsScope,
    stop_byte: usize,
) -> bool {
    if scope.all_names.is_empty() {
        return false;
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= stop_byte {
            continue;
        }
        match node.kind() {
            "type_identifier" => {
                if scope.type_names.contains(&node_code(node, src)) {
                    return true;
                }
            }
            "nested_type_identifier" => {
                if node
                    .child_by_field_name("module")
                    .and_then(|m| leftmost_identifier(m, src))
                    .is_some_and(|id| scope.all_names.contains(&id))
                {
                    return true;
                }
            }
            "extends_clause" | "type_query" => {
                if contains_any_identifier_in(node, src, &scope.all_names) {
                    return true;
                }
            }
            "required_parameter" | "optional_parameter" => {
                if node.child_by_field_name("type").is_none()
                    && let Some(val) = node.child_by_field_name("value")
                    && contains_any_identifier_in(val, src, &scope.all_names)
                {
                    return true;
                }
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    stack.push(child);
                }
            }
        }
    }
    false
}

pub(super) fn contains_any_identifier_in(
    root: Node<'_>,
    src: &[u8],
    names: &HashSet<String>,
) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier" {
            if names.contains(&node_code(node, src)) {
                return true;
            }
            continue;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

pub(super) struct TsCollector<'a> {
    pub(super) src: &'a [u8],
    pub(super) out: &'a mut Vec<String>,
    pub(super) needs_exact: &'a mut bool,
}

impl TsCollector<'_> {
    pub(super) fn collect_public(
        &mut self,
        node: Node<'_>,
        prefix: &str,
        outer_scope: &TsScope,
        depth: usize,
    ) {
        if depth > super::MAX_AST_WALK_DEPTH {
            *self.needs_exact = true;
            return;
        }
        let src = self.src;
        let scope = outer_scope.extend_from_block(node, src);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "ambient_declaration" {
                if has_ts_local_ref_before(child, src, &scope, usize::MAX) {
                    *self.needs_exact = true;
                }
                self.out.push(apply_ts_prefix(
                    prefix,
                    &strip_trailing_semi(&node_code(child, src)),
                ));
                continue;
            }
            if child.kind() != "export_statement" {
                if contains_commonjs_export(child, src) {
                    *self.needs_exact = true;
                }
                continue;
            }
            let export_decos: Vec<Node<'_>> = {
                let mut dcursor = child.walk();
                child
                    .children(&mut dcursor)
                    .filter(|c| c.kind() == "decorator")
                    .collect()
            };
            let is_default = has_token_child(child, "default");
            let export_kw = if is_default {
                "export default"
            } else {
                "export"
            };

            if has_token_child(child, "=") {
                *self.needs_exact = true;
                self.out.push(apply_ts_prefix(
                    prefix,
                    &strip_trailing_semi(&node_code(child, src)),
                ));
            } else if let Some(decl) = child.child_by_field_name("declaration") {
                self.collect_exported_decl(decl, prefix, export_kw, &export_decos, &scope, depth);
            } else if let Some(val) = child.child_by_field_name("value") {
                let inner = unwrap_parens(val);
                match inner.kind() {
                    "arrow_function" | "function_expression" | "generator_function" => {
                        if inner.child_by_field_name("return_type").is_none() {
                            *self.needs_exact = true;
                        }
                        if let Some(body) = inner.child_by_field_name("body") {
                            if has_ts_local_ref_before(child, src, &scope, body.start_byte()) {
                                *self.needs_exact = true;
                            }
                            let sig = signature_before_node(child, src, body);
                            self.out.push(apply_ts_prefix(prefix, &sig));
                        } else {
                            self.out.push(apply_ts_prefix(
                                prefix,
                                &strip_trailing_semi(&node_code(child, src)),
                            ));
                        }
                    }
                    "class" => {
                        self.collect_class(inner, prefix, export_kw, &export_decos, &scope);
                    }
                    _ => {
                        if inner.kind() != "identifier"
                            || scope.all_names.contains(&node_code(inner, src))
                        {
                            *self.needs_exact = true;
                        }
                        self.out.push(apply_ts_prefix(
                            prefix,
                            &strip_trailing_semi(&node_code(child, src)),
                        ));
                    }
                }
            } else {
                // Re-exports and export clauses: `export { ... }`, `export { ... } from ...`, `export * from ...`, etc.
                if child.child_by_field_name("source").is_none()
                    && export_clause_references_local(child, src, &scope.all_names)
                {
                    *self.needs_exact = true;
                }
                self.out.push(apply_ts_prefix(
                    prefix,
                    &strip_trailing_semi(&node_code(child, src)),
                ));
            }
        }
    }

    fn collect_exported_decl(
        &mut self,
        decl: Node<'_>,
        prefix: &str,
        export_kw: &str,
        export_decos: &[Node<'_>],
        scope: &TsScope,
        depth: usize,
    ) {
        let src = self.src;
        match decl.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if decl.child_by_field_name("return_type").is_none() {
                    *self.needs_exact = true;
                }
                let stop_byte = decl
                    .child_by_field_name("body")
                    .map_or(usize::MAX, |b| b.start_byte());
                if has_ts_local_ref_before(decl, src, scope, stop_byte) {
                    *self.needs_exact = true;
                }
                let sig = signature_without_body(decl, src, "statement_block");
                self.out
                    .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
            }
            "function_signature"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "ambient_declaration" => {
                if has_ts_local_ref_before(decl, src, scope, usize::MAX) {
                    *self.needs_exact = true;
                }
                let sig = strip_trailing_semi(&node_code(decl, src));
                self.out
                    .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
            }
            "import_alias" => {
                if let Some(target) = decl.named_child(1)
                    && leftmost_identifier(target, src)
                        .is_some_and(|id| scope.all_names.contains(&id))
                {
                    *self.needs_exact = true;
                }
                let sig = strip_trailing_semi(&node_code(decl, src));
                self.out
                    .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
            }
            "class_declaration" | "abstract_class_declaration" => {
                self.collect_class(decl, prefix, export_kw, export_decos, scope);
            }
            "lexical_declaration" | "variable_declaration" => {
                let kw = decl
                    .child(0)
                    .map(|c| node_code(c, src))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "const".to_string());
                let mut dcursor = decl.walk();
                for item in decl.children(&mut dcursor) {
                    if item.kind() == "variable_declarator" {
                        let type_node = item.child_by_field_name("type");
                        if let Some(val) = item.child_by_field_name("value") {
                            let inner = unwrap_parens(val);
                            if matches!(
                                inner.kind(),
                                "arrow_function" | "function_expression" | "generator_function"
                            ) {
                                if type_node.is_none()
                                    && inner.child_by_field_name("return_type").is_none()
                                {
                                    *self.needs_exact = true;
                                }
                                let stop_byte = inner
                                    .child_by_field_name("body")
                                    .map_or(usize::MAX, |b| b.start_byte());
                                if has_ts_local_ref_before(item, src, scope, stop_byte) {
                                    *self.needs_exact = true;
                                }
                            } else if type_node
                                .is_none_or(|t| has_ts_local_ref_before(t, src, scope, usize::MAX))
                            {
                                *self.needs_exact = true;
                            }
                        } else if type_node
                            .is_none_or(|t| has_ts_local_ref_before(t, src, scope, usize::MAX))
                        {
                            *self.needs_exact = true;
                        }
                        let sig = extract_ts_declarator(item, src);
                        self.out
                            .push(apply_ts_prefix(prefix, &format!("{export_kw} {kw} {sig}")));
                    }
                }
            }
            "internal_module" | "module" => {
                if let Some(body) = decl.child_by_field_name("body") {
                    let header = signature_without_body(decl, src, "statement_block");
                    let full_header = apply_ts_prefix(prefix, &format!("{export_kw} {header}"));
                    self.out.push(full_header.clone());
                    self.collect_public(body, &full_header, scope, depth + 1);
                } else {
                    let sig = strip_trailing_semi(&node_code(decl, src));
                    self.out
                        .push(apply_ts_prefix(prefix, &format!("{export_kw} {sig}")));
                }
            }
            _ => {}
        }
    }

    fn collect_class(
        &mut self,
        class_node: Node<'_>,
        prefix: &str,
        export_kw: &str,
        export_decos: &[Node<'_>],
        scope: &TsScope,
    ) {
        let src = self.src;
        let body_opt = class_node.child_by_field_name("body");
        let stop_byte = body_opt.map_or(usize::MAX, |b| b.start_byte());
        if has_ts_local_ref_before(class_node, src, scope, stop_byte) {
            *self.needs_exact = true;
        }
        let header = signature_without_body(class_node, src, "class_body");
        let full_header = apply_ts_prefix(
            prefix,
            &prepend_ts_decos(export_decos, &format!("{export_kw} {header}"), src),
        );
        self.out.push(full_header.clone());

        let Some(body) = body_opt else {
            return;
        };
        let mut pending_decos = Vec::new();
        let mut cursor = body.walk();
        for member in body.children(&mut cursor) {
            if is_comment_kind(member.kind()) {
                continue;
            }
            if member.kind() == "decorator" {
                pending_decos.push(member);
                continue;
            }
            let decs = std::mem::take(&mut pending_decos);
            if is_private_ts_member(member, src) {
                continue;
            }
            match member.kind() {
                "method_definition" => {
                    let is_ctor = is_ts_constructor(member, src);
                    let is_setter = has_token_child(member, "set");
                    if !is_ctor && !is_setter && member.child_by_field_name("return_type").is_none()
                    {
                        *self.needs_exact = true;
                    }
                    let mstop = member
                        .child_by_field_name("body")
                        .map_or(usize::MAX, |b| b.start_byte());
                    if has_ts_local_ref_before(member, src, scope, mstop) {
                        *self.needs_exact = true;
                    }
                    let sig = prepend_ts_decos(
                        &decs,
                        &signature_without_body(member, src, "statement_block"),
                        src,
                    );
                    self.out.push(format!("{full_header} :: {sig}"));
                }
                "abstract_method_signature" | "method_signature" | "index_signature" => {
                    if has_ts_local_ref_before(member, src, scope, usize::MAX) {
                        *self.needs_exact = true;
                    }
                    let sig =
                        prepend_ts_decos(&decs, &strip_trailing_semi(&node_code(member, src)), src);
                    self.out.push(format!("{full_header} :: {sig}"));
                }
                "public_field_definition" => {
                    let has_type = member.child_by_field_name("type").is_some();
                    if let Some(val) = member.child_by_field_name("value") {
                        let inner = unwrap_parens(val);
                        if matches!(
                            inner.kind(),
                            "arrow_function" | "function_expression" | "generator_function"
                        ) {
                            if !has_type && inner.child_by_field_name("return_type").is_none() {
                                *self.needs_exact = true;
                            }
                            let fstop = inner
                                .child_by_field_name("body")
                                .map_or(usize::MAX, |b| b.start_byte());
                            if has_ts_local_ref_before(member, src, scope, fstop) {
                                *self.needs_exact = true;
                            }
                        } else if !has_type && !is_ts_simple_literal(inner) {
                            *self.needs_exact = true;
                        } else if let Some(type_node) = member.child_by_field_name("type")
                            && has_ts_local_ref_before(type_node, src, scope, usize::MAX)
                        {
                            *self.needs_exact = true;
                        }
                    } else if has_ts_local_ref_before(member, src, scope, usize::MAX) {
                        *self.needs_exact = true;
                    }
                    let sig =
                        prepend_ts_decos(&decs, &extract_ts_field_signature(member, src), src);
                    self.out.push(format!("{full_header} :: {sig}"));
                }
                _ => {}
            }
        }
    }
}

pub(super) fn export_clause_references_local(
    export_stmt: Node<'_>,
    src: &[u8],
    local_names: &HashSet<String>,
) -> bool {
    if local_names.is_empty() {
        return false;
    }
    let mut cursor = export_stmt.walk();
    for child in export_stmt.children(&mut cursor) {
        if child.kind() == "export_clause" {
            let mut scursor = child.walk();
            for spec in child.children(&mut scursor) {
                if spec.kind() == "export_specifier"
                    && let Some(name) = spec.child_by_field_name("name")
                    && local_names.contains(&node_code(name, src))
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) fn prepend_ts_decos(decos: &[Node<'_>], item_sig: &str, src: &[u8]) -> String {
    with_attrs(decos, item_sig, src)
}

pub(super) fn is_ts_constructor(member: Node<'_>, src: &[u8]) -> bool {
    member
        .child_by_field_name("name")
        .is_some_and(|n| node_code(n, src) == "constructor")
}

pub(super) fn is_ts_simple_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string" | "number" | "true" | "false" | "null" | "undefined"
    )
}

pub(super) fn extract_ts_declarator(decl: Node<'_>, src: &[u8]) -> String {
    if let Some(val) = decl.child_by_field_name("value") {
        let inner = unwrap_parens(val);
        if matches!(
            inner.kind(),
            "arrow_function" | "function_expression" | "generator_function"
        ) && let Some(body) = inner.child_by_field_name("body")
        {
            return signature_before_node(decl, src, body);
        }
    }
    strip_trailing_semi(&node_code(decl, src))
}

pub(super) fn extract_ts_field_signature(field: Node<'_>, src: &[u8]) -> String {
    if let Some(val) = field.child_by_field_name("value") {
        let inner = unwrap_parens(val);
        if matches!(
            inner.kind(),
            "arrow_function" | "function_expression" | "generator_function"
        ) && let Some(body) = inner.child_by_field_name("body")
        {
            return signature_before_node(field, src, body);
        }
        if field.child_by_field_name("type").is_some() {
            let mut cursor = field.walk();
            for child in field.children(&mut cursor) {
                if child.kind() == "=" {
                    return signature_before_node(field, src, child);
                }
            }
        }
    }
    strip_trailing_semi(&node_code(field, src))
}

pub(super) fn is_private_ts_member(member: Node<'_>, src: &[u8]) -> bool {
    if let Some(name) = member.child_by_field_name("name")
        && name.kind() == "private_property_identifier"
    {
        return true;
    }
    if is_ts_constructor(member, src) {
        return false;
    }
    let mut cursor = member.walk();
    for child in member.children(&mut cursor) {
        if child.kind() == "accessibility_modifier" && node_code(child, src) == "private" {
            return true;
        }
    }
    false
}

pub(super) fn unwrap_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.named_child(0) else {
            break;
        };
        node = inner;
    }
    node
}

pub(super) fn has_token_child(node: Node<'_>, token_kind: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| !c.is_named() && c.kind() == token_kind)
}

pub(super) fn is_commonjs_target(raw: Node<'_>, src: &[u8]) -> bool {
    let node = unwrap_parens(raw);
    match node.kind() {
        "identifier" => node_code(node, src) == "exports",
        "member_expression" => {
            let Some(obj) = node.child_by_field_name("object") else {
                return false;
            };
            if is_commonjs_target(obj, src) {
                return true;
            }
            let obj_unwrapped = unwrap_parens(obj);
            obj_unwrapped.kind() == "identifier"
                && node_code(obj_unwrapped, src) == "module"
                && node
                    .child_by_field_name("property")
                    .is_some_and(|p| node_code(p, src) == "exports")
        }
        "subscript_expression" => {
            let Some(obj) = node.child_by_field_name("object") else {
                return false;
            };
            if is_commonjs_target(obj, src) {
                return true;
            }
            let obj_unwrapped = unwrap_parens(obj);
            obj_unwrapped.kind() == "identifier"
                && node_code(obj_unwrapped, src) == "module"
                && node.child_by_field_name("index").is_some_and(|idx| {
                    let key = node_code(unwrap_parens(idx), src);
                    key == "\"exports\"" || key == "'exports'"
                })
        }
        _ => false,
    }
}

pub(super) fn is_object_mutation_fn(raw: Node<'_>, src: &[u8]) -> bool {
    let node = unwrap_parens(raw);
    if node.kind() != "member_expression" {
        return false;
    }
    let obj_ok = node.child_by_field_name("object").is_some_and(|o| {
        let ou = unwrap_parens(o);
        ou.kind() == "identifier" && node_code(ou, src) == "Object"
    });
    let prop_ok = node.child_by_field_name("property").is_some_and(|p| {
        matches!(
            node_code(p, src).as_str(),
            "assign" | "defineProperty" | "defineProperties"
        )
    });
    obj_ok && prop_ok
}

pub(super) fn contains_commonjs_export(root: Node<'_>, src: &[u8]) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "assignment_expression" | "augmented_assignment_expression"
                if node
                    .child_by_field_name("left")
                    .is_some_and(|left| is_commonjs_target(left, src)) =>
            {
                return true;
            }
            "call_expression"
                if node
                    .child_by_field_name("function")
                    .is_some_and(|f| is_object_mutation_fn(f, src))
                    && node
                        .child_by_field_name("arguments")
                        .and_then(|args| args.named_child(0))
                        .is_some_and(|first| is_commonjs_target(first, src)) =>
            {
                return true;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

pub(super) fn apply_ts_prefix(prefix: &str, item: &str) -> String {
    if prefix.is_empty() {
        item.to_string()
    } else {
        format!("{prefix} :: {item}")
    }
}
