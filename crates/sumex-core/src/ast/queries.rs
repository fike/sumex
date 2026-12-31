// SPDX-License-Identifier: Apache-2.0

//! Declarative Tree-sitter `.scm` query packs for `AST_EARLY_CUTOFF` public API extraction,
//! `Test Integrity Delta` counting, and enclosing-symbol lookup across all built-in languages.

// ---- Rust ----

pub const RUST_PUBLIC_API_SCM: &str = r#"
(source_file
  [
    (function_item)
    (struct_item)
    (enum_item)
    (trait_item)
    (union_item)
    (type_item)
    (const_item)
    (static_item)
    (use_declaration)
    (mod_item)
    (impl_item)
    (macro_definition)
    (inner_attribute_item)
    (extern_crate_declaration)
  ] @api.item)

(source_file
  [
    (macro_invocation)
    (foreign_mod_item)
    (expression_statement)
  ] @api.exact)
"#;

pub const RUST_TEST_INTEGRITY_SCM: &str = r#"
(
  (attribute_item
    (attribute
      (_) @_attr_name))
  .
  (attribute_item)*
  .
  (function_item
    name: (identifier) @test_fn)
  (#match? @_attr_name "(^|::)(test|rstest|tokio_test)$")
)

(
  (attribute_item
    (attribute
      (identifier) @_cfg_test_attr
      arguments: (token_tree) @_cfg_test_args))
  .
  (attribute_item)*
  .
  (function_item
    name: (identifier) @test_fn)
  (#eq? @_cfg_test_attr "cfg_attr")
  (#match? @_cfg_test_args "(^|[^A-Za-z0-9_])(test|rstest)([^A-Za-z0-9_]|$)")
)

(macro_invocation
  macro: [
    (identifier) @_mac
    (scoped_identifier name: (identifier) @_mac)
  ]
  (#match? @_mac "^(assert|assert_eq|assert_ne|debug_assert|debug_assert_eq|debug_assert_ne|prop_assert|prop_assert_eq|prop_assert_ne)$")) @assertion

(attribute_item
  (attribute
    (_) @_supp)
  (#match? @_supp "^(allow|expect|ignore)$")) @suppression

(attribute_item
  (attribute
    (identifier) @_cfg_attr
    arguments: (token_tree) @_cfg_args)
  (#eq? @_cfg_attr "cfg_attr")
  (#match? @_cfg_args "(^|[^A-Za-z0-9_])(allow|expect|ignore)([^A-Za-z0-9_]|$)")) @suppression

(inner_attribute_item
  (attribute
    (_) @_inner_supp)
  (#match? @_inner_supp "^(allow|expect|ignore)$")) @suppression

(inner_attribute_item
  (attribute
    (identifier) @_inner_cfg_attr
    arguments: (token_tree) @_inner_cfg_args)
  (#eq? @_inner_cfg_attr "cfg_attr")
  (#match? @_inner_cfg_args "(^|[^A-Za-z0-9_])(allow|expect|ignore)([^A-Za-z0-9_]|$)")) @suppression

(attribute_item
  (attribute
    (identifier) @_cfg_dead
    arguments: (token_tree) @_cfg_dead_args)
  (#eq? @_cfg_dead "cfg")
  (#match? @_cfg_dead_args "^\\(\\s*(false|any\\(\\s*\\)|not\\s*\\(\\s*test\\s*\\))\\s*\\)$")) @suppression

(inner_attribute_item
  (attribute
    (identifier) @_inner_cfg_dead
    arguments: (token_tree) @_inner_cfg_dead_args)
  (#eq? @_inner_cfg_dead "cfg")
  (#match? @_inner_cfg_dead_args "^\\(\\s*(false|any\\(\\s*\\)|not\\s*\\(\\s*test\\s*\\))\\s*\\)$")) @suppression
"#;

pub const RUST_ENCLOSING_SYMBOL_SCM: &str = r#"
(function_item name: (identifier) @symbol.name) @symbol.def
(struct_item name: (type_identifier) @symbol.name) @symbol.def
(enum_item name: (type_identifier) @symbol.name) @symbol.def
(trait_item name: (type_identifier) @symbol.name) @symbol.def
(union_item name: (type_identifier) @symbol.name) @symbol.def
(mod_item name: (identifier) @symbol.name) @symbol.def
(impl_item type: (_) @symbol.name) @symbol.def
"#;

// ---- TypeScript & TSX ----

pub const TYPESCRIPT_PUBLIC_API_SCM: &str = r#"
(program
  [
    (export_statement)
    (ambient_declaration)
  ] @api.item)

(assignment_expression
  left: (member_expression
    object: (identifier) @_obj
    property: (property_identifier) @_prop)
  (#eq? @_obj "module")
  (#eq? @_prop "exports")) @api.exact
"#;

pub const TYPESCRIPT_TEST_INTEGRITY_SCM: &str = r#"
(call_expression
  function: (identifier) @_fn
  (#match? @_fn "^(it|test|fit)$")) @test_fn

(call_expression
  function: (member_expression
    object: (identifier) @_obj
    property: (property_identifier) @_prop)
  (#match? @_obj "^(it|test)$")
  (#match? @_prop "^(only|concurrent|each)$")) @test_fn

(call_expression
  function: [
    (identifier) @_assert_fn
    (non_null_expression (identifier) @_assert_fn)
  ]
  (#match? @_assert_fn "^(expect|assert|assertEquals|assertStrictEqual|assertDeepEqual|assertThrows|assertRejects)$")) @assertion

(call_expression
  function: (member_expression
    object: (identifier) @_assert_obj
    property: (property_identifier) @_assert_prop)
  (#eq? @_assert_obj "assert")
  (#match? @_assert_prop "^(equal|strictEqual|deepEqual|deepStrictEqual|ok|throws|rejects|match|notEqual)$")) @assertion

(call_expression
  function: (member_expression
    object: (identifier) @_skip_obj
    property: (property_identifier) @_skip_prop)
  (#match? @_skip_obj "^(it|test|describe)$")
  (#match? @_skip_prop "^(skip|todo|only)$")) @suppression

(call_expression
  function: (identifier) @_skip_fn
  (#match? @_skip_fn "^(xdescribe|fdescribe|fit|xit|xtest)$")) @suppression

((comment) @suppression
  (#match? @suppression "(@ts-ignore|@ts-expect-error|@ts-nocheck|eslint-disable)"))
"#;

pub const TYPESCRIPT_ENCLOSING_SYMBOL_SCM: &str = r#"
(function_declaration name: (identifier) @symbol.name) @symbol.def
(generator_function_declaration name: (identifier) @symbol.name) @symbol.def
(class_declaration name: (type_identifier) @symbol.name) @symbol.def
(abstract_class_declaration name: (type_identifier) @symbol.name) @symbol.def
(interface_declaration name: (type_identifier) @symbol.name) @symbol.def
(type_alias_declaration name: (type_identifier) @symbol.name) @symbol.def
(enum_declaration name: (identifier) @symbol.name) @symbol.def
(method_definition name: (_) @symbol.name) @symbol.def
(internal_module name: (_) @symbol.name) @symbol.def
(variable_declarator
  name: (identifier) @symbol.name
  value: [(arrow_function) (function_expression)]) @symbol.def
"#;

// ---- Python ----

pub const PYTHON_PUBLIC_API_SCM: &str = r#"
(module
  [
    (function_definition)
    (class_definition)
    (decorated_definition)
    (import_statement)
    (import_from_statement)
    (expression_statement (assignment))
    (expression_statement (augmented_assignment))
  ] @api.item)

(module
  [
    (if_statement)
    (try_statement)
    (for_statement)
    (while_statement)
    (with_statement)
  ] @api.exact)

(import_from_statement (wildcard_import) @api.exact)

(call
  function: (identifier) @_dyn
  (#match? @_dyn "^(exec|eval|setattr|delattr|__import__)$")) @api.exact
"#;

pub const PYTHON_TEST_INTEGRITY_SCM: &str = r#"
(function_definition
  name: (identifier) @test_fn
  (#match? @test_fn "^test_"))

(assert_statement) @assertion

(call
  function: (attribute
    object: (identifier) @_obj
    attribute: (identifier) @_attr)
  (#eq? @_obj "self")
  (#match? @_attr "^assert")) @assertion

(call
  function: (attribute
    object: (identifier) @_pobj
    attribute: (identifier) @_pattr)
  (#eq? @_pobj "pytest")
  (#eq? @_pattr "raises")) @assertion

(decorator
  (_) @_dec
  (#match? @_dec "(pytest\\.mark\\.(skip|xfail)|unittest\\.(skip|expectedFailure)|skipIf|skipUnless)")) @suppression

(call
  function: (attribute
    object: (identifier) @_skip_obj
    attribute: (identifier) @_skip_attr)
  (#eq? @_skip_obj "pytest")
  (#match? @_skip_attr "^(skip|xfail)$")) @suppression

((comment) @suppression
  (#match? @suppression "(#\\s*noqa|#\\s*ruff:\\s*noqa|#\\s*type:\\s*ignore|#\\s*pylint:\\s*disable)"))
"#;

pub const PYTHON_ENCLOSING_SYMBOL_SCM: &str = r#"
(function_definition name: (identifier) @symbol.name) @symbol.def
(class_definition name: (identifier) @symbol.name) @symbol.def
"#;

// ---- Go ----

pub const GO_PUBLIC_API_SCM: &str = r#"
(source_file
  [
    (package_clause)
    (import_declaration)
    (function_declaration)
    (method_declaration)
    (type_declaration)
    (const_declaration)
    (var_declaration)
  ] @api.item)

((comment) @api.exact
  (#match? @api.exact "^//(go:linkname|go:embed|export )"))
"#;

pub const GO_TEST_INTEGRITY_SCM: &str = r#"
(function_declaration
  name: (identifier) @test_fn
  (#match? @test_fn "^(Test|Benchmark|Fuzz|Example)"))

(call_expression
  function: (selector_expression
    operand: (identifier) @_recv
    field: (field_identifier) @_meth)
  (#eq? @_recv "t")
  (#match? @_meth "^(Error|Errorf|Fatal|Fatalf|Fail|FailNow)$")) @assertion

(call_expression
  function: (selector_expression
    operand: (identifier) @_pkg
    field: (field_identifier) @_fn)
  (#match? @_pkg "^(assert|require)$")) @assertion

(call_expression
  function: (selector_expression
    operand: (identifier) @_srecv
    field: (field_identifier) @_smeth)
  (#eq? @_srecv "t")
  (#match? @_smeth "^(Skip|Skipf|SkipNow)$")) @suppression

((comment) @suppression
  (#match? @suppression "//\\s*nolint"))
"#;

pub const GO_ENCLOSING_SYMBOL_SCM: &str = r#"
(function_declaration name: (identifier) @symbol.name) @symbol.def
(method_declaration name: (field_identifier) @symbol.name) @symbol.def
(type_spec name: (type_identifier) @symbol.name) @symbol.def
"#;

// ---- Java ----

pub const JAVA_PUBLIC_API_SCM: &str = r#"
(program
  [
    (package_declaration)
    (import_declaration)
    (class_declaration)
    (interface_declaration)
    (enum_declaration)
    (record_declaration)
    (annotation_type_declaration)
  ] @api.item)
"#;

pub const JAVA_TEST_INTEGRITY_SCM: &str = r#"
(method_declaration
  (modifiers
    [
      (marker_annotation name: (_) @_ann)
      (annotation name: (_) @_ann)
    ])
  name: (identifier) @test_fn
  (#match? @_ann "(^|\\.)(Test|ParameterizedTest|RepeatedTest)$"))

(assert_statement) @assertion

(method_invocation
  name: (identifier) @assertion
  (#match? @assertion "^(assertEquals|assertNotEquals|assertTrue|assertFalse|assertNotNull|assertNull|assertThrows|assertDoesNotThrow|assertThat|assertArrayEquals|fail)$"))

(modifiers
  [
    (marker_annotation name: (_) @_sann)
    (annotation name: (_) @_sann)
  ]
  (#match? @_sann "(^|\\.)(Disabled|Ignore|SuppressWarnings)$")) @suppression

(method_invocation
  object: (identifier) @_assume_obj
  name: (identifier) @_assume_meth
  (#match? @_assume_obj "^(Assume|Assumptions)$")
  (#match? @_assume_meth "^assume")) @suppression

(method_invocation
  name: (identifier) @_assume_fn
  (#match? @_assume_fn "^(assumeTrue|assumeFalse|assumeNotNull|assumeNoException|assumeThat)$")) @suppression
"#;

pub const JAVA_ENCLOSING_SYMBOL_SCM: &str = r#"
(class_declaration name: (identifier) @symbol.name) @symbol.def
(interface_declaration name: (identifier) @symbol.name) @symbol.def
(enum_declaration name: (identifier) @symbol.name) @symbol.def
(record_declaration name: (identifier) @symbol.name) @symbol.def
(annotation_type_declaration name: (identifier) @symbol.name) @symbol.def
(method_declaration name: (identifier) @symbol.name) @symbol.def
(constructor_declaration name: (identifier) @symbol.name) @symbol.def
"#;
