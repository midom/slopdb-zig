const std = @import("std");
const value_mod = @import("value.zig");
const Collation = @import("collation.zig").Collation;

pub const TypeSpec = value_mod.TypeSpec;

pub const BinaryOp = enum {
    add,
    sub,
    mul,
    div,
    mod,
    concat,
    eq,
    neq,
    lt,
    lte,
    gt,
    gte,
    is_distinct,
    is_not_distinct,
    and_op,
    or_op,
    bit_and,
    bit_or,
    lshift,
    rshift,
    json_get, // ->
    json_get_text, // ->>
    json_path, // #>
    json_path_text, // #>>
    regexp,
    regexp_ci, // ~*
    not_regexp, // !~
    not_regexp_ci, // !~*
    assign, // :=
};

pub const UnaryOp = enum {
    neg,
    pos,
    not,
    bit_not,
    binary_cast,
};

pub const FrameUnit = enum { rows, range, groups };

pub const FrameBound = union(enum) {
    unbounded_preceding,
    unbounded_following,
    current_row,
    preceding: *const Expr,
    following: *const Expr,
};

pub const WindowFrame = struct {
    unit: FrameUnit,
    start: FrameBound,
    end: FrameBound,
};

pub const WindowSpec = struct {
    ref_name: ?[]const u8 = null,
    partition_by: []const *const Expr = &.{},
    order_by: []const OrderByItem = &.{},
    frame: ?WindowFrame = null,
};

pub const NamedWindow = struct {
    name: []const u8,
    spec: WindowSpec,
};

pub const OrderByItem = struct {
    expr: *const Expr,
    desc: bool = false,
    nulls_first: ?bool = null,
};

pub const FulltextMode = enum {
    natural_language,
    boolean,
};

pub const Expr = union(enum) {
    null_lit,
    bool_lit: bool,
    int_lit: i64,
    uint_lit: u64,
    float_lit: struct { val: f64, raw: []const u8 },
    decimal_lit: []const u8,
    string_lit: []const u8,
    blob_lit: []const u8,
    param: struct {
        index: usize, // 1-based positional index
        name: ?[]const u8 = null,
    },
    user_var: []const u8,
    sys_var: []const u8,
    column_ref: struct {
        schema: ?[]const u8 = null,
        table: ?[]const u8 = null,
        column: []const u8,
    },
    unary: struct {
        op: UnaryOp,
        operand: *const Expr,
    },
    binary: struct {
        op: BinaryOp,
        left: *const Expr,
        right: *const Expr,
    },
    is_null: struct {
        expr: *const Expr,
        negated: bool,
    },
    between: struct {
        expr: *const Expr,
        low: *const Expr,
        high: *const Expr,
        negated: bool,
    },
    in_list: struct {
        expr: *const Expr,
        values: []const *const Expr,
        negated: bool,
    },
    in_subquery: struct {
        expr: *const Expr,
        query: *const QueryStmt,
        negated: bool,
    },
    like: struct {
        expr: *const Expr,
        pattern: *const Expr,
        escape: ?*const Expr = null,
        negated: bool = false,
        case_insensitive: bool = false, // ILIKE
        is_glob: bool = false,
    },
    case_expr: struct {
        operand: ?*const Expr = null,
        whens: []const CaseWhen,
        else_expr: ?*const Expr = null,
    },
    cast: struct {
        expr: *const Expr,
        target: TypeSpec,
    },
    collate: struct {
        expr: *const Expr,
        collation: Collation,
    },
    exists: struct {
        query: *const QueryStmt,
        negated: bool = false,
    },
    subquery: *const QueryStmt,
    func_call: struct {
        name: []const u8,
        args: []const *const Expr,
        star: bool = false,
        distinct: bool = false,
        order_by: []const OrderByItem = &.{}, // GROUP_CONCAT ORDER BY
        separator: ?[]const u8 = null, // GROUP_CONCAT SEPARATOR
        filter: ?*const Expr = null,
        over: ?WindowSpec = null,
    },
    match_against: struct {
        columns: []const *const Expr,
        query: *const Expr,
        mode: FulltextMode = .natural_language,
    },
    interval_lit: struct {
        value: *const Expr,
        unit: []const u8,
    },
};

pub const CaseWhen = struct {
    cond: *const Expr,
    result: *const Expr,
};

// ============================================================================
// Query AST
// ============================================================================

pub const SelectItem = union(enum) {
    star,
    qualified_star: struct {
        schema: ?[]const u8 = null,
        table: []const u8,
    },
    expr: struct {
        expr: *const Expr,
        alias: ?[]const u8 = null,
        raw_text: []const u8 = "",
    },
};

pub const JoinType = enum {
    inner,
    left,
    right,
    cross,
};

pub const TableRef = union(enum) {
    table: struct {
        schema: ?[]const u8 = null,
        name: []const u8,
        alias: ?[]const u8 = null,
    },
    subquery: struct {
        query: *const QueryStmt,
        alias: []const u8,
    },
    join: struct {
        left: *const TableRef,
        right: *const TableRef,
        join_type: JoinType,
        natural: bool = false,
        on: ?*const Expr = null,
        using: []const []const u8 = &.{},
    },
};

pub const LockMode = enum { none, update, share };
pub const LockWaitPolicy = enum { wait, nowait, skip_locked };

pub const LockingClause = struct {
    mode: LockMode = .none,
    wait_policy: LockWaitPolicy = .wait,
};

pub const SelectStmt = struct {
    distinct: bool = false,
    calc_found_rows: bool = false,
    columns: []const SelectItem,
    from: ?*const TableRef = null,
    where: ?*const Expr = null,
    group_by: []const *const Expr = &.{},
    having: ?*const Expr = null,
    windows: []const NamedWindow = &.{},
    order_by: []const OrderByItem = &.{},
    limit: ?*const Expr = null,
    offset: ?*const Expr = null,
    locking: LockingClause = .{},
};

pub const CompoundOp = enum {
    union_distinct,
    union_all,
    intersect,
    except,
};

pub const CteDef = struct {
    name: []const u8,
    columns: []const []const u8 = &.{},
    query: *const QueryStmt,
};

pub const QueryStmt = struct {
    recursive: bool = false,
    ctes: []const CteDef = &.{},
    body: QueryBody,
    order_by: []const OrderByItem = &.{},
    limit: ?*const Expr = null,
    offset: ?*const Expr = null,
    locking: LockingClause = .{},
};

pub const QueryBody = union(enum) {
    select: SelectStmt,
    compound: struct {
        op: CompoundOp,
        left: *const QueryBody,
        right: *const QueryBody,
    },
};

// ============================================================================
// DDL AST
// ============================================================================

pub const FkAction = enum {
    no_action,
    restrict,
    cascade,
    set_null,
    set_default,
};

pub const ForeignKeyDef = struct {
    name: ?[]const u8 = null,
    columns: []const []const u8 = &.{},
    ref_schema: ?[]const u8 = null,
    ref_table: []const u8,
    ref_columns: []const []const u8 = &.{},
    on_delete: FkAction = .no_action,
    on_update: FkAction = .no_action,
    deferrable: bool = false,
    initially_deferred: bool = false,
};

pub const ColumnDef = struct {
    name: []const u8,
    type_spec: TypeSpec,
    not_null: bool = false,
    primary_key: bool = false,
    autoincrement: bool = false,
    unique: bool = false,
    default_expr: ?*const Expr = null,
    default_sql: ?[]const u8 = null,
    check_expr: ?*const Expr = null,
    check_sql: ?[]const u8 = null,
    collation: ?Collation = null,
    fk: ?ForeignKeyDef = null,
    enum_values: []const []const u8 = &.{},
    pos_first: bool = false,
    pos_after: ?[]const u8 = null,
};

pub const IndexColSpec = struct {
    name: []const u8,
    prefix_len: ?usize = null,
    desc: bool = false,
};

pub const TableConstraint = union(enum) {
    primary_key: struct {
        name: ?[]const u8 = null,
        columns: []const []const u8,
    },
    unique: struct {
        name: ?[]const u8 = null,
        columns: []const IndexColSpec,
    },
    check: struct {
        name: ?[]const u8 = null,
        expr: *const Expr,
        sql_text: []const u8 = "",
    },
    foreign_key: ForeignKeyDef,
    index: struct {
        name: ?[]const u8 = null,
        columns: []const IndexColSpec,
        fulltext: bool = false,
        with_options: []const KeyValueOption = &.{},
    },
};

pub const KeyValueOption = struct {
    key: []const u8,
    value: []const u8,
};

pub const OnCommitAction = enum {
    preserve_rows,
    delete_rows,
    drop,
};

pub const CreateTableStmt = struct {
    schema: ?[]const u8 = null,
    name: []const u8,
    if_not_exists: bool = false,
    temporary: bool = false,
    columns: []const ColumnDef = &.{},
    constraints: []const TableConstraint = &.{},
    like_schema: ?[]const u8 = null,
    like_table: ?[]const u8 = null,
    as_query: ?*const QueryStmt = null,
    default_collation: ?Collation = null,
    on_commit: OnCommitAction = .preserve_rows,
};

pub const DropTableStmt = struct {
    schema: ?[]const u8 = null,
    name: []const u8,
    if_exists: bool = false,
    temporary: bool = false,
    cascade: bool = false,
};

pub const RenameTablePair = struct {
    old_schema: ?[]const u8 = null,
    old_name: []const u8,
    new_schema: ?[]const u8 = null,
    new_name: []const u8,
};

pub const AlterAction = union(enum) {
    rename_table: []const u8,
    rename_column: struct { old_name: []const u8, new_name: []const u8 },
    rename_index: struct { old_name: []const u8, new_name: []const u8 },
    rename_constraint: struct { old_name: []const u8, new_name: []const u8 },
    add_column: struct { col: ColumnDef, if_not_exists: bool = false },
    drop_column: struct { name: []const u8, if_exists: bool = false, cascade: bool = false },
    set_default: struct { col_name: []const u8, expr: *const Expr, sql_text: []const u8 = "" },
    drop_default: []const u8,
    set_not_null: []const u8,
    drop_not_null: []const u8,
    alter_column_type: struct {
        col_name: []const u8,
        type_spec: TypeSpec,
        collation: ?Collation = null,
        allow_existing: bool = false,
        using_expr: ?*const Expr = null,
    },
    modify_column: ColumnDef,
    change_column: struct { old_name: []const u8, new_col: ColumnDef },
    add_constraint: TableConstraint,
    drop_constraint: struct { name: []const u8, if_exists: bool = false, cascade: bool = false },
    drop_primary_key: bool, // cascade
    drop_index: struct { name: []const u8, if_exists: bool = false, cascade: bool = false },
    noop,
};

pub const AlterTableStmt = struct {
    schema: ?[]const u8 = null,
    name: []const u8,
    if_exists: bool = false,
    actions: []const AlterAction,
    kill_tx_after: ?[]const u8 = null,
};

pub const CreateIndexStmt = struct {
    schema: ?[]const u8 = null,
    name: []const u8,
    table_schema: ?[]const u8 = null,
    table_name: []const u8,
    unique: bool = false,
    fulltext: bool = false,
    if_not_exists: bool = false,
    columns: []const IndexColSpec,
    with_options: []const KeyValueOption = &.{},
    kill_tx_after: ?[]const u8 = null,
};

pub const DropIndexStmt = struct {
    schema: ?[]const u8 = null,
    name: []const u8,
    table_name: ?[]const u8 = null,
    if_exists: bool = false,
    kill_tx_after: ?[]const u8 = null,
};

pub const CreateViewStmt = struct {
    schema: ?[]const u8 = null,
    name: []const u8,
    if_not_exists: bool = false,
    or_replace: bool = false,
    columns: []const []const u8 = &.{},
    query: *const QueryStmt,
    query_sql: []const u8,
};

pub const TriggerTiming = enum { before, after, instead_of };
pub const TriggerEvent = enum { insert, update, delete };

pub const CreateTriggerStmt = struct {
    schema: ?[]const u8 = null,
    name: []const u8,
    if_not_exists: bool = false,
    timing: TriggerTiming,
    event: TriggerEvent,
    table_schema: ?[]const u8 = null,
    table_name: []const u8,
    when_expr: ?*const Expr = null,
    when_sql: ?[]const u8 = null,
    body_sql: []const u8,
};

// ============================================================================
// DML AST
// ============================================================================

pub const Assignment = struct {
    table: ?[]const u8 = null,
    column: []const u8,
    value: *const Expr,
};

pub const OnConflictClause = struct {
    target_columns: []const []const u8 = &.{},
    do_nothing: bool = false,
    updates: []const Assignment = &.{},
    where: ?*const Expr = null,
};

pub const InsertStmt = struct {
    ctes: []const CteDef = &.{},
    recursive: bool = false,
    replace: bool = false,
    ignore: bool = false,
    schema: ?[]const u8 = null,
    table: []const u8,
    columns: []const []const u8 = &.{},
    values: []const []const *const Expr = &.{},
    select: ?*const QueryStmt = null,
    default_values: bool = false,
    on_conflict: ?OnConflictClause = null,
    returning: []const SelectItem = &.{},
};

pub const UpdateStmt = struct {
    ctes: []const CteDef = &.{},
    recursive: bool = false,
    schema: ?[]const u8 = null,
    table: []const u8,
    alias: ?[]const u8 = null,
    from: ?*const TableRef = null, // for MySQL joined UPDATE
    assignments: []const Assignment,
    where: ?*const Expr = null,
    order_by: []const OrderByItem = &.{},
    limit: ?*const Expr = null,
    offset: ?*const Expr = null,
    returning: []const SelectItem = &.{},
};

pub const DeleteStmt = struct {
    ctes: []const CteDef = &.{},
    recursive: bool = false,
    schema: ?[]const u8 = null,
    table: []const u8,
    alias: ?[]const u8 = null,
    targets: []const []const u8 = &.{}, // MySQL multi-table delete targets
    from: ?*const TableRef = null,
    where: ?*const Expr = null,
    order_by: []const OrderByItem = &.{},
    limit: ?*const Expr = null,
    offset: ?*const Expr = null,
    returning: []const SelectItem = &.{},
};

// ============================================================================
// Transaction, Introspection, Session, Protocol & Replication Control AST
// ============================================================================

pub const IsolationLevel = enum {
    read_committed,
    repeatable_read,
};

pub const BeginStmt = struct {
    isolation: ?IsolationLevel = null,
    consistent_snapshot: bool = false,
};

pub const CommitDurability = enum { default, durable, async_mode };

pub const ReadBarrierMode = enum { default, previous, next, committed };

pub const ShowKind = enum {
    databases,
    tables,
    columns,
    indexes,
    table_status,
    triggers,
    create_table,
    create_view,
    create_trigger,
    processlist,
    lsm_status,
    raft_status,
    variables,
    engines,
    warnings,
    grants,
    replication_position,
    last_commit_position,
    master_status,
    binary_logs,
    pg_setting,
};

pub const ShowStmt = struct {
    kind: ShowKind,
    full: bool = false,
    global: bool = false,
    target: ?[]const u8 = null,
    schema: ?[]const u8 = null,
    like_pattern: ?[]const u8 = null,
    where: ?*const Expr = null,
};

pub const PragmaStmt = struct {
    name: []const u8,
    arg: ?[]const u8 = null,
    is_assign: bool = false,
};

pub const SetAssignment = struct {
    scope: enum { session, global, user_var, default } = .default,
    name: []const u8,
    value: *const Expr,
};

pub const CopyDirection = enum { from_stdin, to_stdout };
pub const CopyFormat = enum { text, csv, binary };

pub const CopyStmt = struct {
    direction: CopyDirection,
    schema: ?[]const u8 = null,
    table: ?[]const u8 = null,
    columns: []const []const u8 = &.{},
    query: ?*const QueryStmt = null,
    format: CopyFormat = .text,
    delimiter: ?u8 = null,
    null_str: ?[]const u8 = null,
    header: bool = false,
    quote: u8 = '"',
    escape: ?u8 = null,
};

pub const Statement = union(enum) {
    query: QueryStmt,
    insert: InsertStmt,
    update: UpdateStmt,
    delete: DeleteStmt,
    create_table: CreateTableStmt,
    drop_table: DropTableStmt,
    rename_table: []const RenameTablePair,
    alter_table: AlterTableStmt,
    create_index: CreateIndexStmt,
    drop_index: DropIndexStmt,
    alter_index: struct { name: []const u8, rename_to: ?[]const u8 = null, rebuild: bool = false, if_exists: bool = false },
    create_view: CreateViewStmt,
    drop_view: struct { schema: ?[]const u8 = null, name: []const u8, if_exists: bool = false },
    alter_view: struct { name: []const u8, rename_to: ?[]const u8 = null, as_query: ?*const QueryStmt = null, query_sql: []const u8 = "", if_exists: bool = false },
    create_trigger: CreateTriggerStmt,
    drop_trigger: struct { schema: ?[]const u8 = null, name: []const u8, if_exists: bool = false },
    create_database: struct { name: []const u8, if_not_exists: bool = false },
    drop_database: struct { name: []const u8, if_exists: bool = false, cascade: bool = false },
    begin: BeginStmt,
    commit: CommitDurability,
    rollback,
    savepoint: []const u8,
    release_savepoint: []const u8,
    rollback_to: []const u8,
    set_constraints: struct { all: bool, names: []const []const u8 = &.{}, deferred: bool },
    set_isolation: struct { session: bool, level: IsolationLevel },
    set_read_barrier: ReadBarrierMode,
    wait_for_position: struct { position: *const Expr, timeout: *const Expr },
    use_schema: []const u8,
    set_vars: []const SetAssignment,
    discard_all,
    vacuum,
    analyze: ?[]const u8,
    pragma: PragmaStmt,
    show: ShowStmt,
    describe_table: struct { schema: ?[]const u8 = null, table: []const u8, pattern: ?[]const u8 = null },
    explain: struct { analyze: bool = false, inner: *const Statement },
    copy: CopyStmt,
    raw_admin: []const u8, // CREATE/ALTER/DROP USER, GRANT, REVOKE (handled by MySQL account layer)
};

pub const ParsedStatement = struct {
    arena: std.heap.ArenaAllocator,
    stmt: Statement,
    param_count: usize,
    raw_sql: []const u8,

    pub fn deinit(self: *ParsedStatement) void {
        self.arena.deinit();
    }
};
