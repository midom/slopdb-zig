const std = @import("std");
const tok_mod = @import("tokenizer.zig");
const ast = @import("ast.zig");
const value_mod = @import("value.zig");
const Collation = @import("collation.zig").Collation;

const Token = tok_mod.Token;
const TokenKind = tok_mod.TokenKind;
const Dialect = value_mod.Dialect;

pub const max_parse_depth: usize = 256;

pub const ParseError = error{
    SyntaxError,
    UnexpectedToken,
    UnexpectedEof,
    MaxDepthExceeded,
    InvalidType,
    InvalidNumber,
    InvalidCollation,
    UnterminatedComment,
    UnterminatedString,
    UnterminatedIdentifier,
    InvalidHexLiteral,
    UnexpectedCharacter,
    OutOfMemory,
};

pub const ParserOptions = struct {
    dialect: Dialect = .native,
    mysql_quoting: bool = false,
};

pub fn parse(backing_allocator: std.mem.Allocator, sql_text: []const u8, opts: ParserOptions) ParseError!ast.ParsedStatement {
    var arena = std.heap.ArenaAllocator.init(backing_allocator);
    errdefer arena.deinit();
    const alloc = arena.allocator();

    const raw_copy = try alloc.dupe(u8, sql_text);
    const tl = try tok_mod.tokenize(alloc, raw_copy, .{
        .dialect = opts.dialect,
        .mysql_quoting = opts.mysql_quoting,
    });

    var p = Parser{
        .alloc = alloc,
        .tokens = tl.tokens.items,
        .pos = 0,
        .raw_sql = raw_copy,
        .opts = opts,
        .depth = 0,
        .param_count = 0,
    };

    const stmt = try p.parseStatement();
    // Allow optional trailing semicolons
    while (p.peek().kind == .semicolon) _ = p.advance();
    if (p.peek().kind != .eof) return error.UnexpectedToken;

    return .{
        .arena = arena,
        .stmt = stmt,
        .param_count = p.param_count,
        .raw_sql = raw_copy,
    };
}

pub fn parseExprOnly(alloc: std.mem.Allocator, sql_text: []const u8, opts: ParserOptions) ParseError!*const ast.Expr {
    const tl = try tok_mod.tokenize(alloc, sql_text, .{
        .dialect = opts.dialect,
        .mysql_quoting = opts.mysql_quoting,
    });
    var p = Parser{
        .alloc = alloc,
        .tokens = tl.tokens.items,
        .pos = 0,
        .raw_sql = sql_text,
        .opts = opts,
        .depth = 0,
        .param_count = 0,
    };
    const e = try p.parseExpr();
    if (p.peek().kind != .eof) return error.UnexpectedToken;
    return e;
}

const Parser = struct {
    alloc: std.mem.Allocator,
    tokens: []const Token,
    pos: usize,
    raw_sql: []const u8,
    opts: ParserOptions,
    depth: usize,
    param_count: usize,

    fn peek(self: *const Parser) Token {
        return self.tokens[@min(self.pos, self.tokens.len - 1)];
    }

    fn peekAt(self: *const Parser, offset: usize) Token {
        const idx = @min(self.pos + offset, self.tokens.len - 1);
        return self.tokens[idx];
    }

    fn advance(self: *Parser) Token {
        const t = self.peek();
        if (self.pos + 1 < self.tokens.len) self.pos += 1;
        return t;
    }

    fn matchKw(self: *Parser, kw: []const u8) bool {
        if (self.peek().isKeyword(kw)) {
            _ = self.advance();
            return true;
        }
        return false;
    }

    fn expectKw(self: *Parser, kw: []const u8) ParseError!void {
        if (!self.matchKw(kw)) return error.UnexpectedToken;
    }

    fn matchKind(self: *Parser, kind: TokenKind) bool {
        if (self.peek().kind == kind) {
            _ = self.advance();
            return true;
        }
        return false;
    }

    fn expectKind(self: *Parser, kind: TokenKind) ParseError!Token {
        if (self.peek().kind != kind) return error.UnexpectedToken;
        return self.advance();
    }

    fn parseIdent(self: *Parser) ParseError![]const u8 {
        const t = self.peek();
        if (t.kind == .ident or t.kind == .quoted_ident) {
            _ = self.advance();
            return t.text;
        }
        // In MySQL mode, strings can occasionally serve as aliases
        if ((self.opts.dialect == .mysql or self.opts.mysql_quoting) and t.kind == .string) {
            _ = self.advance();
            return t.text;
        }
        return error.UnexpectedToken;
    }

    const QualifiedName = struct { schema: ?[]const u8, name: []const u8 };

    fn parseQualifiedName(self: *Parser) ParseError!QualifiedName {
        const first = try self.parseIdent();
        if (self.matchKind(.dot)) {
            const second = try self.parseIdent();
            return .{ .schema = first, .name = second };
        }
        return .{ .schema = null, .name = first };
    }

    fn allocExpr(self: *Parser, e: ast.Expr) ParseError!*const ast.Expr {
        const ptr = try self.alloc.create(ast.Expr);
        ptr.* = e;
        return ptr;
    }

    fn parseStatement(self: *Parser) ParseError!ast.Statement {
        const t = self.peek();
        if (t.kind == .lparen) {
            return .{ .query = try self.parseQuery() };
        }
        if (t.isKeyword("SELECT") or t.isKeyword("VALUES")) {
            return .{ .query = try self.parseQuery() };
        }
        if (t.isKeyword("WITH")) {
            return try self.parseWithStatement();
        }
        if (t.isKeyword("INSERT") or t.isKeyword("REPLACE")) {
            return .{ .insert = try self.parseInsert(&.{}, false) };
        }
        if (t.isKeyword("UPDATE")) {
            return .{ .update = try self.parseUpdate(&.{}, false) };
        }
        if (t.isKeyword("DELETE")) {
            return .{ .delete = try self.parseDelete(&.{}, false) };
        }
        if (t.isKeyword("CREATE")) {
            return try self.parseCreate();
        }
        if (t.isKeyword("DROP")) {
            return try self.parseDrop();
        }
        if (t.isKeyword("ALTER")) {
            return try self.parseAlter();
        }
        if (t.isKeyword("RENAME")) {
            return try self.parseRenameTable();
        }
        if (t.isKeyword("BEGIN") or t.isKeyword("START")) {
            return try self.parseBegin();
        }
        if (t.isKeyword("COMMIT") or t.isKeyword("END")) {
            _ = self.advance();
            _ = self.matchKw("TRANSACTION") or self.matchKw("WORK");
            if (self.matchKw("DURABLE")) return .{ .commit = .durable };
            if (self.matchKw("ASYNC")) return .{ .commit = .async_mode };
            return .{ .commit = .default };
        }
        if (t.isKeyword("ROLLBACK")) {
            _ = self.advance();
            if (self.matchKw("TO")) {
                _ = self.matchKw("SAVEPOINT");
                const name = try self.parseIdent();
                return .{ .rollback_to = name };
            }
            _ = self.matchKw("TRANSACTION") or self.matchKw("WORK");
            return .rollback;
        }
        if (t.isKeyword("SAVEPOINT")) {
            _ = self.advance();
            return .{ .savepoint = try self.parseIdent() };
        }
        if (t.isKeyword("RELEASE")) {
            _ = self.advance();
            _ = self.matchKw("SAVEPOINT");
            return .{ .release_savepoint = try self.parseIdent() };
        }
        if (t.isKeyword("SET")) {
            return try self.parseSet();
        }
        if (t.isKeyword("USE")) {
            _ = self.advance();
            return .{ .use_schema = try self.parseIdent() };
        }
        if (t.isKeyword("DISCARD")) {
            _ = self.advance();
            try self.expectKw("ALL");
            return .discard_all;
        }
        if (t.isKeyword("VACUUM")) {
            _ = self.advance();
            return .vacuum;
        }
        if (t.isKeyword("ANALYZE")) {
            _ = self.advance();
            if (self.peek().kind != .eof and self.peek().kind != .semicolon) {
                return .{ .analyze = try self.parseIdent() };
            }
            return .{ .analyze = null };
        }
        if (t.isKeyword("PRAGMA")) {
            return try self.parsePragma();
        }
        if (t.isKeyword("SHOW")) {
            return try self.parseShow();
        }
        if (t.isKeyword("DESCRIBE") or t.isKeyword("DESC")) {
            return try self.parseDescribe();
        }
        if (t.isKeyword("EXPLAIN")) {
            return try self.parseExplain();
        }
        if (t.isKeyword("WAIT")) {
            _ = self.advance();
            try self.expectKw("FOR");
            try self.expectKw("POSITION");
            const pos_e = try self.parseExpr();
            try self.expectKw("TIMEOUT");
            const to_e = try self.parseExpr();
            return .{ .wait_for_position = .{ .position = pos_e, .timeout = to_e } };
        }
        if (t.isKeyword("COPY")) {
            return try self.parseCopy();
        }
        if (t.isKeyword("GRANT") or t.isKeyword("REVOKE")) {
            // Consume remaining tokens for admin statement
            const start_pos = t.pos;
            while (self.peek().kind != .eof and self.peek().kind != .semicolon) _ = self.advance();
            return .{ .raw_admin = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n;") };
        }
        return error.SyntaxError;
    }

    // ========================================================================
    // WITH CTEs + Query / DML dispatch
    // ========================================================================

    fn parseWithStatement(self: *Parser) ParseError!ast.Statement {
        try self.expectKw("WITH");
        const recursive = self.matchKw("RECURSIVE");
        var ctes: std.ArrayList(ast.CteDef) = .empty;
        while (true) {
            const name = try self.parseIdent();
            for (ctes.items) |prev| {
                if (std.ascii.eqlIgnoreCase(prev.name, name)) return error.SyntaxError;
            }
            var cols: std.ArrayList([]const u8) = .empty;
            if (self.matchKind(.lparen)) {
                while (true) {
                    try cols.append(self.alloc, try self.parseIdent());
                    if (!self.matchKind(.comma)) break;
                }
                _ = try self.expectKind(.rparen);
            }
            try self.expectKw("AS");
            if (self.matchKw("NOT")) {
                if (self.matchKw("MATERIALIZED")) return error.SyntaxError; // explicitly rejected by SlopDB
            }
            _ = self.matchKw("MATERIALIZED");
            _ = try self.expectKind(.lparen);
            const q_ptr = try self.alloc.create(ast.QueryStmt);
            q_ptr.* = try self.parseQuery();
            _ = try self.expectKind(.rparen);
            try ctes.append(self.alloc, .{
                .name = name,
                .columns = try cols.toOwnedSlice(self.alloc),
                .query = q_ptr,
            });
            if (!self.matchKind(.comma)) break;
        }
        const cte_slice = try ctes.toOwnedSlice(self.alloc);
        if (self.peek().isKeyword("INSERT") or self.peek().isKeyword("REPLACE")) {
            return .{ .insert = try self.parseInsert(cte_slice, recursive) };
        }
        if (self.peek().isKeyword("UPDATE")) {
            return .{ .update = try self.parseUpdate(cte_slice, recursive) };
        }
        if (self.peek().isKeyword("DELETE")) {
            return .{ .delete = try self.parseDelete(cte_slice, recursive) };
        }
        var q = try self.parseQueryNoCte();
        q.ctes = cte_slice;
        q.recursive = recursive;
        return .{ .query = q };
    }

    // ========================================================================
    // Queries (SELECT, Compounds, JOINs, Windows, Locking)
    // ========================================================================

    fn parseQuery(self: *Parser) ParseError!ast.QueryStmt {
        if (self.peek().isKeyword("WITH")) {
            const s = try self.parseWithStatement();
            return switch (s) {
                .query => |q| q,
                else => error.SyntaxError,
            };
        }
        return self.parseQueryNoCte();
    }

    fn parseQueryNoCte(self: *Parser) ParseError!ast.QueryStmt {
        var left = try self.parseQueryTerm();
        var is_compound = false;

        while (true) {
            var op: ?ast.CompoundOp = null;
            if (self.matchKw("UNION")) {
                if (self.matchKw("ALL")) {
                    op = .union_all;
                } else {
                    _ = self.matchKw("DISTINCT");
                    op = .union_distinct;
                }
            } else if (self.matchKw("INTERSECT")) {
                _ = self.matchKw("ALL") or self.matchKw("DISTINCT");
                op = .intersect;
            } else if (self.matchKw("EXCEPT")) {
                _ = self.matchKw("ALL") or self.matchKw("DISTINCT");
                op = .except;
            }
            if (op == null) break;
            is_compound = true;
            const right = try self.parseQueryTerm();
            const l_ptr = try self.alloc.create(ast.QueryBody);
            l_ptr.* = left;
            const r_ptr = try self.alloc.create(ast.QueryBody);
            r_ptr.* = right;
            left = .{ .compound = .{ .op = op.?, .left = l_ptr, .right = r_ptr } };
        }

        var order_by: []const ast.OrderByItem = &.{};
        if (self.matchKw("ORDER")) {
            try self.expectKw("BY");
            order_by = try self.parseOrderByList();
        }
        const pag = try self.parseLimitOffset();
        const limit = pag.limit;
        const offset = pag.offset;
        const locking = try self.parseLockingClause();

        if (!is_compound and left == .select) {
            left.select.order_by = order_by;
            left.select.limit = limit;
            left.select.offset = offset;
            left.select.locking = locking;
        }

        return .{
            .body = left,
            .order_by = order_by,
            .limit = limit,
            .offset = offset,
            .locking = locking,
        };
    }

    fn parseQueryTerm(self: *Parser) ParseError!ast.QueryBody {
        if (self.matchKind(.lparen)) {
            const inner = try self.parseQueryNoCte();
            _ = try self.expectKind(.rparen);
            return inner.body;
        }
        return .{ .select = try self.parseSelect() };
    }

    fn parseSelect(self: *Parser) ParseError!ast.SelectStmt {
        try self.expectKw("SELECT");
        var distinct = false;
        var calc_found_rows = false;
        while (true) {
            if (self.matchKw("DISTINCT")) {
                distinct = true;
            } else if (self.matchKw("ALL")) {
                // default
            } else if (self.matchKw("SQL_CALC_FOUND_ROWS")) {
                calc_found_rows = true;
            } else break;
        }

        const columns = try self.parseSelectList();

        var from: ?*const ast.TableRef = null;
        if (self.matchKw("FROM")) {
            from = try self.parseFromClause();
        }

        var where: ?*const ast.Expr = null;
        if (self.matchKw("WHERE")) {
            where = try self.parseExpr();
        }

        var group_by: []const *const ast.Expr = &.{};
        if (self.matchKw("GROUP")) {
            try self.expectKw("BY");
            var gb: std.ArrayList(*const ast.Expr) = .empty;
            while (true) {
                try gb.append(self.alloc, try self.parseExpr());
                if (!self.matchKind(.comma)) break;
            }
            group_by = try gb.toOwnedSlice(self.alloc);
        }

        var having: ?*const ast.Expr = null;
        if (self.matchKw("HAVING")) {
            having = try self.parseExpr();
        }

        var windows: []const ast.NamedWindow = &.{};
        if (self.matchKw("WINDOW")) {
            var wl: std.ArrayList(ast.NamedWindow) = .empty;
            while (true) {
                const wname = try self.parseIdent();
                try self.expectKw("AS");
                const spec = try self.parseWindowSpec();
                try wl.append(self.alloc, .{ .name = wname, .spec = spec });
                if (!self.matchKind(.comma)) break;
            }
            windows = try wl.toOwnedSlice(self.alloc);
        }

        return .{
            .distinct = distinct,
            .calc_found_rows = calc_found_rows,
            .columns = columns,
            .from = from,
            .where = where,
            .group_by = group_by,
            .having = having,
            .windows = windows,
        };
    }

    fn parseSelectList(self: *Parser) ParseError![]const ast.SelectItem {
        var items: std.ArrayList(ast.SelectItem) = .empty;
        while (true) {
            if (self.matchKind(.star)) {
                try items.append(self.alloc, .star);
            } else if ((self.peek().kind == .ident or self.peek().kind == .quoted_ident) and self.peekAt(1).kind == .dot and self.peekAt(2).kind == .star) {
                const tbl = try self.parseIdent();
                _ = self.advance(); // .
                _ = self.advance(); // *
                try items.append(self.alloc, .{ .qualified_star = .{ .table = tbl } });
            } else if ((self.peek().kind == .ident or self.peek().kind == .quoted_ident) and
                self.peekAt(1).kind == .dot and
                (self.peekAt(2).kind == .ident or self.peekAt(2).kind == .quoted_ident) and
                self.peekAt(3).kind == .dot and self.peekAt(4).kind == .star)
            {
                const sc = try self.parseIdent();
                _ = self.advance();
                const tbl = try self.parseIdent();
                _ = self.advance();
                _ = self.advance();
                try items.append(self.alloc, .{ .qualified_star = .{ .schema = sc, .table = tbl } });
            } else {
                const start_pos = self.peek().pos;
                const expr = try self.parseExpr();
                const end_pos = self.peek().pos;
                const raw = std.mem.trim(u8, self.raw_sql[start_pos..end_pos], " \t\r\n");

                var alias: ?[]const u8 = null;
                if (self.matchKw("AS")) {
                    alias = try self.parseIdent();
                } else if (self.isImplicitAliasStart()) {
                    alias = try self.parseIdent();
                }
                try items.append(self.alloc, .{ .expr = .{ .expr = expr, .alias = alias, .raw_text = raw } });
            }
            if (!self.matchKind(.comma)) break;
        }
        return try items.toOwnedSlice(self.alloc);
    }

    fn isImplicitAliasStart(self: *const Parser) bool {
        const t = self.peek();
        if (t.kind == .quoted_ident) return true;
        if ((self.opts.dialect == .mysql or self.opts.mysql_quoting) and t.kind == .string) return true;
        if (t.kind != .ident) return false;
        const stop_kws = [_][]const u8{
            "FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "UNION",
            "INTERSECT", "EXCEPT", "JOIN", "INNER", "LEFT", "RIGHT", "CROSS", "NATURAL",
            "ON", "USING", "FOR", "LOCK", "WINDOW", "INTO", "SET", "VALUES", "RETURNING",
            "STRAIGHT_JOIN",
        };
        for (stop_kws) |kw| {
            if (std.ascii.eqlIgnoreCase(t.text, kw)) return false;
        }
        return true;
    }

    fn parseFromClause(self: *Parser) ParseError!*const ast.TableRef {
        var left = try self.parseTableFactor();
        while (true) {
            if (self.matchKind(.comma)) {
                const right = try self.parseTableFactor();
                const j = try self.alloc.create(ast.TableRef);
                j.* = .{ .join = .{ .left = left, .right = right, .join_type = .cross } };
                left = j;
                continue;
            }
            var natural = false;
            var jtype: ?ast.JoinType = null;
            if (self.matchKw("NATURAL")) {
                natural = true;
            }
            if (self.matchKw("INNER")) {
                try self.expectKw("JOIN");
                jtype = .inner;
            } else if (self.matchKw("LEFT")) {
                _ = self.matchKw("OUTER");
                try self.expectKw("JOIN");
                jtype = .left;
            } else if (self.matchKw("RIGHT")) {
                _ = self.matchKw("OUTER");
                try self.expectKw("JOIN");
                jtype = .right;
            } else if (self.matchKw("CROSS")) {
                try self.expectKw("JOIN");
                jtype = .cross;
            } else if (self.matchKw("STRAIGHT_JOIN")) {
                jtype = .inner;
            } else if (self.matchKw("JOIN")) {
                jtype = .inner;
            }
            if (jtype == null) {
                if (natural) return error.SyntaxError;
                break;
            }
            const right = try self.parseTableFactor();
            var on_expr: ?*const ast.Expr = null;
            var using_cols: []const []const u8 = &.{};
            if (self.matchKw("ON")) {
                on_expr = try self.parseExpr();
            } else if (self.matchKw("USING")) {
                _ = try self.expectKind(.lparen);
                var cols: std.ArrayList([]const u8) = .empty;
                while (true) {
                    try cols.append(self.alloc, try self.parseIdent());
                    if (!self.matchKind(.comma)) break;
                }
                _ = try self.expectKind(.rparen);
                using_cols = try cols.toOwnedSlice(self.alloc);
            }
            const j = try self.alloc.create(ast.TableRef);
            j.* = .{ .join = .{
                .left = left,
                .right = right,
                .join_type = jtype.?,
                .natural = natural,
                .on = on_expr,
                .using = using_cols,
            } };
            left = j;
        }
        return left;
    }

    fn parseTableFactor(self: *Parser) ParseError!*const ast.TableRef {
        if (self.matchKind(.lparen)) {
            if (self.peek().isKeyword("SELECT") or self.peek().isKeyword("WITH")) {
                const q = try self.alloc.create(ast.QueryStmt);
                q.* = try self.parseQuery();
                _ = try self.expectKind(.rparen);
                _ = self.matchKw("AS");
                const alias = if (self.isImplicitAliasStart()) try self.parseIdent() else "_subq";
                const ref = try self.alloc.create(ast.TableRef);
                ref.* = .{ .subquery = .{ .query = q, .alias = alias } };
                return ref;
            }
            const inner = try self.parseFromClause();
            _ = try self.expectKind(.rparen);
            return inner;
        }

        const qn = try self.parseQualifiedName();
        var alias: ?[]const u8 = null;
        if (self.matchKw("AS")) {
            alias = try self.parseIdent();
        } else if (self.isImplicitAliasStart() and !self.peek().isKeyword("USE") and !self.peek().isKeyword("FORCE") and !self.peek().isKeyword("IGNORE")) {
            alias = try self.parseIdent();
        }
        // Skip optional MySQL index hints: USE|FORCE|IGNORE INDEX|KEY [FOR ...] (...)
        while (self.peek().isKeyword("USE") or self.peek().isKeyword("FORCE") or self.peek().isKeyword("IGNORE")) {
            if (self.peekAt(1).isKeyword("INDEX") or self.peekAt(1).isKeyword("KEY")) {
                _ = self.advance();
                _ = self.advance();
                if (self.matchKw("FOR")) {
                    if (self.matchKw("JOIN")) {} else if (self.matchKw("ORDER")) {
                        try self.expectKw("BY");
                    } else if (self.matchKw("GROUP")) {
                        try self.expectKw("BY");
                    }
                }
                if (self.matchKind(.lparen)) {
                    while (self.peek().kind != .rparen and self.peek().kind != .eof) _ = self.advance();
                    _ = try self.expectKind(.rparen);
                }
            } else break;
        }

        const ref = try self.alloc.create(ast.TableRef);
        ref.* = .{ .table = .{ .schema = qn.schema, .name = qn.name, .alias = alias } };
        return ref;
    }

    fn parseOrderByList(self: *Parser) ParseError![]const ast.OrderByItem {
        var list: std.ArrayList(ast.OrderByItem) = .empty;
        while (true) {
            const e = try self.parseExpr();
            var desc = false;
            if (self.matchKw("DESC")) {
                desc = true;
            } else {
                _ = self.matchKw("ASC");
            }
            var nulls_first: ?bool = null;
            if (self.matchKw("NULLS")) {
                if (self.matchKw("FIRST")) {
                    nulls_first = true;
                } else if (self.matchKw("LAST")) {
                    nulls_first = false;
                } else return error.SyntaxError;
            }
            try list.append(self.alloc, .{ .expr = e, .desc = desc, .nulls_first = nulls_first });
            if (!self.matchKind(.comma)) break;
        }
        return try list.toOwnedSlice(self.alloc);
    }

    const PagResult = struct { limit: ?*const ast.Expr = null, offset: ?*const ast.Expr = null };

    fn parseLimitOffset(self: *Parser) ParseError!PagResult {
        var res = PagResult{};
        if (self.matchKw("LIMIT")) {
            if (self.matchKw("ALL") or self.matchKw("NULL")) {
                res.limit = null;
            } else {
                const first = try self.parseExpr();
                if (self.matchKind(.comma)) {
                    // MySQL/SQLite: LIMIT offset, count
                    res.offset = first;
                    res.limit = try self.parseExpr();
                } else {
                    res.limit = first;
                }
            }
            if (self.matchKw("OFFSET")) {
                if (!self.matchKw("NULL")) {
                    res.offset = try self.parseExpr();
                }
            }
        } else if (self.matchKw("OFFSET")) {
            if (!self.matchKw("NULL")) {
                res.offset = try self.parseExpr();
            }
            if (self.matchKw("LIMIT")) {
                if (!self.matchKw("ALL") and !self.matchKw("NULL")) {
                    res.limit = try self.parseExpr();
                }
            }
        }
        return res;
    }

    fn parseLockingClause(self: *Parser) ParseError!ast.LockingClause {
        var lc = ast.LockingClause{};
        if (self.matchKw("FOR")) {
            if (self.matchKw("UPDATE")) {
                lc.mode = .update;
            } else if (self.matchKw("SHARE")) {
                lc.mode = .share;
            } else return error.SyntaxError;
        } else if (self.matchKw("LOCK")) {
            try self.expectKw("IN");
            try self.expectKw("SHARE");
            try self.expectKw("MODE");
            lc.mode = .share;
        } else return lc;

        if (self.matchKw("NOWAIT")) {
            lc.wait_policy = .nowait;
        } else if (self.matchKw("SKIP")) {
            try self.expectKw("LOCKED");
            lc.wait_policy = .skip_locked;
        }
        return lc;
    }

    fn parseWindowSpec(self: *Parser) ParseError!ast.WindowSpec {
        _ = try self.expectKind(.lparen);
        var spec = ast.WindowSpec{};
        if ((self.peek().kind == .ident or self.peek().kind == .quoted_ident) and
            !self.peek().isKeyword("PARTITION") and !self.peek().isKeyword("ORDER") and
            !self.peek().isKeyword("ROWS") and !self.peek().isKeyword("RANGE") and !self.peek().isKeyword("GROUPS"))
        {
            spec.ref_name = try self.parseIdent();
        }
        if (self.matchKw("PARTITION")) {
            try self.expectKw("BY");
            var parts: std.ArrayList(*const ast.Expr) = .empty;
            while (true) {
                try parts.append(self.alloc, try self.parseExpr());
                if (!self.matchKind(.comma)) break;
            }
            spec.partition_by = try parts.toOwnedSlice(self.alloc);
        }
        if (self.matchKw("ORDER")) {
            try self.expectKw("BY");
            spec.order_by = try self.parseOrderByList();
        }
        if (self.peek().isKeyword("ROWS") or self.peek().isKeyword("RANGE") or self.peek().isKeyword("GROUPS")) {
            const unit: ast.FrameUnit = if (self.matchKw("ROWS")) .rows else if (self.matchKw("RANGE")) .range else blk: {
                _ = self.advance();
                break :blk .groups;
            };
            if (self.matchKw("BETWEEN")) {
                const start_b = try self.parseFrameBound();
                try self.expectKw("AND");
                const end_b = try self.parseFrameBound();
                if (!isValidFrameBounds(start_b, end_b)) return error.SyntaxError;
                spec.frame = .{ .unit = unit, .start = start_b, .end = end_b };
            } else {
                const start_b = try self.parseFrameBound();
                if (!isValidFrameBounds(start_b, .current_row)) return error.SyntaxError;
                spec.frame = .{ .unit = unit, .start = start_b, .end = .current_row };
            }
            if (self.matchKw("EXCLUDE")) return error.SyntaxError;
        }
        _ = try self.expectKind(.rparen);
        return spec;
    }

    fn isValidFrameBounds(start_b: ast.FrameBound, end_b: ast.FrameBound) bool {
        if (start_b == .unbounded_following or end_b == .unbounded_preceding) return false;
        if (start_b == .current_row and end_b == .preceding) return false;
        if (start_b == .following and (end_b == .preceding or end_b == .current_row)) return false;
        return true;
    }

    fn parseFrameBound(self: *Parser) ParseError!ast.FrameBound {
        if (self.matchKw("UNBOUNDED")) {
            if (self.matchKw("PRECEDING")) return .unbounded_preceding;
            if (self.matchKw("FOLLOWING")) return .unbounded_following;
            return error.SyntaxError;
        }
        if (self.matchKw("CURRENT")) {
            try self.expectKw("ROW");
            return .current_row;
        }
        const e = try self.parseExpr();
        if (self.matchKw("PRECEDING")) return .{ .preceding = e };
        if (self.matchKw("FOLLOWING")) return .{ .following = e };
        return error.SyntaxError;
    }

    // ========================================================================
    // Expressions (Precedence Climbing)
    // ========================================================================

    pub fn parseExpr(self: *Parser) ParseError!*const ast.Expr {
        self.depth += 1;
        if (self.depth > max_parse_depth) return error.MaxDepthExceeded;
        defer self.depth -= 1;
        return self.parseAssign();
    }

    fn parseAssign(self: *Parser) ParseError!*const ast.Expr {
        const left = try self.parseOr();
        if (self.matchKind(.colon_eq)) {
            const right = try self.parseAssign();
            return self.allocExpr(.{ .binary = .{ .op = .assign, .left = left, .right = right } });
        }
        return left;
    }

    fn parseOr(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseAnd();
        while (self.matchKw("OR")) {
            const right = try self.parseAnd();
            left = try self.allocExpr(.{ .binary = .{ .op = .or_op, .left = left, .right = right } });
        }
        return left;
    }

    fn parseAnd(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseNot();
        while (self.matchKw("AND")) {
            const right = try self.parseNot();
            left = try self.allocExpr(.{ .binary = .{ .op = .and_op, .left = left, .right = right } });
        }
        return left;
    }

    fn parseNot(self: *Parser) ParseError!*const ast.Expr {
        if (self.matchKw("NOT")) {
            if (self.matchKw("EXISTS")) {
                _ = try self.expectKind(.lparen);
                const q = try self.alloc.create(ast.QueryStmt);
                q.* = try self.parseQuery();
                _ = try self.expectKind(.rparen);
                return self.allocExpr(.{ .exists = .{ .query = q, .negated = true } });
            }
            const op = try self.parseNot();
            return self.allocExpr(.{ .unary = .{ .op = .not, .operand = op } });
        }
        return self.parseComparison();
    }

    fn parseComparison(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseBitOr();

        while (true) {
            if (self.matchKw("IS")) {
                const neg = self.matchKw("NOT");
                if (self.matchKw("NULL")) {
                    left = try self.allocExpr(.{ .is_null = .{ .expr = left, .negated = neg } });
                    continue;
                }
                if (self.matchKw("DISTINCT")) {
                    try self.expectKw("FROM");
                    const right = try self.parseBitOr();
                    left = try self.allocExpr(.{ .binary = .{
                        .op = if (neg) .is_not_distinct else .is_distinct,
                        .left = left,
                        .right = right,
                    } });
                    continue;
                }
                if (self.matchKw("TRUE")) {
                    const right = try self.allocExpr(.{ .bool_lit = true });
                    left = try self.allocExpr(.{ .binary = .{ .op = if (neg) .is_distinct else .is_not_distinct, .left = left, .right = right } });
                    continue;
                }
                if (self.matchKw("FALSE")) {
                    const right = try self.allocExpr(.{ .bool_lit = false });
                    left = try self.allocExpr(.{ .binary = .{ .op = if (neg) .is_distinct else .is_not_distinct, .left = left, .right = right } });
                    continue;
                }
                return error.SyntaxError;
            }

            // [NOT] IN / BETWEEN / LIKE / ILIKE / GLOB / REGEXP
            const saved_pos = self.pos;
            const negated = self.matchKw("NOT");
            if (self.matchKw("BETWEEN")) {
                const low = try self.parseBitOr();
                try self.expectKw("AND");
                const high = try self.parseBitOr();
                left = try self.allocExpr(.{ .between = .{ .expr = left, .low = low, .high = high, .negated = negated } });
                continue;
            }
            if (self.matchKw("IN")) {
                _ = try self.expectKind(.lparen);
                if (self.peek().isKeyword("SELECT") or self.peek().isKeyword("WITH")) {
                    const q = try self.alloc.create(ast.QueryStmt);
                    q.* = try self.parseQuery();
                    _ = try self.expectKind(.rparen);
                    left = try self.allocExpr(.{ .in_subquery = .{ .expr = left, .query = q, .negated = negated } });
                } else {
                    var vals: std.ArrayList(*const ast.Expr) = .empty;
                    if (self.peek().kind != .rparen) {
                        while (true) {
                            try vals.append(self.alloc, try self.parseExpr());
                            if (!self.matchKind(.comma)) break;
                        }
                    }
                    _ = try self.expectKind(.rparen);
                    left = try self.allocExpr(.{ .in_list = .{ .expr = left, .values = try vals.toOwnedSlice(self.alloc), .negated = negated } });
                }
                continue;
            }
            if (self.matchKw("LIKE") or self.matchKw("ILIKE") or self.matchKw("GLOB")) {
                const kw_tok = self.tokens[self.pos - 1];
                const is_ilike = std.ascii.eqlIgnoreCase(kw_tok.text, "ILIKE");
                const is_glob = std.ascii.eqlIgnoreCase(kw_tok.text, "GLOB");
                const pat = try self.parseBitOr();
                var esc: ?*const ast.Expr = null;
                if (self.matchKw("ESCAPE")) {
                    esc = try self.parseBitOr();
                }
                left = try self.allocExpr(.{ .like = .{
                    .expr = left,
                    .pattern = pat,
                    .escape = esc,
                    .negated = negated,
                    .case_insensitive = is_ilike,
                    .is_glob = is_glob,
                } });
                continue;
            }
            if (self.matchKw("REGEXP") or self.matchKw("RLIKE")) {
                const pat = try self.parseBitOr();
                left = try self.allocExpr(.{ .binary = .{
                    .op = if (negated) .not_regexp else .regexp,
                    .left = left,
                    .right = pat,
                } });
                continue;
            }
            if (negated) {
                self.pos = saved_pos;
                break;
            }

            const bin_op: ?ast.BinaryOp = switch (self.peek().kind) {
                .eq, .eqeq => .eq,
                .neq => .neq,
                .lt => .lt,
                .lte => .lte,
                .gt => .gt,
                .gte => .gte,
                .tilde => .regexp,
                .tilde_star => .regexp_ci,
                .bang_tilde => .not_regexp,
                .bang_tilde_star => .not_regexp_ci,
                else => null,
            };
            if (bin_op) |op| {
                _ = self.advance();
                const right = try self.parseBitOr();
                left = try self.allocExpr(.{ .binary = .{ .op = op, .left = left, .right = right } });
                continue;
            }
            break;
        }
        return left;
    }

    fn parseBitOr(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseBitAnd();
        while (true) {
            if (self.matchKind(.pipe)) {
                const right = try self.parseBitAnd();
                left = try self.allocExpr(.{ .binary = .{ .op = .bit_or, .left = left, .right = right } });
            } else if (self.matchKind(.concat)) {
                const right = try self.parseBitAnd();
                left = try self.allocExpr(.{ .binary = .{ .op = .concat, .left = left, .right = right } });
            } else break;
        }
        return left;
    }

    fn parseBitAnd(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseShift();
        while (self.matchKind(.amp)) {
            const right = try self.parseShift();
            left = try self.allocExpr(.{ .binary = .{ .op = .bit_and, .left = left, .right = right } });
        }
        return left;
    }

    fn parseShift(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseAddSub();
        while (true) {
            if (self.matchKind(.lshift)) {
                const right = try self.parseAddSub();
                left = try self.allocExpr(.{ .binary = .{ .op = .lshift, .left = left, .right = right } });
            } else if (self.matchKind(.rshift)) {
                const right = try self.parseAddSub();
                left = try self.allocExpr(.{ .binary = .{ .op = .rshift, .left = left, .right = right } });
            } else break;
        }
        return left;
    }

    fn parseAddSub(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseMulDiv();
        while (true) {
            if (self.matchKind(.plus)) {
                const right = try self.parseMulDiv();
                left = try self.allocExpr(.{ .binary = .{ .op = .add, .left = left, .right = right } });
            } else if (self.matchKind(.minus)) {
                const right = try self.parseMulDiv();
                left = try self.allocExpr(.{ .binary = .{ .op = .sub, .left = left, .right = right } });
            } else break;
        }
        return left;
    }

    fn parseMulDiv(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseJsonOp();
        while (true) {
            if (self.matchKind(.star)) {
                const right = try self.parseJsonOp();
                left = try self.allocExpr(.{ .binary = .{ .op = .mul, .left = left, .right = right } });
            } else if (self.matchKind(.slash)) {
                const right = try self.parseJsonOp();
                left = try self.allocExpr(.{ .binary = .{ .op = .div, .left = left, .right = right } });
            } else if (self.matchKind(.percent) or self.matchKw("MOD")) {
                const right = try self.parseJsonOp();
                left = try self.allocExpr(.{ .binary = .{ .op = .mod, .left = left, .right = right } });
            } else if (self.matchKw("DIV")) {
                const right = try self.parseJsonOp();
                left = try self.allocExpr(.{ .func_call = .{ .name = "DIV", .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ left, right }) } });
            } else break;
        }
        return left;
    }

    fn parseJsonOp(self: *Parser) ParseError!*const ast.Expr {
        var left = try self.parseUnary();
        while (true) {
            const jop: ?ast.BinaryOp = switch (self.peek().kind) {
                .arrow => .json_get,
                .double_arrow => .json_get_text,
                .hash_arrow => .json_path,
                .hash_double_arrow => .json_path_text,
                else => null,
            };
            if (jop) |op| {
                _ = self.advance();
                const right = try self.parseUnary();
                left = try self.allocExpr(.{ .binary = .{ .op = op, .left = left, .right = right } });
            } else break;
        }
        return left;
    }

    fn parseUnary(self: *Parser) ParseError!*const ast.Expr {
        if (self.matchKind(.minus)) {
            const op = try self.parseUnary();
            return self.allocExpr(.{ .unary = .{ .op = .neg, .operand = op } });
        }
        if (self.matchKind(.plus)) {
            const op = try self.parseUnary();
            return self.allocExpr(.{ .unary = .{ .op = .pos, .operand = op } });
        }
        if (self.matchKind(.tilde)) {
            const op = try self.parseUnary();
            return self.allocExpr(.{ .unary = .{ .op = .bit_not, .operand = op } });
        }
        if (self.matchKind(.bang)) {
            const op = try self.parseUnary();
            return self.allocExpr(.{ .unary = .{ .op = .not, .operand = op } });
        }
        if (self.matchKw("BINARY")) {
            const op = try self.parseUnary();
            return self.allocExpr(.{ .unary = .{ .op = .binary_cast, .operand = op } });
        }
        return self.parsePostfix();
    }

    fn parsePostfix(self: *Parser) ParseError!*const ast.Expr {
        var expr = try self.parsePrimary();
        while (true) {
            if (self.matchKind(.double_colon)) {
                const ts = try self.parseTypeSpec();
                expr = try self.allocExpr(.{ .cast = .{ .expr = expr, .target = ts } });
            } else if (self.matchKw("COLLATE")) {
                const cname = try self.parseIdent();
                const coll = Collation.parse(cname) catch return error.InvalidCollation;
                expr = try self.allocExpr(.{ .collate = .{ .expr = expr, .collation = coll } });
            } else break;
        }
        return expr;
    }

    fn parsePrimary(self: *Parser) ParseError!*const ast.Expr {
        const t = self.peek();
        switch (t.kind) {
            .number => {
                _ = self.advance();
                return self.parseNumberLiteral(t.text);
            },
            .string => {
                _ = self.advance();
                // Adjacent string literal concatenation in MySQL mode
                if (self.opts.dialect == .mysql or self.opts.mysql_quoting) {
                    if (self.peek().kind == .string) {
                        var buf: std.ArrayList(u8) = .empty;
                        try buf.appendSlice(self.alloc, t.text);
                        while (self.peek().kind == .string) {
                            try buf.appendSlice(self.alloc, self.advance().text);
                        }
                        return self.allocExpr(.{ .string_lit = try buf.toOwnedSlice(self.alloc) });
                    }
                }
                return self.allocExpr(.{ .string_lit = t.text });
            },
            .blob_hex => {
                _ = self.advance();
                return self.allocExpr(.{ .blob_lit = t.text });
            },
            .bit_literal => {
                _ = self.advance();
                const uv = std.fmt.parseInt(u64, t.text, 2) catch return error.InvalidNumber;
                return self.allocExpr(.{ .uint_lit = uv });
            },
            .param_qmark => {
                _ = self.advance();
                self.param_count += 1;
                return self.allocExpr(.{ .param = .{ .index = self.param_count } });
            },
            .param_dollar => {
                _ = self.advance();
                const idx = std.fmt.parseInt(usize, t.text, 10) catch return error.SyntaxError;
                if (idx == 0) return error.SyntaxError;
                if (idx > self.param_count) self.param_count = idx;
                return self.allocExpr(.{ .param = .{ .index = idx } });
            },
            .param_named => {
                _ = self.advance();
                self.param_count += 1;
                return self.allocExpr(.{ .param = .{ .index = self.param_count, .name = t.text } });
            },
            .user_var => {
                _ = self.advance();
                return self.allocExpr(.{ .user_var = t.text });
            },
            .sys_var => {
                _ = self.advance();
                return self.allocExpr(.{ .sys_var = t.text });
            },
            .lparen => {
                _ = self.advance();
                if (self.peek().isKeyword("SELECT") or self.peek().isKeyword("WITH")) {
                    const q = try self.alloc.create(ast.QueryStmt);
                    q.* = try self.parseQuery();
                    _ = try self.expectKind(.rparen);
                    return self.allocExpr(.{ .subquery = q });
                }
                const inner = try self.parseExpr();
                _ = try self.expectKind(.rparen);
                return inner;
            },
            .ident, .quoted_ident => {
                if (t.kind == .ident) {
                    if (t.isKeyword("NULL")) {
                        _ = self.advance();
                        return self.allocExpr(.null_lit);
                    }
                    if (t.isKeyword("TRUE")) {
                        _ = self.advance();
                        return self.allocExpr(.{ .bool_lit = true });
                    }
                    if (t.isKeyword("FALSE")) {
                        _ = self.advance();
                        return self.allocExpr(.{ .bool_lit = false });
                    }
                    if (t.isKeyword("CASE")) {
                        return self.parseCaseExpr();
                    }
                    if (t.isKeyword("CAST")) {
                        _ = self.advance();
                        _ = try self.expectKind(.lparen);
                        const e = try self.parseExpr();
                        try self.expectKw("AS");
                        const ts = try self.parseTypeSpec();
                        _ = try self.expectKind(.rparen);
                        return self.allocExpr(.{ .cast = .{ .expr = e, .target = ts } });
                    }
                    if (t.isKeyword("EXISTS")) {
                        _ = self.advance();
                        _ = try self.expectKind(.lparen);
                        const q = try self.alloc.create(ast.QueryStmt);
                        q.* = try self.parseQuery();
                        _ = try self.expectKind(.rparen);
                        return self.allocExpr(.{ .exists = .{ .query = q, .negated = false } });
                    }
                    if (t.isKeyword("MATCH") and self.peekAt(1).kind == .lparen) {
                        return self.parseMatchAgainst();
                    }
                    if (t.isKeyword("INTERVAL")) {
                        _ = self.advance();
                        if (self.peek().kind == .string and (self.peekAt(1).kind != .ident or !isIntervalUnit(self.peekAt(1).text))) {
                            // PostgreSQL INTERVAL '1 day'
                            const s = self.advance().text;
                            return self.allocExpr(.{ .string_lit = s });
                        }
                        const val = try self.parseUnary();
                        const unit = try self.parseIdent();
                        return self.allocExpr(.{ .interval_lit = .{ .value = val, .unit = unit } });
                    }
                    if (t.isKeyword("EXTRACT") and self.peekAt(1).kind == .lparen) {
                        _ = self.advance();
                        _ = try self.expectKind(.lparen);
                        const unit = try self.parseIdent();
                        try self.expectKw("FROM");
                        const val = try self.parseExpr();
                        _ = try self.expectKind(.rparen);
                        const unit_e = try self.allocExpr(.{ .string_lit = unit });
                        const args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ unit_e, val });
                        return self.allocExpr(.{ .func_call = .{ .name = "EXTRACT", .args = args } });
                    }
                    if (t.isKeyword("POSITION") and self.peekAt(1).kind == .lparen) {
                        _ = self.advance();
                        _ = try self.expectKind(.lparen);
                        const needle = try self.parseBitOr();
                        try self.expectKw("IN");
                        const hay = try self.parseExpr();
                        _ = try self.expectKind(.rparen);
                        const args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ needle, hay });
                        return self.allocExpr(.{ .func_call = .{ .name = "POSITION", .args = args } });
                    }
                    if (t.isKeyword("TRIM") and self.peekAt(1).kind == .lparen) {
                        return self.parseTrimExpr();
                    }
                    if ((t.isKeyword("SUBSTRING") or t.isKeyword("MID")) and self.peekAt(1).kind == .lparen) {
                        return self.parseSubstringExpr();
                    }
                    if (t.isKeyword("OVERLAY") and self.peekAt(1).kind == .lparen) {
                        return self.parseOverlayExpr();
                    }
                    if (t.isKeyword("GET_FORMAT") and self.peekAt(1).kind == .lparen) {
                        _ = self.advance();
                        _ = try self.expectKind(.lparen);
                        const ktok = try self.parseIdent();
                        _ = try self.expectKind(.comma);
                        const fe = try self.parseExpr();
                        _ = try self.expectKind(.rparen);
                        const ke = try self.allocExpr(.{ .string_lit = ktok });
                        return self.allocExpr(.{ .func_call = .{ .name = "GET_FORMAT", .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ ke, fe }) } });
                    }
                    if ((t.isKeyword("NORMALIZE") or t.isKeyword("IS_NORMALIZED")) and self.peekAt(1).kind == .lparen) {
                        const fname = self.advance().text;
                        _ = try self.expectKind(.lparen);
                        const se = try self.parseExpr();
                        if (self.matchKind(.comma)) {
                            const fe = if (self.peek().kind == .ident and (self.peek().isKeyword("NFC") or self.peek().isKeyword("NFD") or self.peek().isKeyword("NFKC") or self.peek().isKeyword("NFKD")))
                                try self.allocExpr(.{ .string_lit = self.advance().text })
                            else
                                try self.parseExpr();
                            _ = try self.expectKind(.rparen);
                            return self.allocExpr(.{ .func_call = .{ .name = fname, .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ se, fe }) } });
                        }
                        _ = try self.expectKind(.rparen);
                        return self.allocExpr(.{ .func_call = .{ .name = fname, .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{se}) } });
                    }
                    // Typed string literals: DATE '...', TIMESTAMP '...', JSON '...', UUID '...', etc.
                    if (self.peekAt(1).kind == .string and isTypedLiteralKw(t.text)) {
                        const kw = self.advance().text;
                        const s = self.advance().text;
                        if (std.ascii.eqlIgnoreCase(kw, "JSON") or std.ascii.eqlIgnoreCase(kw, "JSONB")) {
                            const se = try self.allocExpr(.{ .string_lit = s });
                            return self.allocExpr(.{ .cast = .{ .expr = se, .target = .{ .col_type = .json, .logical_type = .json, .declared_sql = "JSON" } } });
                        }
                        return self.allocExpr(.{ .string_lit = s });
                    }
                    // Bare session functions (CURRENT_TIMESTAMP, CURRENT_DATE, CURRENT_TIME, CURRENT_USER, SESSION_USER, etc.)
                    if (self.peekAt(1).kind != .lparen and self.peekAt(1).kind != .dot and isZeroArgFuncKw(t.text, self.opts.dialect)) {
                        _ = self.advance();
                        return self.allocExpr(.{ .func_call = .{ .name = t.text, .args = &.{} } });
                    }
                }

                // Function call: ident(...)
                if (self.peekAt(1).kind == .lparen) {
                    return self.parseFuncCall();
                }

                // Column reference: [schema.]table.col or col
                const first = self.advance().text;
                if (self.matchKind(.dot)) {
                    const second = try self.parseIdent();
                    if (self.matchKind(.dot)) {
                        const third = try self.parseIdent();
                        return self.allocExpr(.{ .column_ref = .{ .schema = first, .table = second, .column = third } });
                    }
                    return self.allocExpr(.{ .column_ref = .{ .table = first, .column = second } });
                }
                return self.allocExpr(.{ .column_ref = .{ .column = first } });
            },
            else => return error.UnexpectedToken,
        }
    }

    fn parseNumberLiteral(self: *Parser, text: []const u8) ParseError!*const ast.Expr {
        if (std.mem.startsWith(u8, text, "0x") or std.mem.startsWith(u8, text, "0X")) {
            const uv = std.fmt.parseInt(u64, text[2..], 16) catch return error.InvalidNumber;
            if (uv <= std.math.maxInt(i64)) return self.allocExpr(.{ .int_lit = @intCast(uv) });
            return self.allocExpr(.{ .uint_lit = uv });
        }
        const has_dot = std.mem.indexOfScalar(u8, text, '.') != null;
        const has_exp = std.mem.indexOfAny(u8, text, "eE") != null;
        if (has_exp) {
            const f = std.fmt.parseFloat(f64, text) catch return error.InvalidNumber;
            return self.allocExpr(.{ .float_lit = .{ .val = f, .raw = text } });
        }
        if (has_dot) {
            if (self.opts.dialect == .mysql or self.opts.dialect == .postgres) {
                return self.allocExpr(.{ .decimal_lit = text });
            }
            const f = std.fmt.parseFloat(f64, text) catch return error.InvalidNumber;
            return self.allocExpr(.{ .float_lit = .{ .val = f, .raw = text } });
        }
        if (std.fmt.parseInt(i64, text, 10)) |iv| {
            return self.allocExpr(.{ .int_lit = iv });
        } else |_| {}
        if (std.fmt.parseInt(u64, text, 10)) |uv| {
            return self.allocExpr(.{ .uint_lit = uv });
        } else |_| {}
        return self.allocExpr(.{ .decimal_lit = text });
    }

    fn parseCaseExpr(self: *Parser) ParseError!*const ast.Expr {
        try self.expectKw("CASE");
        var operand: ?*const ast.Expr = null;
        if (!self.peek().isKeyword("WHEN")) {
            operand = try self.parseExpr();
        }
        var whens: std.ArrayList(ast.CaseWhen) = .empty;
        while (self.matchKw("WHEN")) {
            const cond = try self.parseExpr();
            try self.expectKw("THEN");
            const res = try self.parseExpr();
            try whens.append(self.alloc, .{ .cond = cond, .result = res });
        }
        var else_e: ?*const ast.Expr = null;
        if (self.matchKw("ELSE")) {
            else_e = try self.parseExpr();
        }
        try self.expectKw("END");
        return self.allocExpr(.{ .case_expr = .{
            .operand = operand,
            .whens = try whens.toOwnedSlice(self.alloc),
            .else_expr = else_e,
        } });
    }

    fn parseMatchAgainst(self: *Parser) ParseError!*const ast.Expr {
        try self.expectKw("MATCH");
        _ = try self.expectKind(.lparen);
        var cols: std.ArrayList(*const ast.Expr) = .empty;
        while (true) {
            try cols.append(self.alloc, try self.parseExpr());
            if (!self.matchKind(.comma)) break;
        }
        _ = try self.expectKind(.rparen);
        try self.expectKw("AGAINST");
        _ = try self.expectKind(.lparen);
        const q_expr = try self.parseBitOr();
        var mode: ast.FulltextMode = .natural_language;
        if (self.matchKw("IN")) {
            if (self.matchKw("BOOLEAN")) {
                try self.expectKw("MODE");
                mode = .boolean;
            } else if (self.matchKw("NATURAL")) {
                try self.expectKw("LANGUAGE");
                try self.expectKw("MODE");
                mode = .natural_language;
            } else return error.SyntaxError;
        }
        _ = try self.expectKind(.rparen);
        return self.allocExpr(.{ .match_against = .{
            .columns = try cols.toOwnedSlice(self.alloc),
            .query = q_expr,
            .mode = mode,
        } });
    }

    fn parseTrimExpr(self: *Parser) ParseError!*const ast.Expr {
        try self.expectKw("TRIM");
        _ = try self.expectKind(.lparen);
        var fn_name: []const u8 = "TRIM";
        if (self.matchKw("LEADING")) {
            fn_name = "LTRIM";
        } else if (self.matchKw("TRAILING")) {
            fn_name = "RTRIM";
        } else {
            _ = self.matchKw("BOTH");
        }
        if (self.matchKw("FROM")) {
            const s = try self.parseExpr();
            _ = try self.expectKind(.rparen);
            return self.allocExpr(.{ .func_call = .{ .name = fn_name, .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{s}) } });
        }
        const first = try self.parseExpr();
        if (self.matchKw("FROM")) {
            const target = try self.parseExpr();
            _ = try self.expectKind(.rparen);
            return self.allocExpr(.{ .func_call = .{ .name = fn_name, .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ target, first }) } });
        }
        if (self.matchKind(.comma)) {
            const chars = try self.parseExpr();
            _ = try self.expectKind(.rparen);
            return self.allocExpr(.{ .func_call = .{ .name = fn_name, .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ first, chars }) } });
        }
        _ = try self.expectKind(.rparen);
        return self.allocExpr(.{ .func_call = .{ .name = fn_name, .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{first}) } });
    }

    fn parseOverlayExpr(self: *Parser) ParseError!*const ast.Expr {
        _ = self.advance(); // OVERLAY
        _ = try self.expectKind(.lparen);
        const s = try self.parseExpr();
        try self.expectKw("PLACING");
        const rep = try self.parseExpr();
        try self.expectKw("FROM");
        const start_e = try self.parseExpr();
        if (self.matchKw("FOR")) {
            const count_e = try self.parseExpr();
            _ = try self.expectKind(.rparen);
            return self.allocExpr(.{ .func_call = .{ .name = "OVERLAY", .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ s, rep, start_e, count_e }) } });
        }
        _ = try self.expectKind(.rparen);
        return self.allocExpr(.{ .func_call = .{ .name = "OVERLAY", .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ s, rep, start_e }) } });
    }

    fn parseSubstringExpr(self: *Parser) ParseError!*const ast.Expr {
        _ = self.advance(); // SUBSTRING or MID
        _ = try self.expectKind(.lparen);
        const s = try self.parseExpr();
        if (self.matchKw("FROM")) {
            const pos_e = try self.parseExpr();
            if (self.matchKw("FOR")) {
                const len_e = try self.parseExpr();
                _ = try self.expectKind(.rparen);
                return self.allocExpr(.{ .func_call = .{ .name = "SUBSTRING", .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ s, pos_e, len_e }) } });
            }
            _ = try self.expectKind(.rparen);
            return self.allocExpr(.{ .func_call = .{ .name = "SUBSTRING", .args = try self.alloc.dupe(*const ast.Expr, &[_]*const ast.Expr{ s, pos_e }) } });
        }
        var args: std.ArrayList(*const ast.Expr) = .empty;
        try args.append(self.alloc, s);
        while (self.matchKind(.comma)) {
            try args.append(self.alloc, try self.parseExpr());
        }
        _ = try self.expectKind(.rparen);
        return self.allocExpr(.{ .func_call = .{ .name = "SUBSTRING", .args = try args.toOwnedSlice(self.alloc) } });
    }

    fn parseFuncCall(self: *Parser) ParseError!*const ast.Expr {
        const name = self.advance().text;
        _ = try self.expectKind(.lparen);

        var star = false;
        var distinct = false;
        var args: std.ArrayList(*const ast.Expr) = .empty;
        var order_by: []const ast.OrderByItem = &.{};
        var separator: ?[]const u8 = null;

        if (self.peek().kind != .rparen) {
            if (self.matchKind(.star)) {
                star = true;
            } else {
                distinct = self.matchKw("DISTINCT");
                if (distinct and self.peek().kind == .star) return error.SyntaxError;
                while (true) {
                    try args.append(self.alloc, try self.parseExpr());
                    if (!self.matchKind(.comma)) break;
                }
                if (self.matchKw("ORDER")) {
                    try self.expectKw("BY");
                    order_by = try self.parseOrderByList();
                }
                if (self.matchKw("SEPARATOR")) {
                    const sep_tok = try self.expectKind(.string);
                    separator = sep_tok.text;
                }
                if (self.matchKw("USING")) {
                    _ = try self.parseIdent(); // CONVERT(x USING utf8mb4) / CHAR(... USING utf8mb4)
                }
            }
        }
        _ = try self.expectKind(.rparen);
        if (std.ascii.eqlIgnoreCase(name, "COUNT") and !star and args.items.len == 0) return error.SyntaxError;

        var filter: ?*const ast.Expr = null;
        if (self.matchKw("FILTER")) {
            _ = try self.expectKind(.lparen);
            try self.expectKw("WHERE");
            filter = try self.parseExpr();
            _ = try self.expectKind(.rparen);
        }

        var over: ?ast.WindowSpec = null;
        if (self.matchKw("OVER")) {
            if (self.peek().kind == .lparen) {
                over = try self.parseWindowSpec();
            } else {
                over = .{ .ref_name = try self.parseIdent() };
            }
        }

        return self.allocExpr(.{ .func_call = .{
            .name = name,
            .args = try args.toOwnedSlice(self.alloc),
            .star = star,
            .distinct = distinct,
            .order_by = order_by,
            .separator = separator,
            .filter = filter,
            .over = over,
        } });
    }

    // ========================================================================
    // Type Specifications
    // ========================================================================

    fn parseTypeSpec(self: *Parser) ParseError!ast.TypeSpec {
        const start_pos = self.peek().pos;
        const first = try self.parseIdent();
        var spec = ast.TypeSpec{};

        // Handle multi-word types: DOUBLE PRECISION, CHARACTER VARYING, UNSIGNED INTEGER, TIME/TIMESTAMP WITH[OUT] TIME ZONE
        var upper_buf: [64]u8 = undefined;
        const ulen = @min(first.len, upper_buf.len);
        for (first[0..ulen], 0..) |ch, i| upper_buf[i] = std.ascii.toUpper(ch);
        const u = upper_buf[0..ulen];

        if (std.mem.eql(u8, u, "UNSIGNED")) {
            spec.is_unsigned = true;
            spec.col_type = .unsigned;
            spec.logical_type = .uint64;
            if (self.peek().isKeyword("INTEGER") or self.peek().isKeyword("INT") or self.peek().isKeyword("BIGINT")) {
                _ = self.advance();
            }
        } else if (std.mem.eql(u8, u, "SIGNED")) {
            spec.col_type = .integer;
            spec.logical_type = .int64;
            _ = self.matchKw("INTEGER") or self.matchKw("INT");
        } else if (std.mem.eql(u8, u, "BOOL") or std.mem.eql(u8, u, "BOOLEAN")) {
            spec.col_type = .integer;
            spec.logical_type = .boolean;
            spec.int_bits = 8;
        } else if (std.mem.eql(u8, u, "TINYINT")) {
            spec.col_type = .integer;
            spec.logical_type = .int8;
            spec.int_bits = 8;
        } else if (std.mem.eql(u8, u, "SMALLINT") or std.mem.eql(u8, u, "INT2") or std.mem.eql(u8, u, "SMALLSERIAL") or std.mem.eql(u8, u, "SERIAL2")) {
            spec.col_type = .integer;
            spec.logical_type = .int16;
            spec.int_bits = 16;
        } else if (std.mem.eql(u8, u, "MEDIUMINT")) {
            spec.col_type = .integer;
            spec.logical_type = .int24;
            spec.int_bits = 24;
        } else if (std.mem.eql(u8, u, "INT") or std.mem.eql(u8, u, "INTEGER") or std.mem.eql(u8, u, "INT4") or std.mem.eql(u8, u, "SERIAL") or std.mem.eql(u8, u, "SERIAL4")) {
            spec.col_type = .integer;
            if (self.opts.dialect == .postgres or self.opts.dialect == .mysql) {
                spec.logical_type = .int32;
                if (self.opts.dialect == .postgres or std.mem.eql(u8, u, "INT4")) spec.int_bits = 32;
            } else {
                spec.logical_type = .int64;
            }
        } else if (std.mem.eql(u8, u, "BIGINT") or std.mem.eql(u8, u, "INT8") or std.mem.eql(u8, u, "BIGSERIAL") or std.mem.eql(u8, u, "SERIAL8")) {
            spec.col_type = .integer;
            spec.logical_type = .int64;
            spec.int_bits = 64;
        } else if (std.mem.eql(u8, u, "FLOAT") or std.mem.eql(u8, u, "FLOAT4")) {
            spec.col_type = .real;
            spec.logical_type = if (self.opts.dialect == .native) .float64 else .float32;
        } else if (std.mem.eql(u8, u, "REAL") or std.mem.eql(u8, u, "DOUBLE") or std.mem.eql(u8, u, "FLOAT8")) {
            _ = self.matchKw("PRECISION");
            spec.col_type = .real;
            spec.logical_type = .float64;
        } else if (std.mem.eql(u8, u, "DECIMAL") or std.mem.eql(u8, u, "NUMERIC") or std.mem.eql(u8, u, "DEC")) {
            spec.col_type = .decimal;
            spec.logical_type = .decimal;
        } else if (std.mem.eql(u8, u, "VARCHAR") or std.mem.eql(u8, u, "NVARCHAR") or std.mem.eql(u8, u, "CHAR") or std.mem.eql(u8, u, "CHARACTER")) {
            _ = self.matchKw("VARYING");
            spec.col_type = .text;
            spec.logical_type = .varchar;
        } else if (std.mem.eql(u8, u, "TEXT") or std.mem.eql(u8, u, "TINYTEXT") or std.mem.eql(u8, u, "MEDIUMTEXT") or std.mem.eql(u8, u, "LONGTEXT") or std.mem.eql(u8, u, "CLOB")) {
            spec.col_type = .text;
            spec.logical_type = .text;
        } else if (std.mem.eql(u8, u, "VARBINARY")) {
            spec.col_type = .blob;
            spec.logical_type = .varbinary;
            spec.is_binary = true;
        } else if (std.mem.eql(u8, u, "BINARY")) {
            spec.col_type = .blob;
            spec.logical_type = .binary;
            spec.is_binary = true;
            spec.is_fixed_binary = true;
        } else if (std.mem.eql(u8, u, "BLOB") or std.mem.eql(u8, u, "TINYBLOB") or std.mem.eql(u8, u, "MEDIUMBLOB") or std.mem.eql(u8, u, "LONGBLOB") or std.mem.eql(u8, u, "BYTEA")) {
            spec.col_type = .blob;
            spec.logical_type = .blob;
            spec.is_binary = true;
        } else if (std.mem.eql(u8, u, "JSON")) {
            spec.col_type = .json;
            spec.logical_type = .json;
        } else if (std.mem.eql(u8, u, "JSONB")) {
            spec.col_type = .json;
            spec.logical_type = .jsonb;
        } else if (std.mem.eql(u8, u, "UUID")) {
            spec.col_type = .blob;
            spec.logical_type = .uuid;
            spec.max_len = 16;
        } else if (std.mem.eql(u8, u, "DATE")) {
            spec.col_type = .text;
            spec.logical_type = .date;
        } else if (std.mem.eql(u8, u, "TIME")) {
            spec.col_type = .text;
            spec.logical_type = .time;
        } else if (std.mem.eql(u8, u, "TIMETZ")) {
            spec.col_type = .text;
            spec.logical_type = .timetz;
        } else if (std.mem.eql(u8, u, "DATETIME") or std.mem.eql(u8, u, "TIMESTAMP")) {
            spec.col_type = .text;
            spec.logical_type = .timestamp;
        } else if (std.mem.eql(u8, u, "TIMESTAMPTZ")) {
            spec.col_type = .text;
            spec.logical_type = .timestamptz;
        } else if (std.mem.eql(u8, u, "INTERVAL")) {
            spec.col_type = .text;
            spec.logical_type = .interval;
        } else if (std.mem.eql(u8, u, "OID")) {
            spec.col_type = .integer;
            spec.logical_type = .oid;
        } else if (std.mem.eql(u8, u, "NAME")) {
            spec.col_type = .text;
            spec.logical_type = .name_type;
            spec.max_len = 63;
        } else if (std.mem.eql(u8, u, "REGCLASS")) {
            spec.col_type = .integer;
            spec.logical_type = .regclass;
        } else if (std.mem.eql(u8, u, "REGTYPE")) {
            spec.col_type = .integer;
            spec.logical_type = .regtype;
        } else if (std.mem.eql(u8, u, "REGNAMESPACE")) {
            spec.col_type = .integer;
            spec.logical_type = .regnamespace;
        } else if (std.mem.eql(u8, u, "ENUM")) {
            spec.col_type = .text;
            spec.logical_type = .enum_type;
        } else {
            spec.col_type = .unknown;
            spec.logical_type = .unknown;
        }

        // Optional parenthesized parameters: (n) or (p, s) or ENUM('a','b')
        if (self.matchKind(.lparen)) {
            if (spec.logical_type == .enum_type) {
                while (self.peek().kind != .rparen and self.peek().kind != .eof) {
                    _ = self.advance();
                }
                _ = try self.expectKind(.rparen);
            } else {
                const n1_tok = try self.expectKind(.number);
                const n1 = std.fmt.parseInt(usize, n1_tok.text, 10) catch return error.InvalidType;
                if (spec.col_type == .decimal) {
                    if (n1 == 0 or n1 > 65) return error.InvalidType;
                    spec.precision = @intCast(n1);
                    if (self.matchKind(.comma)) {
                        const n2_tok = try self.expectKind(.number);
                        const n2 = std.fmt.parseInt(usize, n2_tok.text, 10) catch return error.InvalidType;
                        if (n2 > 30 or n2 > n1) return error.InvalidType;
                        spec.scale = @intCast(n2);
                    } else {
                        spec.scale = 0;
                    }
                } else if (spec.logical_type == .varchar or spec.logical_type == .varbinary or spec.logical_type == .binary) {
                    if (n1 == 0) return error.InvalidType;
                    spec.max_len = n1;
                } else if (spec.logical_type == .timestamp or spec.logical_type == .timestamptz or spec.logical_type == .time or spec.logical_type == .timetz) {
                    if (n1 > 6) return error.InvalidType;
                    spec.fsp = @intCast(n1);
                }
                _ = try self.expectKind(.rparen);
            }
        }

        // Post-modifiers: UNSIGNED, SIGNED, ZEROFILL, WITH/WITHOUT TIME ZONE
        if (self.matchKw("UNSIGNED")) {
            spec.is_unsigned = true;
            spec.col_type = .unsigned;
            spec.logical_type = switch (spec.int_bits orelse 64) {
                8 => .uint8,
                16 => .uint16,
                24 => .uint24,
                32 => .uint32,
                else => .uint64,
            };
        } else {
            _ = self.matchKw("SIGNED");
        }
        _ = self.matchKw("ZEROFILL");
        if (self.matchKw("WITH")) {
            try self.expectKw("TIME");
            try self.expectKw("ZONE");
            if (spec.logical_type == .timestamp) spec.logical_type = .timestamptz;
            if (spec.logical_type == .time) spec.logical_type = .timetz;
        } else if (self.matchKw("WITHOUT")) {
            try self.expectKw("TIME");
            try self.expectKw("ZONE");
        }

        spec.declared_sql = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n");
        return spec;
    }

    // ========================================================================
    // DDL Parsing (CREATE / DROP / ALTER / RENAME)
    // ========================================================================

    fn parseCreate(self: *Parser) ParseError!ast.Statement {
        const start_pos = self.peek().pos;
        try self.expectKw("CREATE");
        var or_replace = false;
        if (self.matchKw("OR")) {
            try self.expectKw("REPLACE");
            or_replace = true;
        }
        const temporary = self.matchKw("TEMPORARY") or self.matchKw("TEMP");
        const unique = self.matchKw("UNIQUE");
        const fulltext = self.matchKw("FULLTEXT");

        if (self.matchKw("TABLE")) {
            return .{ .create_table = try self.parseCreateTable(temporary) };
        }
        if (self.matchKw("INDEX")) {
            return .{ .create_index = try self.parseCreateIndex(unique, fulltext) };
        }
        if (self.matchKw("VIEW")) {
            return .{ .create_view = try self.parseCreateView(or_replace) };
        }
        if (self.matchKw("TRIGGER")) {
            return .{ .create_trigger = try self.parseCreateTrigger() };
        }
        if (self.matchKw("DATABASE") or self.matchKw("SCHEMA")) {
            var ine = false;
            if (self.matchKw("IF")) {
                try self.expectKw("NOT");
                try self.expectKw("EXISTS");
                ine = true;
            }
            const name = try self.parseIdent();
            return .{ .create_database = .{ .name = name, .if_not_exists = ine } };
        }
        if (self.matchKw("USER")) {
            while (self.peek().kind != .eof and self.peek().kind != .semicolon) _ = self.advance();
            return .{ .raw_admin = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n;") };
        }
        return error.SyntaxError;
    }

    fn parseCreateTable(self: *Parser, temporary: bool) ParseError!ast.CreateTableStmt {
        var ine = false;
        if (self.matchKw("IF")) {
            try self.expectKw("NOT");
            try self.expectKw("EXISTS");
            ine = true;
        }
        const qn = try self.parseQualifiedName();

        // CREATE TABLE t LIKE src
        if (self.matchKw("LIKE")) {
            const src = try self.parseQualifiedName();
            return .{
                .schema = qn.schema,
                .name = qn.name,
                .if_not_exists = ine,
                .temporary = temporary,
                .like_schema = src.schema,
                .like_table = src.name,
            };
        }

        // CREATE TABLE t AS SELECT ...
        if (self.matchKw("AS")) {
            const q = try self.alloc.create(ast.QueryStmt);
            q.* = try self.parseQuery();
            return .{
                .schema = qn.schema,
                .name = qn.name,
                .if_not_exists = ine,
                .temporary = temporary,
                .as_query = q,
            };
        }

        _ = try self.expectKind(.lparen);
        // CREATE TABLE t (LIKE src)
        if (self.matchKw("LIKE")) {
            const src = try self.parseQualifiedName();
            _ = try self.expectKind(.rparen);
            return .{
                .schema = qn.schema,
                .name = qn.name,
                .if_not_exists = ine,
                .temporary = temporary,
                .like_schema = src.schema,
                .like_table = src.name,
            };
        }

        var cols: std.ArrayList(ast.ColumnDef) = .empty;
        var constraints: std.ArrayList(ast.TableConstraint) = .empty;

        while (self.peek().kind != .rparen and self.peek().kind != .eof) {
            if (self.isTableConstraintStart()) {
                try constraints.append(self.alloc, try self.parseTableConstraint());
            } else {
                try cols.append(self.alloc, try self.parseColumnDef());
            }
            if (!self.matchKind(.comma)) break;
        }
        _ = try self.expectKind(.rparen);

        // Table options: ENGINE=..., DEFAULT CHARSET=..., COLLATE=..., ON COMMIT ...
        var def_coll: ?Collation = null;
        var on_commit: ast.OnCommitAction = .preserve_rows;
        while (true) {
            if (self.matchKw("ENGINE")) {
                _ = self.matchKind(.eq);
                _ = try self.parseIdent();
            } else if (self.matchKw("DEFAULT")) {
                if (self.matchKw("CHARSET")) {
                    _ = self.matchKind(.eq);
                    _ = try self.parseIdent();
                } else if (self.matchKw("CHARACTER")) {
                    try self.expectKw("SET");
                    _ = self.matchKind(.eq);
                    _ = try self.parseIdent();
                } else if (self.matchKw("COLLATE")) {
                    _ = self.matchKind(.eq);
                    const cn = try self.parseIdent();
                    def_coll = Collation.parse(cn) catch return error.InvalidCollation;
                } else break;
            } else if (self.matchKw("CHARSET")) {
                _ = self.matchKind(.eq);
                _ = try self.parseIdent();
            } else if (self.matchKw("CHARACTER")) {
                try self.expectKw("SET");
                _ = self.matchKind(.eq);
                _ = try self.parseIdent();
            } else if (self.matchKw("COLLATE")) {
                _ = self.matchKind(.eq);
                const cn = try self.parseIdent();
                def_coll = Collation.parse(cn) catch return error.InvalidCollation;
            } else if (self.matchKw("AUTO_INCREMENT")) {
                _ = self.matchKind(.eq);
                _ = try self.expectKind(.number);
            } else if (self.matchKw("ON")) {
                try self.expectKw("COMMIT");
                if (self.matchKw("PRESERVE")) {
                    try self.expectKw("ROWS");
                    on_commit = .preserve_rows;
                } else if (self.matchKw("DELETE")) {
                    try self.expectKw("ROWS");
                    on_commit = .delete_rows;
                } else if (self.matchKw("DROP")) {
                    on_commit = .drop;
                } else return error.SyntaxError;
            } else break;
        }

        return .{
            .schema = qn.schema,
            .name = qn.name,
            .if_not_exists = ine,
            .temporary = temporary,
            .columns = try cols.toOwnedSlice(self.alloc),
            .constraints = try constraints.toOwnedSlice(self.alloc),
            .default_collation = def_coll,
            .on_commit = on_commit,
        };
    }

    fn isTableConstraintStart(self: *const Parser) bool {
        const t = self.peek();
        return t.isKeyword("CONSTRAINT") or t.isKeyword("PRIMARY") or t.isKeyword("UNIQUE") or
            t.isKeyword("CHECK") or t.isKeyword("FOREIGN") or t.isKeyword("INDEX") or
            t.isKeyword("KEY") or t.isKeyword("FULLTEXT");
    }

    fn parseColumnDef(self: *Parser) ParseError!ast.ColumnDef {
        const name = try self.parseIdent();
        // Check if SERIAL/BIGSERIAL/SMALLSERIAL -> autoinc
        const is_serial = self.peek().isKeyword("SERIAL") or self.peek().isKeyword("BIGSERIAL") or
            self.peek().isKeyword("SMALLSERIAL") or self.peek().isKeyword("SERIAL2") or
            self.peek().isKeyword("SERIAL4") or self.peek().isKeyword("SERIAL8");
        var enum_vals: std.ArrayList([]const u8) = .empty;
        if (self.peek().isKeyword("ENUM") and self.peekAt(1).kind == .lparen) {
            // Capture enum strings before parseTypeSpec skips them
            var scan = self.pos + 2;
            while (scan < self.tokens.len and self.tokens[scan].kind != .rparen) : (scan += 1) {
                if (self.tokens[scan].kind == .string) {
                    try enum_vals.append(self.alloc, self.tokens[scan].text);
                }
            }
        }

        const ts = try self.parseTypeSpec();
        var col = ast.ColumnDef{
            .name = name,
            .type_spec = ts,
            .autoincrement = is_serial,
            .enum_values = try enum_vals.toOwnedSlice(self.alloc),
        };

        while (self.peek().kind != .comma and self.peek().kind != .rparen and self.peek().kind != .eof) {
            if (self.matchKw("CONSTRAINT")) {
                _ = try self.parseIdent();
                continue;
            }
            if (self.matchKw("PRIMARY")) {
                try self.expectKw("KEY");
                _ = self.matchKw("ASC") or self.matchKw("DESC");
                col.primary_key = true;
                col.not_null = true;
                if (self.matchKw("AUTOINCREMENT") or self.matchKw("AUTO_INCREMENT")) {
                    col.autoincrement = true;
                }
            } else if (self.matchKw("AUTOINCREMENT") or self.matchKw("AUTO_INCREMENT")) {
                col.autoincrement = true;
            } else if (self.matchKw("NOT")) {
                try self.expectKw("NULL");
                col.not_null = true;
                if (self.matchKw("ON")) {
                    try self.expectKw("CONFLICT");
                    return error.SyntaxError;
                }
            } else if (self.matchKw("NULL")) {
                // nullable
            } else if (self.matchKw("UNIQUE")) {
                _ = self.matchKw("KEY");
                col.unique = true;
                if (self.matchKw("ON")) {
                    try self.expectKw("CONFLICT");
                    return error.SyntaxError;
                }
            } else if (self.matchKw("DEFAULT")) {
                const start_pos = self.peek().pos;
                const de = try self.parseUnary();
                col.default_expr = de;
                col.default_sql = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n");
            } else if (self.matchKw("CHECK")) {
                _ = try self.expectKind(.lparen);
                const start_pos = self.peek().pos;
                const ce = try self.parseExpr();
                col.check_expr = ce;
                col.check_sql = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n");
                _ = try self.expectKind(.rparen);
            } else if (self.matchKw("COLLATE")) {
                const cn = try self.parseIdent();
                col.collation = Collation.parse(cn) catch return error.InvalidCollation;
            } else if (self.matchKw("BINARY")) {
                col.collation = .binary;
            } else if (self.matchKw("CHARACTER")) {
                try self.expectKw("SET");
                _ = try self.parseIdent();
            } else if (self.matchKw("REFERENCES")) {
                col.fk = try self.parseForeignKeyTail(null, try self.alloc.dupe([]const u8, &[_][]const u8{name}));
            } else if (self.matchKw("FIRST")) {
                col.pos_first = true;
            } else if (self.matchKw("AFTER")) {
                col.pos_after = try self.parseIdent();
            } else break;
        }
        return col;
    }

    fn parseTableConstraint(self: *Parser) ParseError!ast.TableConstraint {
        var cname: ?[]const u8 = null;
        if (self.matchKw("CONSTRAINT")) {
            cname = try self.parseIdent();
        }
        if (self.matchKw("PRIMARY")) {
            try self.expectKw("KEY");
            const cols = try self.parseIdentListParens();
            return .{ .primary_key = .{ .name = cname, .columns = cols } };
        }
        if (self.matchKw("UNIQUE")) {
            _ = self.matchKw("INDEX") or self.matchKw("KEY");
            if (self.peek().kind != .lparen) cname = try self.parseIdent();
            const cols = try self.parseIndexColListParens();
            return .{ .unique = .{ .name = cname, .columns = cols } };
        }
        if (self.matchKw("CHECK")) {
            _ = try self.expectKind(.lparen);
            const start_pos = self.peek().pos;
            const ce = try self.parseExpr();
            const csql = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n");
            _ = try self.expectKind(.rparen);
            return .{ .check = .{ .name = cname, .expr = ce, .sql_text = csql } };
        }
        if (self.matchKw("FOREIGN")) {
            try self.expectKw("KEY");
            if (self.peek().kind != .lparen) {
                cname = try self.parseIdent();
            }
            const cols = try self.parseIdentListParens();
            try self.expectKw("REFERENCES");
            return .{ .foreign_key = try self.parseForeignKeyTail(cname, cols) };
        }
        const ft = self.matchKw("FULLTEXT");
        if (self.matchKw("INDEX") or self.matchKw("KEY") or ft) {
            if (self.peek().kind != .lparen) cname = try self.parseIdent();
            const cols = try self.parseIndexColListParens();
            const opts = try self.parseWithOptions();
            return .{ .index = .{ .name = cname, .columns = cols, .fulltext = ft, .with_options = opts } };
        }
        return error.SyntaxError;
    }

    fn parseForeignKeyTail(self: *Parser, name: ?[]const u8, cols: []const []const u8) ParseError!ast.ForeignKeyDef {
        const ref = try self.parseQualifiedName();
        var ref_cols: []const []const u8 = &.{};
        if (self.peek().kind == .lparen) {
            ref_cols = try self.parseIdentListParens();
        }
        var fk = ast.ForeignKeyDef{
            .name = name,
            .columns = cols,
            .ref_schema = ref.schema,
            .ref_table = ref.name,
            .ref_columns = ref_cols,
        };
        while (true) {
            if (self.matchKw("ON")) {
                if (self.matchKw("DELETE")) {
                    fk.on_delete = try self.parseFkAction();
                } else if (self.matchKw("UPDATE")) {
                    fk.on_update = try self.parseFkAction();
                } else return error.SyntaxError;
            } else if (self.matchKw("MATCH")) {
                _ = try self.parseIdent(); // SIMPLE
            } else if (self.matchKw("NOT")) {
                try self.expectKw("DEFERRABLE");
                fk.deferrable = false;
            } else if (self.matchKw("DEFERRABLE")) {
                fk.deferrable = true;
            } else if (self.matchKw("INITIALLY")) {
                if (self.matchKw("DEFERRED")) {
                    fk.initially_deferred = true;
                } else if (self.matchKw("IMMEDIATE")) {
                    fk.initially_deferred = false;
                } else return error.SyntaxError;
            } else break;
        }
        return fk;
    }

    fn parseFkAction(self: *Parser) ParseError!ast.FkAction {
        if (self.matchKw("CASCADE")) return .cascade;
        if (self.matchKw("RESTRICT")) return .restrict;
        if (self.matchKw("NO")) {
            try self.expectKw("ACTION");
            return .no_action;
        }
        if (self.matchKw("SET")) {
            if (self.matchKw("NULL")) return .set_null;
            if (self.matchKw("DEFAULT")) return .set_default;
        }
        return error.SyntaxError;
    }

    fn parseIdentListParens(self: *Parser) ParseError![]const []const u8 {
        _ = try self.expectKind(.lparen);
        var cols: std.ArrayList([]const u8) = .empty;
        while (true) {
            try cols.append(self.alloc, try self.parseIdent());
            if (!self.matchKind(.comma)) break;
        }
        _ = try self.expectKind(.rparen);
        return try cols.toOwnedSlice(self.alloc);
    }

    fn parseIndexColListParens(self: *Parser) ParseError![]const ast.IndexColSpec {
        _ = try self.expectKind(.lparen);
        var cols: std.ArrayList(ast.IndexColSpec) = .empty;
        while (true) {
            const cname = try self.parseIdent();
            var prefix_len: ?usize = null;
            if (self.matchKind(.lparen)) {
                const nt = try self.expectKind(.number);
                prefix_len = std.fmt.parseInt(usize, nt.text, 10) catch return error.InvalidNumber;
                _ = try self.expectKind(.rparen);
            }
            var desc = false;
            if (self.matchKw("DESC")) {
                desc = true;
            } else {
                _ = self.matchKw("ASC");
            }
            try cols.append(self.alloc, .{ .name = cname, .prefix_len = prefix_len, .desc = desc });
            if (!self.matchKind(.comma)) break;
        }
        _ = try self.expectKind(.rparen);
        return try cols.toOwnedSlice(self.alloc);
    }

    fn parseWithOptions(self: *Parser) ParseError![]const ast.KeyValueOption {
        if (!self.matchKw("WITH")) return &.{};
        _ = try self.expectKind(.lparen);
        var opts: std.ArrayList(ast.KeyValueOption) = .empty;
        while (self.peek().kind != .rparen and self.peek().kind != .eof) {
            const k = try self.parseIdent();
            _ = try self.expectKind(.eq);
            const v_tok = self.advance();
            try opts.append(self.alloc, .{ .key = k, .value = v_tok.text });
            if (!self.matchKind(.comma)) break;
        }
        _ = try self.expectKind(.rparen);
        return try opts.toOwnedSlice(self.alloc);
    }

    fn parseKillTransactionsAfter(self: *Parser) ParseError!?[]const u8 {
        if (!self.matchKw("KILL")) return null;
        try self.expectKw("TRANSACTIONS");
        try self.expectKw("AFTER");
        const dur = try self.expectKind(.string);
        return dur.text;
    }

    fn parseCreateIndex(self: *Parser, unique: bool, fulltext: bool) ParseError!ast.CreateIndexStmt {
        var ine = false;
        if (self.matchKw("IF")) {
            try self.expectKw("NOT");
            try self.expectKw("EXISTS");
            ine = true;
        }
        const qn = try self.parseQualifiedName();
        try self.expectKw("ON");
        const tbl = try self.parseQualifiedName();
        const cols = try self.parseIndexColListParens();
        const opts = try self.parseWithOptions();
        const kill_after = try self.parseKillTransactionsAfter();
        return .{
            .schema = qn.schema,
            .name = qn.name,
            .table_schema = tbl.schema,
            .table_name = tbl.name,
            .unique = unique,
            .fulltext = fulltext,
            .if_not_exists = ine,
            .columns = cols,
            .with_options = opts,
            .kill_tx_after = kill_after,
        };
    }

    fn parseCreateView(self: *Parser, or_replace: bool) ParseError!ast.CreateViewStmt {
        var ine = false;
        if (self.matchKw("IF")) {
            try self.expectKw("NOT");
            try self.expectKw("EXISTS");
            ine = true;
        }
        const qn = try self.parseQualifiedName();
        var cols: []const []const u8 = &.{};
        if (self.peek().kind == .lparen) {
            cols = try self.parseIdentListParens();
        }
        try self.expectKw("AS");
        const q_start = self.peek().pos;
        const q = try self.alloc.create(ast.QueryStmt);
        q.* = try self.parseQuery();
        const q_sql = std.mem.trim(u8, self.raw_sql[q_start..self.peek().pos], " \t\r\n;");
        return .{
            .schema = qn.schema,
            .name = qn.name,
            .if_not_exists = ine,
            .or_replace = or_replace,
            .columns = cols,
            .query = q,
            .query_sql = q_sql,
        };
    }

    fn parseCreateTrigger(self: *Parser) ParseError!ast.CreateTriggerStmt {
        var ine = false;
        if (self.matchKw("IF")) {
            try self.expectKw("NOT");
            try self.expectKw("EXISTS");
            ine = true;
        }
        const qn = try self.parseQualifiedName();
        var timing: ast.TriggerTiming = .before;
        if (self.matchKw("BEFORE")) {
            timing = .before;
        } else if (self.matchKw("AFTER")) {
            timing = .after;
        } else if (self.matchKw("INSTEAD")) {
            try self.expectKw("OF");
            timing = .instead_of;
        }
        const event: ast.TriggerEvent = if (self.matchKw("INSERT")) .insert else if (self.matchKw("UPDATE")) .update else if (self.matchKw("DELETE")) .delete else return error.SyntaxError;
        try self.expectKw("ON");
        const tbl = try self.parseQualifiedName();
        if (self.matchKw("FOR")) {
            try self.expectKw("EACH");
            try self.expectKw("ROW");
        }
        var when_expr: ?*const ast.Expr = null;
        var when_sql: ?[]const u8 = null;
        if (self.matchKw("WHEN")) {
            const ws = self.peek().pos;
            when_expr = try self.parseExpr();
            when_sql = std.mem.trim(u8, self.raw_sql[ws..self.peek().pos], " \t\r\n");
        }
        try self.expectKw("BEGIN");
        const body_start = self.peek().pos;
        var depth: usize = 1;
        var body_end = body_start;
        while (self.peek().kind != .eof) {
            if (self.peek().isKeyword("BEGIN")) {
                depth += 1;
                _ = self.advance();
            } else if (self.peek().isKeyword("END")) {
                depth -= 1;
                if (depth == 0) {
                    body_end = self.peek().pos;
                    _ = self.advance();
                    break;
                }
                _ = self.advance();
            } else {
                _ = self.advance();
            }
        }
        return .{
            .schema = qn.schema,
            .name = qn.name,
            .if_not_exists = ine,
            .timing = timing,
            .event = event,
            .table_schema = tbl.schema,
            .table_name = tbl.name,
            .when_expr = when_expr,
            .when_sql = when_sql,
            .body_sql = std.mem.trim(u8, self.raw_sql[body_start..body_end], " \t\r\n"),
        };
    }

    fn parseDrop(self: *Parser) ParseError!ast.Statement {
        const start_pos = self.peek().pos;
        try self.expectKw("DROP");
        const temp = self.matchKw("TEMPORARY") or self.matchKw("TEMP");
        if (self.matchKw("TABLE")) {
            const ie = self.matchIfExists();
            const qn = try self.parseQualifiedName();
            const cascade = self.matchKw("CASCADE");
            _ = self.matchKw("RESTRICT");
            return .{ .drop_table = .{ .schema = qn.schema, .name = qn.name, .if_exists = ie, .temporary = temp, .cascade = cascade } };
        }
        if (self.matchKw("INDEX")) {
            const ie = self.matchIfExists();
            const qn = try self.parseQualifiedName();
            var tname: ?[]const u8 = null;
            if (self.matchKw("ON")) tname = try self.parseIdent();
            const kill = try self.parseKillTransactionsAfter();
            return .{ .drop_index = .{ .schema = qn.schema, .name = qn.name, .table_name = tname, .if_exists = ie, .kill_tx_after = kill } };
        }
        if (self.matchKw("VIEW")) {
            const ie = self.matchIfExists();
            const qn = try self.parseQualifiedName();
            return .{ .drop_view = .{ .schema = qn.schema, .name = qn.name, .if_exists = ie } };
        }
        if (self.matchKw("TRIGGER")) {
            const ie = self.matchIfExists();
            const qn = try self.parseQualifiedName();
            return .{ .drop_trigger = .{ .schema = qn.schema, .name = qn.name, .if_exists = ie } };
        }
        if (self.matchKw("DATABASE") or self.matchKw("SCHEMA")) {
            const ie = self.matchIfExists();
            const name = try self.parseIdent();
            const cascade = self.matchKw("CASCADE");
            _ = self.matchKw("RESTRICT");
            return .{ .drop_database = .{ .name = name, .if_exists = ie, .cascade = cascade } };
        }
        if (self.matchKw("USER")) {
            while (self.peek().kind != .eof and self.peek().kind != .semicolon) _ = self.advance();
            return .{ .raw_admin = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n;") };
        }
        return error.SyntaxError;
    }

    fn matchIfExists(self: *Parser) bool {
        if (self.peek().isKeyword("IF") and self.peekAt(1).isKeyword("EXISTS")) {
            _ = self.advance();
            _ = self.advance();
            return true;
        }
        return false;
    }

    fn parseRenameTable(self: *Parser) ParseError!ast.Statement {
        try self.expectKw("RENAME");
        try self.expectKw("TABLE");
        var pairs: std.ArrayList(ast.RenameTablePair) = .empty;
        while (true) {
            const old_qn = try self.parseQualifiedName();
            try self.expectKw("TO");
            const new_qn = try self.parseQualifiedName();
            try pairs.append(self.alloc, .{
                .old_schema = old_qn.schema,
                .old_name = old_qn.name,
                .new_schema = new_qn.schema,
                .new_name = new_qn.name,
            });
            if (!self.matchKind(.comma)) break;
        }
        return .{ .rename_table = try pairs.toOwnedSlice(self.alloc) };
    }

    fn parseAlter(self: *Parser) ParseError!ast.Statement {
        const start_pos = self.peek().pos;
        try self.expectKw("ALTER");
        if (self.matchKw("USER")) {
            while (self.peek().kind != .eof and self.peek().kind != .semicolon) _ = self.advance();
            return .{ .raw_admin = std.mem.trim(u8, self.raw_sql[start_pos..self.peek().pos], " \t\r\n;") };
        }
        if (self.matchKw("INDEX")) {
            const ie = self.matchIfExists();
            const name = try self.parseIdent();
            if (self.matchKw("RENAME")) {
                try self.expectKw("TO");
                return .{ .alter_index = .{ .name = name, .rename_to = try self.parseIdent(), .if_exists = ie } };
            }
            if (self.matchKw("REBUILD")) {
                return .{ .alter_index = .{ .name = name, .rebuild = true, .if_exists = ie } };
            }
            return error.SyntaxError;
        }
        if (self.matchKw("VIEW")) {
            const ie = self.matchIfExists();
            const name = try self.parseIdent();
            if (self.matchKw("RENAME")) {
                try self.expectKw("TO");
                return .{ .alter_view = .{ .name = name, .rename_to = try self.parseIdent(), .if_exists = ie } };
            }
            if (self.matchKw("AS")) {
                const qs = self.peek().pos;
                const q = try self.alloc.create(ast.QueryStmt);
                q.* = try self.parseQuery();
                return .{ .alter_view = .{ .name = name, .as_query = q, .query_sql = std.mem.trim(u8, self.raw_sql[qs..self.peek().pos], " \t\r\n;"), .if_exists = ie } };
            }
            return error.SyntaxError;
        }

        try self.expectKw("TABLE");
        const ie = self.matchIfExists();
        const qn = try self.parseQualifiedName();

        var actions: std.ArrayList(ast.AlterAction) = .empty;
        while (true) {
            try actions.append(self.alloc, try self.parseAlterAction());
            if (!self.matchKind(.comma)) break;
        }
        const kill = try self.parseKillTransactionsAfter();
        return .{ .alter_table = .{
            .schema = qn.schema,
            .name = qn.name,
            .if_exists = ie,
            .actions = try actions.toOwnedSlice(self.alloc),
            .kill_tx_after = kill,
        } };
    }

    fn parseAlterAction(self: *Parser) ParseError!ast.AlterAction {
        if (self.matchKw("RENAME")) {
            if (self.matchKw("TO")) {
                return .{ .rename_table = try self.parseIdent() };
            }
            if (self.matchKw("INDEX") or self.matchKw("KEY")) {
                const old_n = try self.parseIdent();
                try self.expectKw("TO");
                return .{ .rename_index = .{ .old_name = old_n, .new_name = try self.parseIdent() } };
            }
            if (self.matchKw("CONSTRAINT")) {
                const old_n = try self.parseIdent();
                try self.expectKw("TO");
                return .{ .rename_constraint = .{ .old_name = old_n, .new_name = try self.parseIdent() } };
            }
            _ = self.matchKw("COLUMN");
            const old_c = try self.parseIdent();
            try self.expectKw("TO");
            return .{ .rename_column = .{ .old_name = old_c, .new_name = try self.parseIdent() } };
        }
        if (self.matchKw("ADD")) {
            if (self.isTableConstraintStart()) {
                return .{ .add_constraint = try self.parseTableConstraint() };
            }
            _ = self.matchKw("COLUMN");
            var ine = false;
            if (self.matchKw("IF")) {
                try self.expectKw("NOT");
                try self.expectKw("EXISTS");
                ine = true;
            }
            return .{ .add_column = .{ .col = try self.parseColumnDef(), .if_not_exists = ine } };
        }
        if (self.matchKw("DROP")) {
            if (self.matchKw("PRIMARY")) {
                try self.expectKw("KEY");
                const casc = self.matchKw("CASCADE");
                _ = self.matchKw("RESTRICT");
                return .{ .drop_primary_key = casc };
            }
            if (self.matchKw("CONSTRAINT")) {
                const ie = self.matchIfExists();
                const name = try self.parseIdent();
                const casc = self.matchKw("CASCADE");
                _ = self.matchKw("RESTRICT");
                return .{ .drop_constraint = .{ .name = name, .if_exists = ie, .cascade = casc } };
            }
            if (self.matchKw("INDEX") or self.matchKw("KEY")) {
                const ie = self.matchIfExists();
                const name = try self.parseIdent();
                const casc = self.matchKw("CASCADE");
                _ = self.matchKw("RESTRICT");
                return .{ .drop_index = .{ .name = name, .if_exists = ie, .cascade = casc } };
            }
            _ = self.matchKw("COLUMN");
            const ie = self.matchIfExists();
            const name = try self.parseIdent();
            const casc = self.matchKw("CASCADE");
            _ = self.matchKw("RESTRICT");
            return .{ .drop_column = .{ .name = name, .if_exists = ie, .cascade = casc } };
        }
        if (self.matchKw("ALTER")) {
            _ = self.matchKw("COLUMN");
            const cname = try self.parseIdent();
            if (self.matchKw("SET")) {
                if (self.matchKw("DEFAULT")) {
                    const ds = self.peek().pos;
                    const e = try self.parseExpr();
                    return .{ .set_default = .{ .col_name = cname, .expr = e, .sql_text = std.mem.trim(u8, self.raw_sql[ds..self.peek().pos], " \t\r\n") } };
                }
                if (self.matchKw("NOT")) {
                    try self.expectKw("NULL");
                    return .{ .set_not_null = cname };
                }
                if (self.matchKw("DATA")) {
                    try self.expectKw("TYPE");
                    return try self.parseAlterColTypeTail(cname);
                }
            } else if (self.matchKw("DROP")) {
                if (self.matchKw("DEFAULT")) return .{ .drop_default = cname };
                if (self.matchKw("NOT")) {
                    try self.expectKw("NULL");
                    return .{ .drop_not_null = cname };
                }
            } else if (self.matchKw("TYPE")) {
                return try self.parseAlterColTypeTail(cname);
            } else if (self.matchKw("COLLATE")) {
                const cn = try self.parseIdent();
                const coll = Collation.parse(cn) catch return error.InvalidCollation;
                return .{ .alter_column_type = .{ .col_name = cname, .type_spec = .{ .col_type = .unknown }, .collation = coll } };
            }
            return error.SyntaxError;
        }
        if (self.matchKw("MODIFY")) {
            _ = self.matchKw("COLUMN");
            return .{ .modify_column = try self.parseColumnDef() };
        }
        if (self.matchKw("CHANGE")) {
            _ = self.matchKw("COLUMN");
            const old_c = try self.parseIdent();
            return .{ .change_column = .{ .old_name = old_c, .new_col = try self.parseColumnDef() } };
        }
        if (self.matchKw("ENGINE")) {
            _ = self.matchKind(.eq);
            _ = try self.parseIdent();
            return .noop;
        }
        if (self.matchKw("CONVERT")) {
            try self.expectKw("TO");
            try self.expectKw("CHARACTER");
            try self.expectKw("SET");
            _ = try self.parseIdent();
            return .noop;
        }
        return error.SyntaxError;
    }

    fn parseAlterColTypeTail(self: *Parser, cname: []const u8) ParseError!ast.AlterAction {
        const ts = try self.parseTypeSpec();
        var coll: ?Collation = null;
        if (self.matchKw("COLLATE")) {
            coll = Collation.parse(try self.parseIdent()) catch return error.InvalidCollation;
        }
        var allow_existing = false;
        if (self.matchKw("ALLOW")) {
            try self.expectKw("EXISTING");
            allow_existing = true;
        }
        var using_e: ?*const ast.Expr = null;
        if (self.matchKw("USING")) {
            using_e = try self.parseExpr();
        }
        return .{ .alter_column_type = .{
            .col_name = cname,
            .type_spec = ts,
            .collation = coll,
            .allow_existing = allow_existing,
            .using_expr = using_e,
        } };
    }

    // ========================================================================
    // DML Parsing (INSERT / REPLACE / UPDATE / DELETE)
    // ========================================================================

    fn parseInsert(self: *Parser, ctes: []const ast.CteDef, recursive: bool) ParseError!ast.InsertStmt {
        const is_replace = self.matchKw("REPLACE");
        if (!is_replace) try self.expectKw("INSERT");
        const ignore = self.matchKw("IGNORE");
        if (self.matchKw("OR")) {
            if (self.matchKw("IGNORE")) {} else if (self.matchKw("REPLACE")) {} else if (self.matchKw("ABORT")) {} else return error.SyntaxError;
        }
        _ = self.matchKw("INTO");
        const qn = try self.parseQualifiedName();

        var cols: []const []const u8 = &.{};
        if (self.peek().kind == .lparen) {
            cols = try self.parseIdentListParens();
        }

        var values: []const []const *const ast.Expr = &.{};
        var select_q: ?*const ast.QueryStmt = null;
        var default_values = false;

        if (self.matchKw("DEFAULT")) {
            try self.expectKw("VALUES");
            default_values = true;
        } else if (self.matchKw("VALUES")) {
            var rows: std.ArrayList([]const *const ast.Expr) = .empty;
            while (true) {
                _ = try self.expectKind(.lparen);
                var row: std.ArrayList(*const ast.Expr) = .empty;
                while (self.peek().kind != .rparen and self.peek().kind != .eof) {
                    if (self.matchKw("DEFAULT")) {
                        try row.append(self.alloc, try self.allocExpr(.null_lit));
                    } else {
                        try row.append(self.alloc, try self.parseExpr());
                    }
                    if (!self.matchKind(.comma)) break;
                }
                _ = try self.expectKind(.rparen);
                try rows.append(self.alloc, try row.toOwnedSlice(self.alloc));
                if (!self.matchKind(.comma)) break;
            }
            values = try rows.toOwnedSlice(self.alloc);
        } else if (self.peek().isKeyword("SELECT") or self.peek().isKeyword("WITH") or self.peek().kind == .lparen) {
            const q = try self.alloc.create(ast.QueryStmt);
            q.* = try self.parseQuery();
            select_q = q;
        } else return error.SyntaxError;

        var on_conflict: ?ast.OnConflictClause = null;
        if (self.matchKw("ON")) {
            if (self.matchKw("CONFLICT")) {
                var target_cols: []const []const u8 = &.{};
                if (self.peek().kind == .lparen) {
                    target_cols = try self.parseIdentListParens();
                }
                try self.expectKw("DO");
                if (self.matchKw("NOTHING")) {
                    on_conflict = .{ .target_columns = target_cols, .do_nothing = true };
                } else if (self.matchKw("UPDATE")) {
                    try self.expectKw("SET");
                    const assigns = try self.parseAssignments();
                    var wh: ?*const ast.Expr = null;
                    if (self.matchKw("WHERE")) wh = try self.parseExpr();
                    on_conflict = .{ .target_columns = target_cols, .updates = assigns, .where = wh };
                } else return error.SyntaxError;
            } else if (self.matchKw("DUPLICATE")) {
                try self.expectKw("KEY");
                try self.expectKw("UPDATE");
                const assigns = try self.parseAssignments();
                on_conflict = .{ .updates = assigns };
            } else return error.SyntaxError;
        }

        var returning: []const ast.SelectItem = &.{};
        if (self.matchKw("RETURNING")) {
            returning = try self.parseSelectList();
        }

        return .{
            .ctes = ctes,
            .recursive = recursive,
            .replace = is_replace,
            .ignore = ignore,
            .schema = qn.schema,
            .table = qn.name,
            .columns = cols,
            .values = values,
            .select = select_q,
            .default_values = default_values,
            .on_conflict = on_conflict,
            .returning = returning,
        };
    }

    fn parseAssignments(self: *Parser) ParseError![]const ast.Assignment {
        var list: std.ArrayList(ast.Assignment) = .empty;
        while (true) {
            const first = try self.parseIdent();
            var tbl: ?[]const u8 = null;
            var col: []const u8 = first;
            if (self.matchKind(.dot)) {
                tbl = first;
                col = try self.parseIdent();
            }
            _ = try self.expectKind(.eq);
            const val = try self.parseExpr();
            try list.append(self.alloc, .{ .table = tbl, .column = col, .value = val });
            if (!self.matchKind(.comma)) break;
        }
        return try list.toOwnedSlice(self.alloc);
    }

    fn parseUpdate(self: *Parser, ctes: []const ast.CteDef, recursive: bool) ParseError!ast.UpdateStmt {
        try self.expectKw("UPDATE");
        const from_ref = try self.parseFromClause();
        var schema: ?[]const u8 = null;
        var table: []const u8 = "";
        var alias: ?[]const u8 = null;
        var joined_from: ?*const ast.TableRef = null;

        switch (from_ref.*) {
            .table => |t| {
                schema = t.schema;
                table = t.name;
                alias = t.alias;
            },
            else => {
                joined_from = from_ref;
            },
        }

        try self.expectKw("SET");
        const assigns = try self.parseAssignments();

        // PostgreSQL UPDATE t SET ... FROM t2 [JOIN ...] WHERE ...
        if (joined_from == null and self.matchKw("FROM")) {
            const rhs = try self.parseFromClause();
            const lhs = try self.alloc.create(ast.TableRef);
            lhs.* = .{ .table = .{ .schema = schema, .name = table, .alias = alias } };
            const cj = try self.alloc.create(ast.TableRef);
            cj.* = .{ .join = .{ .left = lhs, .right = rhs, .join_type = .cross } };
            joined_from = cj;
        }

        var where: ?*const ast.Expr = null;
        if (self.matchKw("WHERE")) where = try self.parseExpr();

        var order_by: []const ast.OrderByItem = &.{};
        if (self.matchKw("ORDER")) {
            try self.expectKw("BY");
            order_by = try self.parseOrderByList();
        }
        const pag = try self.parseLimitOffset();

        var returning: []const ast.SelectItem = &.{};
        if (self.matchKw("RETURNING")) returning = try self.parseSelectList();

        return .{
            .ctes = ctes,
            .recursive = recursive,
            .schema = schema,
            .table = table,
            .alias = alias,
            .from = joined_from,
            .assignments = assigns,
            .where = where,
            .order_by = order_by,
            .limit = pag.limit,
            .offset = pag.offset,
            .returning = returning,
        };
    }

    fn parseDelete(self: *Parser, ctes: []const ast.CteDef, recursive: bool) ParseError!ast.DeleteStmt {
        try self.expectKw("DELETE");
        var targets: std.ArrayList([]const u8) = .empty;
        if (!self.peek().isKeyword("FROM")) {
            // MySQL joined DELETE t1, t2 FROM ...
            while (true) {
                try targets.append(self.alloc, try self.parseIdent());
                if (!self.matchKind(.comma)) break;
            }
        }
        try self.expectKw("FROM");
        const qn = try self.parseQualifiedName();
        var alias: ?[]const u8 = null;
        if (self.matchKw("AS")) {
            alias = try self.parseIdent();
        } else if (self.isImplicitAliasStart() and !self.peek().isKeyword("USING")) {
            alias = try self.parseIdent();
        }

        var from_ref: ?*const ast.TableRef = null;
        if (targets.items.len > 0 or self.peek().isKeyword("JOIN") or self.peek().isKeyword("INNER") or self.peek().isKeyword("LEFT") or self.peek().isKeyword("USING")) {
            if (self.matchKw("USING")) {
                from_ref = try self.parseFromClause();
            } else {
                // Reconstruct left table and continue parsing joins
                const base = try self.alloc.create(ast.TableRef);
                base.* = .{ .table = .{ .schema = qn.schema, .name = qn.name, .alias = alias } };
                var cur: *const ast.TableRef = base;
                while (self.peek().isKeyword("JOIN") or self.peek().isKeyword("INNER") or self.peek().isKeyword("LEFT") or self.peek().isKeyword("RIGHT") or self.peek().isKeyword("CROSS")) {
                    var jtype: ast.JoinType = .inner;
                    if (self.matchKw("LEFT")) {
                        _ = self.matchKw("OUTER");
                        try self.expectKw("JOIN");
                        jtype = .left;
                    } else if (self.matchKw("RIGHT")) {
                        _ = self.matchKw("OUTER");
                        try self.expectKw("JOIN");
                        jtype = .right;
                    } else if (self.matchKw("CROSS")) {
                        try self.expectKw("JOIN");
                        jtype = .cross;
                    } else {
                        _ = self.matchKw("INNER");
                        try self.expectKw("JOIN");
                    }
                    const rhs = try self.parseTableFactor();
                    var on_e: ?*const ast.Expr = null;
                    if (self.matchKw("ON")) on_e = try self.parseExpr();
                    const j = try self.alloc.create(ast.TableRef);
                    j.* = .{ .join = .{ .left = cur, .right = rhs, .join_type = jtype, .on = on_e } };
                    cur = j;
                }
                from_ref = cur;
            }
        }

        var where: ?*const ast.Expr = null;
        if (self.matchKw("WHERE")) where = try self.parseExpr();

        var order_by: []const ast.OrderByItem = &.{};
        if (self.matchKw("ORDER")) {
            try self.expectKw("BY");
            order_by = try self.parseOrderByList();
        }
        const pag = try self.parseLimitOffset();

        var returning: []const ast.SelectItem = &.{};
        if (self.matchKw("RETURNING")) returning = try self.parseSelectList();

        return .{
            .ctes = ctes,
            .recursive = recursive,
            .schema = qn.schema,
            .table = qn.name,
            .alias = alias,
            .targets = try targets.toOwnedSlice(self.alloc),
            .from = from_ref,
            .where = where,
            .order_by = order_by,
            .limit = pag.limit,
            .offset = pag.offset,
            .returning = returning,
        };
    }

    // ========================================================================
    // Transactions, SET, PRAGMA, SHOW, DESCRIBE, EXPLAIN, COPY
    // ========================================================================

    fn parseBegin(self: *Parser) ParseError!ast.Statement {
        const is_start = self.matchKw("START");
        if (!is_start) try self.expectKw("BEGIN");
        _ = self.matchKw("TRANSACTION") or self.matchKw("WORK") or self.matchKw("DEFERRED") or self.matchKw("IMMEDIATE") or self.matchKw("EXCLUSIVE");

        var res = ast.BeginStmt{};
        while (true) {
            if (self.matchKw("ISOLATION")) {
                try self.expectKw("LEVEL");
                res.isolation = try self.parseIsolationLevel();
            } else if (self.matchKw("WITH")) {
                try self.expectKw("CONSISTENT");
                try self.expectKw("SNAPSHOT");
                res.consistent_snapshot = true;
            } else if (self.matchKw("READ")) {
                if (self.matchKw("WRITE")) {} else return error.SyntaxError;
            } else if (self.matchKind(.comma)) {
                continue;
            } else break;
        }
        return .{ .begin = res };
    }

    fn parseIsolationLevel(self: *Parser) ParseError!ast.IsolationLevel {
        if (self.matchKw("READ")) {
            try self.expectKw("COMMITTED");
            return .read_committed;
        }
        if (self.matchKw("REPEATABLE")) {
            try self.expectKw("READ");
            return .repeatable_read;
        }
        return error.SyntaxError;
    }

    fn parseSet(self: *Parser) ParseError!ast.Statement {
        try self.expectKw("SET");
        if (self.matchKw("CONSTRAINTS")) {
            var all = false;
            var names: std.ArrayList([]const u8) = .empty;
            if (self.matchKw("ALL")) {
                all = true;
            } else {
                while (true) {
                    try names.append(self.alloc, try self.parseIdent());
                    if (!self.matchKind(.comma)) break;
                }
            }
            const deferred = if (self.matchKw("DEFERRED")) true else if (self.matchKw("IMMEDIATE")) false else return error.SyntaxError;
            return .{ .set_constraints = .{ .all = all, .names = try names.toOwnedSlice(self.alloc), .deferred = deferred } };
        }
        if (self.matchKw("READ")) {
            try self.expectKw("BARRIER");
            const mode: ast.ReadBarrierMode = if (self.matchKw("PREVIOUS")) .previous else if (self.matchKw("NEXT")) .next else if (self.matchKw("DEFAULT")) .default else if (self.matchKw("COMMITTED")) .committed else return error.SyntaxError;
            return .{ .set_read_barrier = mode };
        }
        if (self.matchKw("NAMES")) {
            const cs = try self.parseIdent();
            const val = try self.allocExpr(.{ .string_lit = cs });
            const arr = try self.alloc.dupe(ast.SetAssignment, &[_]ast.SetAssignment{.{ .scope = .session, .name = "names", .value = val }});
            return .{ .set_vars = arr };
        }

        // Check SET [SESSION|LOCAL] TRANSACTION ISOLATION LEVEL ...
        const saved = self.pos;
        const has_session = self.matchKw("SESSION");
        _ = self.matchKw("LOCAL");
        if (self.matchKw("TRANSACTION")) {
            try self.expectKw("ISOLATION");
            try self.expectKw("LEVEL");
            const lvl = try self.parseIsolationLevel();
            return .{ .set_isolation = .{ .session = has_session, .level = lvl } };
        }
        self.pos = saved;

        var list: std.ArrayList(ast.SetAssignment) = .empty;
        while (true) {
            var scope: @FieldType(ast.SetAssignment, "scope") = .default;
            if (self.matchKw("SESSION") or self.matchKw("LOCAL")) {
                scope = .session;
            } else if (self.matchKw("GLOBAL")) {
                scope = .global;
            }
            var vname: []const u8 = "";
            if (self.peek().kind == .user_var) {
                scope = .user_var;
                vname = self.advance().text;
            } else if (self.peek().kind == .sys_var) {
                const raw = self.advance().text;
                if (std.ascii.startsWithIgnoreCase(raw, "global.")) {
                    scope = .global;
                    vname = raw[7..];
                } else if (std.ascii.startsWithIgnoreCase(raw, "session.")) {
                    scope = .session;
                    vname = raw[8..];
                } else {
                    scope = .session;
                    vname = raw;
                }
            } else {
                vname = try self.parseIdent();
            }
            _ = self.matchKind(.eq) or self.matchKind(.colon_eq) or self.matchKw("TO");

            // Handle SET search_path TO a, b or SET time zone 'UTC'
            if (std.ascii.eqlIgnoreCase(vname, "search_path")) {
                var sp: std.ArrayList(u8) = .empty;
                while (self.peek().kind != .eof and self.peek().kind != .semicolon) {
                    if (sp.items.len > 0) try sp.append(self.alloc, ',');
                    const part = if (self.peek().kind == .string) self.advance().text else try self.parseIdent();
                    try sp.appendSlice(self.alloc, part);
                    if (!self.matchKind(.comma)) break;
                }
                const ve = try self.allocExpr(.{ .string_lit = try sp.toOwnedSlice(self.alloc) });
                try list.append(self.alloc, .{ .scope = scope, .name = vname, .value = ve });
                break;
            }

            const ve = if (self.matchKw("DEFAULT"))
                try self.allocExpr(.{ .string_lit = "DEFAULT" })
            else if (self.peek().kind == .ident and (self.peek().isKeyword("ON") or self.peek().isKeyword("OFF") or self.peek().isKeyword("FULL") or self.peek().isKeyword("NONE")))
                try self.allocExpr(.{ .string_lit = self.advance().text })
            else
                try self.parseExpr();
            try list.append(self.alloc, .{ .scope = scope, .name = vname, .value = ve });
            if (!self.matchKind(.comma)) break;
        }
        return .{ .set_vars = try list.toOwnedSlice(self.alloc) };
    }

    fn parsePragma(self: *Parser) ParseError!ast.Statement {
        try self.expectKw("PRAGMA");
        const name = try self.parseIdent();
        if (self.matchKind(.eq)) {
            const v = self.advance().text;
            return .{ .pragma = .{ .name = name, .arg = v, .is_assign = true } };
        }
        if (self.matchKind(.lparen)) {
            const v = self.advance().text;
            _ = try self.expectKind(.rparen);
            return .{ .pragma = .{ .name = name, .arg = v, .is_assign = false } };
        }
        return .{ .pragma = .{ .name = name } };
    }

    fn parseShow(self: *Parser) ParseError!ast.Statement {
        try self.expectKw("SHOW");
        var stmt = ast.ShowStmt{ .kind = .tables };
        if (self.matchKw("FULL")) stmt.full = true;
        if (self.matchKw("GLOBAL")) stmt.global = true;
        _ = self.matchKw("SESSION") or self.matchKw("LOCAL");

        if (self.matchKw("DATABASES") or self.matchKw("SCHEMAS")) {
            stmt.kind = .databases;
        } else if (self.matchKw("TABLES")) {
            stmt.kind = .tables;
            if (self.matchKw("FROM") or self.matchKw("IN")) stmt.schema = try self.parseIdent();
        } else if (self.matchKw("COLUMNS") or self.matchKw("FIELDS")) {
            stmt.kind = .columns;
            if (self.matchKw("FROM") or self.matchKw("IN")) {
                const qn = try self.parseQualifiedName();
                stmt.schema = qn.schema;
                stmt.target = qn.name;
            }
            if (self.matchKw("FROM") or self.matchKw("IN")) stmt.schema = try self.parseIdent();
        } else if (self.matchKw("INDEX") or self.matchKw("INDEXES") or self.matchKw("KEYS")) {
            stmt.kind = .indexes;
            if (self.matchKw("FROM") or self.matchKw("IN")) {
                const qn = try self.parseQualifiedName();
                stmt.schema = qn.schema;
                stmt.target = qn.name;
            }
            if (self.matchKw("FROM") or self.matchKw("IN")) stmt.schema = try self.parseIdent();
        } else if (self.matchKw("TABLE")) {
            try self.expectKw("STATUS");
            stmt.kind = .table_status;
            if (self.matchKw("FROM") or self.matchKw("IN")) stmt.schema = try self.parseIdent();
        } else if (self.matchKw("TRIGGERS")) {
            stmt.kind = .triggers;
            if (self.matchKw("FROM") or self.matchKw("IN")) stmt.schema = try self.parseIdent();
        } else if (self.matchKw("CREATE")) {
            if (self.matchKw("TABLE")) {
                stmt.kind = .create_table;
            } else if (self.matchKw("VIEW")) {
                stmt.kind = .create_view;
            } else if (self.matchKw("TRIGGER")) {
                stmt.kind = .create_trigger;
            } else return error.SyntaxError;
            const qn = try self.parseQualifiedName();
            stmt.schema = qn.schema;
            stmt.target = qn.name;
        } else if (self.matchKw("PROCESSLIST")) {
            stmt.kind = .processlist;
        } else if (self.matchKw("LSM")) {
            try self.expectKw("STATUS");
            stmt.kind = .lsm_status;
        } else if (self.matchKw("RAFT")) {
            try self.expectKw("STATUS");
            stmt.kind = .raft_status;
        } else if (self.matchKw("VARIABLES")) {
            stmt.kind = .variables;
        } else if (self.matchKw("ENGINES")) {
            stmt.kind = .engines;
        } else if (self.matchKw("WARNINGS")) {
            stmt.kind = .warnings;
        } else if (self.matchKw("GRANTS")) {
            stmt.kind = .grants;
            if (self.matchKw("FOR")) {
                const start_p = self.peek().pos;
                while (self.peek().kind != .eof and self.peek().kind != .semicolon) _ = self.advance();
                stmt.target = std.mem.trim(u8, self.raw_sql[start_p..self.peek().pos], " \t\r\n;");
            }
            return .{ .show = stmt };
        } else if (self.matchKw("REPLICATION")) {
            try self.expectKw("POSITION");
            stmt.kind = .replication_position;
        } else if (self.matchKw("LAST")) {
            try self.expectKw("COMMIT");
            try self.expectKw("POSITION");
            stmt.kind = .last_commit_position;
        } else if (self.matchKw("MASTER") or self.matchKw("BINARY")) {
            if (self.matchKw("LOG")) {
                try self.expectKw("STATUS");
                stmt.kind = .master_status;
            } else if (self.matchKw("STATUS")) {
                stmt.kind = .master_status;
            } else if (self.matchKw("LOGS")) {
                stmt.kind = .binary_logs;
            } else return error.SyntaxError;
        } else {
            // PostgreSQL SHOW <setting_name> (e.g. SHOW server_version, SHOW search_path)
            stmt.kind = .pg_setting;
            stmt.target = try self.parseIdent();
            return .{ .show = stmt };
        }

        if (self.matchKw("LIKE")) {
            stmt.like_pattern = (try self.expectKind(.string)).text;
        } else if (self.matchKw("WHERE")) {
            stmt.where = try self.parseExpr();
        }
        return .{ .show = stmt };
    }

    fn parseDescribe(self: *Parser) ParseError!ast.Statement {
        _ = self.advance(); // DESCRIBE / DESC
        const t = self.peek();
        if (t.isKeyword("SELECT") or t.isKeyword("INSERT") or t.isKeyword("UPDATE") or t.isKeyword("DELETE") or t.isKeyword("WITH") or t.isKeyword("REPLACE")) {
            const inner = try self.alloc.create(ast.Statement);
            inner.* = try self.parseStatement();
            return .{ .explain = .{ .analyze = false, .inner = inner } };
        }
        const qn = try self.parseQualifiedName();
        var pat: ?[]const u8 = null;
        if (self.peek().kind == .string or self.peek().kind == .ident) {
            pat = self.advance().text;
        }
        return .{ .describe_table = .{ .schema = qn.schema, .table = qn.name, .pattern = pat } };
    }

    fn parseExplain(self: *Parser) ParseError!ast.Statement {
        try self.expectKw("EXPLAIN");
        _ = self.matchKw("QUERY");
        _ = self.matchKw("PLAN");
        _ = self.matchKw("FOR");
        var analyze = false;
        if (self.matchKw("ANALYZE")) analyze = true;
        const inner = try self.alloc.create(ast.Statement);
        inner.* = try self.parseStatement();
        return .{ .explain = .{ .analyze = analyze, .inner = inner } };
    }

    fn parseCopy(self: *Parser) ParseError!ast.Statement {
        try self.expectKw("COPY");
        var stmt = ast.CopyStmt{ .direction = .from_stdin };
        if (self.matchKind(.lparen)) {
            const q = try self.alloc.create(ast.QueryStmt);
            q.* = try self.parseQuery();
            _ = try self.expectKind(.rparen);
            stmt.query = q;
        } else {
            const qn = try self.parseQualifiedName();
            stmt.schema = qn.schema;
            stmt.table = qn.name;
            if (self.peek().kind == .lparen) {
                stmt.columns = try self.parseIdentListParens();
            }
        }
        if (self.matchKw("FROM")) {
            try self.expectKw("STDIN");
            stmt.direction = .from_stdin;
        } else if (self.matchKw("TO")) {
            try self.expectKw("STDOUT");
            stmt.direction = .to_stdout;
        } else return error.SyntaxError;

        _ = self.matchKw("WITH");
        if (self.matchKind(.lparen)) {
            while (self.peek().kind != .rparen and self.peek().kind != .eof) {
                try self.parseCopyOption(&stmt);
                _ = self.matchKind(.comma);
            }
            _ = try self.expectKind(.rparen);
        } else {
            while (self.peek().kind != .eof and self.peek().kind != .semicolon) {
                try self.parseCopyOption(&stmt);
            }
        }
        return .{ .copy = stmt };
    }

    fn parseCopyOption(self: *Parser, stmt: *ast.CopyStmt) ParseError!void {
        if (self.matchKw("FORMAT")) {
            const fmt = try self.parseIdent();
            if (std.ascii.eqlIgnoreCase(fmt, "csv")) stmt.format = .csv else if (std.ascii.eqlIgnoreCase(fmt, "binary")) stmt.format = .binary else stmt.format = .text;
        } else if (self.matchKw("CSV")) {
            stmt.format = .csv;
        } else if (self.matchKw("BINARY")) {
            stmt.format = .binary;
        } else if (self.matchKw("HEADER")) {
            stmt.header = true;
            if (self.peek().isKeyword("TRUE") or self.peek().isKeyword("ON") or self.peek().isKeyword("MATCH")) {
                _ = self.advance();
            } else if (self.peek().isKeyword("FALSE") or self.peek().isKeyword("OFF")) {
                stmt.header = false;
                _ = self.advance();
            }
        } else if (self.matchKw("DELIMITER")) {
            _ = self.matchKw("AS");
            const s = (try self.expectKind(.string)).text;
            if (s.len != 1) return error.SyntaxError;
            stmt.delimiter = s[0];
        } else if (self.matchKw("NULL")) {
            _ = self.matchKw("AS");
            stmt.null_str = (try self.expectKind(.string)).text;
        } else if (self.matchKw("QUOTE")) {
            _ = self.matchKw("AS");
            const s = (try self.expectKind(.string)).text;
            if (s.len != 1) return error.SyntaxError;
            stmt.quote = s[0];
        } else if (self.matchKw("ESCAPE")) {
            _ = self.matchKw("AS");
            const s = (try self.expectKind(.string)).text;
            if (s.len != 1) return error.SyntaxError;
            stmt.escape = s[0];
        } else {
            return error.SyntaxError;
        }
    }
};

fn isTypedLiteralKw(s: []const u8) bool {
    const kws = [_][]const u8{ "DATE", "TIME", "TIMETZ", "TIMESTAMP", "TIMESTAMPTZ", "UUID", "JSON", "JSONB", "BOOLEAN", "BOOL" };
    for (kws) |k| if (std.ascii.eqlIgnoreCase(s, k)) return true;
    return false;
}

fn isIntervalUnit(s: []const u8) bool {
    const kws = [_][]const u8{ "MICROSECOND", "SECOND", "MINUTE", "HOUR", "DAY", "WEEK", "MONTH", "QUARTER", "YEAR" };
    for (kws) |k| if (std.ascii.eqlIgnoreCase(s, k)) return true;
    return false;
}

fn isZeroArgFuncKw(s: []const u8, dialect: Dialect) bool {
    if (std.ascii.eqlIgnoreCase(s, "CURRENT_TIMESTAMP") or
        std.ascii.eqlIgnoreCase(s, "CURRENT_DATE") or
        std.ascii.eqlIgnoreCase(s, "CURRENT_TIME") or
        std.ascii.eqlIgnoreCase(s, "LOCALTIME") or
        std.ascii.eqlIgnoreCase(s, "LOCALTIMESTAMP")) return true;
    if (dialect == .postgres) {
        if (std.ascii.eqlIgnoreCase(s, "CURRENT_USER") or
            std.ascii.eqlIgnoreCase(s, "SESSION_USER") or
            std.ascii.eqlIgnoreCase(s, "USER") or
            std.ascii.eqlIgnoreCase(s, "CURRENT_CATALOG") or
            std.ascii.eqlIgnoreCase(s, "CURRENT_SCHEMA")) return true;
    }
    return false;
}

test "parser covers DDL, DML, CTE, Window, Fulltext, Upsert, Alter, Copy" {
    const gpa = std.testing.allocator;
    const sqls = [_][]const u8{
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR(64) NOT NULL, balance DECIMAL(10, 2) DEFAULT 0, meta JSON, CHECK (balance >= 0))",
        "CREATE FULLTEXT INDEX ft_docs ON docs(title, body) WITH (min_token_length=1, ranking='bm25f', bm25_b=0.75)",
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 10) SELECT x, SUM(x) OVER (ORDER BY x ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM cnt",
        "INSERT INTO users (id, name) VALUES (1, 'Ada') ON CONFLICT (id) DO UPDATE SET name = excluded.name RETURNING id, name",
        "SELECT id FROM docs WHERE MATCH(title, body) AGAINST ('+zig -go' IN BOOLEAN MODE) ORDER BY id LIMIT 10 OFFSET 5 FOR UPDATE SKIP LOCKED",
        "ALTER TABLE users ADD COLUMN email VARCHAR(128), ALTER COLUMN name TYPE VARCHAR(256) ALLOW EXISTING",
        "COPY users (id, name) FROM STDIN WITH (FORMAT csv, HEADER true)",
        "SHOW FULL TABLES FROM app LIKE 'u%'",
        "EXPLAIN ANALYZE SELECT a, COUNT(*) FROM t GROUP BY a HAVING COUNT(*) > 1",
    };

    for (sqls) |s| {
        var parsed = try parse(gpa, s, .{});
        parsed.deinit();
    }
}
