const std = @import("std");
const Dialect = @import("value.zig").Dialect;

pub const TokenKind = enum {
    eof,
    ident,
    quoted_ident,
    number,
    string,
    blob_hex,
    bit_literal,
    param_qmark, // ?
    param_dollar, // $1
    param_named, // :name
    user_var, // @var
    sys_var, // @@var

    // Punctuation & operators
    lparen,
    rparen,
    comma,
    semicolon,
    dot,
    star,
    plus,
    minus,
    slash,
    percent,
    eq,
    eqeq,
    neq, // != or <>
    lt,
    lte,
    gt,
    gte,
    concat, // ||
    amp, // &
    pipe, // |
    tilde, // ~
    tilde_star, // ~*
    bang_tilde, // !~
    bang_tilde_star, // !~*
    lshift, // <<
    rshift, // >>
    double_colon, // ::
    arrow, // ->
    double_arrow, // ->>
    hash_arrow, // #>
    hash_double_arrow, // #>>
    colon_eq, // :=
    bang, // !
};

pub const Token = struct {
    kind: TokenKind,
    text: []const u8, // raw or unescaped payload
    owned: bool = false,
    pos: usize,

    pub fn isKeyword(self: Token, kw: []const u8) bool {
        return self.kind == .ident and std.ascii.eqlIgnoreCase(self.text, kw);
    }
};

pub const TokenizerConfig = struct {
    dialect: Dialect = .native,
    mysql_quoting: bool = false,
};

pub const TokenList = struct {
    allocator: std.mem.Allocator,
    tokens: std.ArrayList(Token),

    pub fn deinit(self: *TokenList) void {
        for (self.tokens.items) |t| {
            if (t.owned) self.allocator.free(t.text);
        }
        self.tokens.deinit(self.allocator);
    }
};

pub fn tokenize(allocator: std.mem.Allocator, input: []const u8, cfg: TokenizerConfig) !TokenList {
    var list = TokenList{ .allocator = allocator, .tokens = .empty };
    errdefer list.deinit();

    const mysql_mode = cfg.mysql_quoting or cfg.dialect == .mysql;
    var i: usize = 0;

    while (i < input.len) {
        const ch = input[i];
        // Whitespace
        if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n') {
            i += 1;
            continue;
        }
        // Line comment --
        if (ch == '-' and i + 1 < input.len and input[i + 1] == '-') {
            if (!mysql_mode or i + 2 >= input.len or input[i + 2] == ' ' or input[i + 2] == '\t' or input[i + 2] == '\r' or input[i + 2] == '\n') {
                i += 2;
                while (i < input.len and input[i] != '\n') : (i += 1) {}
                continue;
            }
        }
        // MySQL # line comment (but NOT #> or #>>)
        if (mysql_mode and ch == '#' and !(i + 1 < input.len and input[i + 1] == '>')) {
            while (i < input.len and input[i] != '\n') : (i += 1) {}
            continue;
        }
        // Block comment /* ... */
        if (ch == '/' and i + 1 < input.len and input[i + 1] == '*') {
            i += 2;
            var closed = false;
            while (i + 1 < input.len) : (i += 1) {
                if (input[i] == '*' and input[i + 1] == '/') {
                    i += 2;
                    closed = true;
                    break;
                }
            }
            if (!closed) return error.UnterminatedComment;
            continue;
        }

        const start = i;

        // Hex blob literal: X'...' or x'...'
        if ((ch == 'X' or ch == 'x') and i + 1 < input.len and input[i + 1] == '\'') {
            i += 2;
            const hex_start = i;
            while (i < input.len and input[i] != '\'') : (i += 1) {}
            if (i >= input.len) return error.UnterminatedString;
            const hex_str = input[hex_start..i];
            i += 1;
            if ((hex_str.len & 1) != 0) return error.InvalidHexLiteral;
            const bytes = try allocator.alloc(u8, hex_str.len / 2);
            errdefer allocator.free(bytes);
            for (0..bytes.len) |bi| {
                const hi = hexNibble(hex_str[bi * 2]) orelse return error.InvalidHexLiteral;
                const lo = hexNibble(hex_str[bi * 2 + 1]) orelse return error.InvalidHexLiteral;
                bytes[bi] = (hi << 4) | lo;
            }
            try list.tokens.append(allocator, .{ .kind = .blob_hex, .text = bytes, .owned = true, .pos = start });
            continue;
        }

        // Bit literal: B'...' or b'...'
        if ((ch == 'B' or ch == 'b') and i + 1 < input.len and input[i + 1] == '\'') {
            i += 2;
            const b_start = i;
            while (i < input.len and input[i] != '\'') : (i += 1) {}
            if (i >= input.len) return error.UnterminatedString;
            const bstr = input[b_start..i];
            i += 1;
            try list.tokens.append(allocator, .{ .kind = .bit_literal, .text = bstr, .owned = false, .pos = start });
            continue;
        }

        // PostgreSQL / Native escape string E'...' or e'...'
        if (!mysql_mode and (ch == 'E' or ch == 'e') and i + 1 < input.len and input[i + 1] == '\'') {
            i += 2;
            const s = try parseEscapedString(allocator, input, &i, '\'', true);
            try list.tokens.append(allocator, .{ .kind = .string, .text = s, .owned = true, .pos = start });
            continue;
        }

        // Single-quoted string
        if (ch == '\'') {
            i += 1;
            const s = try parseEscapedString(allocator, input, &i, '\'', mysql_mode);
            try list.tokens.append(allocator, .{ .kind = .string, .text = s, .owned = true, .pos = start });
            continue;
        }

        // Double-quoted: string in MySQL mode, identifier in Native/PostgreSQL mode
        if (ch == '"') {
            i += 1;
            if (mysql_mode) {
                const s = try parseEscapedString(allocator, input, &i, '"', true);
                try list.tokens.append(allocator, .{ .kind = .string, .text = s, .owned = true, .pos = start });
            } else {
                const s = try parseQuotedIdent(allocator, input, &i, '"');
                try list.tokens.append(allocator, .{ .kind = .quoted_ident, .text = s, .owned = true, .pos = start });
            }
            continue;
        }

        // Backtick identifier `...`
        if (ch == '`') {
            i += 1;
            const s = try parseQuotedIdent(allocator, input, &i, '`');
            try list.tokens.append(allocator, .{ .kind = .quoted_ident, .text = s, .owned = true, .pos = start });
            continue;
        }

        // Bracket identifier [...] in Native mode
        if (ch == '[' and cfg.dialect == .native) {
            i += 1;
            const id_start = i;
            while (i < input.len and input[i] != ']') : (i += 1) {}
            if (i >= input.len) return error.UnterminatedIdentifier;
            const s = try allocator.dupe(u8, input[id_start..i]);
            i += 1;
            try list.tokens.append(allocator, .{ .kind = .quoted_ident, .text = s, .owned = true, .pos = start });
            continue;
        }

        // Dollar-quoted string ($tag$...$tag$) or positional param ($1)
        if (ch == '$') {
            if (i + 1 < input.len and input[i + 1] >= '0' and input[i + 1] <= '9') {
                i += 1;
                const d_start = i;
                while (i < input.len and input[i] >= '0' and input[i] <= '9') : (i += 1) {}
                try list.tokens.append(allocator, .{ .kind = .param_dollar, .text = input[d_start..i], .owned = false, .pos = start });
                continue;
            }
            // Check $tag$...$tag$
            var t_end = i + 1;
            while (t_end < input.len and (std.ascii.isAlphanumeric(input[t_end]) or input[t_end] == '_')) : (t_end += 1) {}
            if (t_end < input.len and input[t_end] == '$') {
                const delim = input[i .. t_end + 1];
                const content_start = t_end + 1;
                const close_pos = std.mem.indexOfPos(u8, input, content_start, delim) orelse return error.UnterminatedString;
                const content = try allocator.dupe(u8, input[content_start..close_pos]);
                i = close_pos + delim.len;
                try list.tokens.append(allocator, .{ .kind = .string, .text = content, .owned = true, .pos = start });
                continue;
            }
        }

        // Variables @var / @@var
        if (ch == '@') {
            if (i + 1 < input.len and input[i + 1] == '@') {
                i += 2;
                const v_start = i;
                while (i < input.len and (std.ascii.isAlphanumeric(input[i]) or input[i] == '_' or input[i] == '.')) : (i += 1) {}
                try list.tokens.append(allocator, .{ .kind = .sys_var, .text = input[v_start..i], .owned = false, .pos = start });
                continue;
            }
            i += 1;
            const v_start = i;
            while (i < input.len and (std.ascii.isAlphanumeric(input[i]) or input[i] == '_' or input[i] == '$')) : (i += 1) {}
            try list.tokens.append(allocator, .{ .kind = .user_var, .text = input[v_start..i], .owned = false, .pos = start });
            continue;
        }

        // Numbers (decimal, hex 0x..., scientific)
        if ((ch >= '0' and ch <= '9') or (ch == '.' and i + 1 < input.len and input[i + 1] >= '0' and input[i + 1] <= '9')) {
            if (ch == '0' and i + 1 < input.len and (input[i + 1] == 'x' or input[i + 1] == 'X')) {
                i += 2;
                while (i < input.len and std.ascii.isHex(input[i])) : (i += 1) {}
                try list.tokens.append(allocator, .{ .kind = .number, .text = input[start..i], .owned = false, .pos = start });
                continue;
            }
            while (i < input.len and input[i] >= '0' and input[i] <= '9') : (i += 1) {}
            if (i < input.len and input[i] == '.') {
                i += 1;
                while (i < input.len and input[i] >= '0' and input[i] <= '9') : (i += 1) {}
            }
            if (i < input.len and (input[i] == 'e' or input[i] == 'E')) {
                const exp_pos = i;
                i += 1;
                if (i < input.len and (input[i] == '+' or input[i] == '-')) i += 1;
                const d_start = i;
                while (i < input.len and input[i] >= '0' and input[i] <= '9') : (i += 1) {}
                if (i == d_start) i = exp_pos; // backtrack if not an exponent
            }
            try list.tokens.append(allocator, .{ .kind = .number, .text = input[start..i], .owned = false, .pos = start });
            continue;
        }

        // Identifiers / Keywords (ASCII + UTF-8 letters)
        if (isIdentStart(ch)) {
            i += 1;
            while (i < input.len and isIdentCont(input[i])) : (i += 1) {}
            try list.tokens.append(allocator, .{ .kind = .ident, .text = input[start..i], .owned = false, .pos = start });
            continue;
        }

        // Multi-char & single-char operators
        switch (ch) {
            '(' => { i += 1; try list.tokens.append(allocator, .{ .kind = .lparen, .text = "(", .pos = start }); },
            ')' => { i += 1; try list.tokens.append(allocator, .{ .kind = .rparen, .text = ")", .pos = start }); },
            ',' => { i += 1; try list.tokens.append(allocator, .{ .kind = .comma, .text = ",", .pos = start }); },
            ';' => { i += 1; try list.tokens.append(allocator, .{ .kind = .semicolon, .text = ";", .pos = start }); },
            '.' => { i += 1; try list.tokens.append(allocator, .{ .kind = .dot, .text = ".", .pos = start }); },
            '*' => { i += 1; try list.tokens.append(allocator, .{ .kind = .star, .text = "*", .pos = start }); },
            '+' => { i += 1; try list.tokens.append(allocator, .{ .kind = .plus, .text = "+", .pos = start }); },
            '/' => { i += 1; try list.tokens.append(allocator, .{ .kind = .slash, .text = "/", .pos = start }); },
            '%' => { i += 1; try list.tokens.append(allocator, .{ .kind = .percent, .text = "%", .pos = start }); },
            '&' => { i += 1; try list.tokens.append(allocator, .{ .kind = .amp, .text = "&", .pos = start }); },
            '?' => { i += 1; try list.tokens.append(allocator, .{ .kind = .param_qmark, .text = "?", .pos = start }); },
            '-' => {
                if (i + 2 < input.len and input[i + 1] == '>' and input[i + 2] == '>') {
                    i += 3;
                    try list.tokens.append(allocator, .{ .kind = .double_arrow, .text = "->>", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '>') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .arrow, .text = "->", .pos = start });
                } else {
                    i += 1;
                    try list.tokens.append(allocator, .{ .kind = .minus, .text = "-", .pos = start });
                }
            },
            '#' => {
                if (i + 2 < input.len and input[i + 1] == '>' and input[i + 2] == '>') {
                    i += 3;
                    try list.tokens.append(allocator, .{ .kind = .hash_double_arrow, .text = "#>>", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '>') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .hash_arrow, .text = "#>", .pos = start });
                } else {
                    return error.UnexpectedCharacter;
                }
            },
            '=' => {
                if (i + 1 < input.len and input[i + 1] == '=') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .eqeq, .text = "==", .pos = start });
                } else {
                    i += 1;
                    try list.tokens.append(allocator, .{ .kind = .eq, .text = "=", .pos = start });
                }
            },
            '!' => {
                if (i + 2 < input.len and input[i + 1] == '~' and input[i + 2] == '*') {
                    i += 3;
                    try list.tokens.append(allocator, .{ .kind = .bang_tilde_star, .text = "!~*", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '~') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .bang_tilde, .text = "!~", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '=') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .neq, .text = "!=", .pos = start });
                } else {
                    i += 1;
                    try list.tokens.append(allocator, .{ .kind = .bang, .text = "!", .pos = start });
                }
            },
            '<' => {
                if (i + 1 < input.len and input[i + 1] == '=') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .lte, .text = "<=", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '>') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .neq, .text = "<>", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '<') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .lshift, .text = "<<", .pos = start });
                } else {
                    i += 1;
                    try list.tokens.append(allocator, .{ .kind = .lt, .text = "<", .pos = start });
                }
            },
            '>' => {
                if (i + 1 < input.len and input[i + 1] == '=') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .gte, .text = ">=", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '>') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .rshift, .text = ">>", .pos = start });
                } else {
                    i += 1;
                    try list.tokens.append(allocator, .{ .kind = .gt, .text = ">", .pos = start });
                }
            },
            '|' => {
                if (i + 1 < input.len and input[i + 1] == '|') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .concat, .text = "||", .pos = start });
                } else {
                    i += 1;
                    try list.tokens.append(allocator, .{ .kind = .pipe, .text = "|", .pos = start });
                }
            },
            '~' => {
                if (i + 1 < input.len and input[i + 1] == '*') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .tilde_star, .text = "~*", .pos = start });
                } else {
                    i += 1;
                    try list.tokens.append(allocator, .{ .kind = .tilde, .text = "~", .pos = start });
                }
            },
            ':' => {
                if (i + 1 < input.len and input[i + 1] == ':') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .double_colon, .text = "::", .pos = start });
                } else if (i + 1 < input.len and input[i + 1] == '=') {
                    i += 2;
                    try list.tokens.append(allocator, .{ .kind = .colon_eq, .text = ":=", .pos = start });
                } else if (i + 1 < input.len and isIdentStart(input[i + 1])) {
                    i += 1;
                    const p_start = i;
                    while (i < input.len and isIdentCont(input[i])) : (i += 1) {}
                    try list.tokens.append(allocator, .{ .kind = .param_named, .text = input[p_start..i], .owned = false, .pos = start });
                } else {
                    return error.UnexpectedCharacter;
                }
            },
            else => return error.UnexpectedCharacter,
        }
    }

    try list.tokens.append(allocator, .{ .kind = .eof, .text = "", .pos = input.len });
    return list;
}

fn isIdentStart(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or ch == '_' or ch >= 0x80;
}

fn isIdentCont(ch: u8) bool {
    return isIdentStart(ch) or (ch >= '0' and ch <= '9') or ch == '$';
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

fn parseQuotedIdent(allocator: std.mem.Allocator, input: []const u8, pos: *usize, quote: u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    while (pos.* < input.len) {
        const ch = input[pos.*];
        if (ch == quote) {
            if (pos.* + 1 < input.len and input[pos.* + 1] == quote) {
                try out.append(allocator, quote);
                pos.* += 2;
                continue;
            }
            pos.* += 1;
            return try out.toOwnedSlice(allocator);
        }
        try out.append(allocator, ch);
        pos.* += 1;
    }
    return error.UnterminatedIdentifier;
}

fn parseEscapedString(allocator: std.mem.Allocator, input: []const u8, pos: *usize, quote: u8, backslash_escapes: bool) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    while (pos.* < input.len) {
        const ch = input[pos.*];
        if (ch == quote) {
            if (pos.* + 1 < input.len and input[pos.* + 1] == quote) {
                try out.append(allocator, quote);
                pos.* += 2;
                continue;
            }
            pos.* += 1;
            return try out.toOwnedSlice(allocator);
        }
        if (backslash_escapes and ch == '\\') {
            pos.* += 1;
            if (pos.* >= input.len) return error.UnterminatedString;
            const esc = input[pos.*];
            pos.* += 1;
            switch (esc) {
                '0' => try out.append(allocator, 0),
                'b' => try out.append(allocator, 0x08),
                'f' => try out.append(allocator, 0x0c),
                'n' => try out.append(allocator, '\n'),
                'r' => try out.append(allocator, '\r'),
                't' => try out.append(allocator, '\t'),
                'Z' => try out.append(allocator, 26),
                '\\' => try out.append(allocator, '\\'),
                '\'' => try out.append(allocator, '\''),
                '"' => try out.append(allocator, '"'),
                '%', '_' => {
                    try out.append(allocator, '\\');
                    try out.append(allocator, esc);
                },
                'x' => {
                    if (pos.* + 2 <= input.len) {
                        if (hexNibble(input[pos.*])) |hi| {
                            if (hexNibble(input[pos.* + 1])) |lo| {
                                try out.append(allocator, (hi << 4) | lo);
                                pos.* += 2;
                                continue;
                            }
                        }
                    }
                    try out.append(allocator, 'x');
                },
                else => try out.append(allocator, esc),
            }
            continue;
        }
        try out.append(allocator, ch);
        pos.* += 1;
    }
    return error.UnterminatedString;
}

/// Splits multi-statement SQL respecting quotes, comments, and CREATE TRIGGER ... BEGIN ... END blocks.
pub fn splitStatements(allocator: std.mem.Allocator, sql_text: []const u8, mysql_quoting: bool) !std.ArrayList([]const u8) {
    var stmts: std.ArrayList([]const u8) = .empty;
    errdefer stmts.deinit(allocator);

    var stmt_start: usize = 0;
    var i: usize = 0;
    var trigger_depth: usize = 0;
    var saw_create_trigger = false;

    while (i < sql_text.len) {
        const ch = sql_text[i];
        // Skip strings
        if (ch == '\'' or (mysql_quoting and ch == '"')) {
            const q = ch;
            i += 1;
            while (i < sql_text.len) {
                if (mysql_quoting and sql_text[i] == '\\' and i + 1 < sql_text.len) {
                    i += 2;
                    continue;
                }
                if (sql_text[i] == q) {
                    if (i + 1 < sql_text.len and sql_text[i + 1] == q) {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Skip quoted identifiers
        if (ch == '"' or ch == '`') {
            const q = ch;
            i += 1;
            while (i < sql_text.len) {
                if (sql_text[i] == q) {
                    if (i + 1 < sql_text.len and sql_text[i + 1] == q) {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Skip line comments
        if (ch == '-' and i + 1 < sql_text.len and sql_text[i + 1] == '-') {
            while (i < sql_text.len and sql_text[i] != '\n') : (i += 1) {}
            continue;
        }
        if (ch == '/' and i + 1 < sql_text.len and sql_text[i + 1] == '*') {
            i += 2;
            while (i + 1 < sql_text.len and !(sql_text[i] == '*' and sql_text[i + 1] == '/')) : (i += 1) {}
            if (i + 1 < sql_text.len) i += 2;
            continue;
        }
        // Track CREATE TRIGGER ... BEGIN ... END
        if (isIdentStart(ch)) {
            const wstart = i;
            while (i < sql_text.len and isIdentCont(sql_text[i])) : (i += 1) {}
            const word = sql_text[wstart..i];
            if (std.ascii.eqlIgnoreCase(word, "TRIGGER")) {
                saw_create_trigger = true;
            } else if (saw_create_trigger and std.ascii.eqlIgnoreCase(word, "BEGIN")) {
                trigger_depth += 1;
            } else if (trigger_depth > 0 and std.ascii.eqlIgnoreCase(word, "END")) {
                trigger_depth -= 1;
                if (trigger_depth == 0) saw_create_trigger = false;
            }
            continue;
        }
        if (ch == ';' and trigger_depth == 0) {
            const slice = std.mem.trim(u8, sql_text[stmt_start..i], " \t\r\n");
            if (slice.len > 0) try stmts.append(allocator, slice);
            i += 1;
            stmt_start = i;
            saw_create_trigger = false;
            continue;
        }
        i += 1;
    }
    const tail = std.mem.trim(u8, sql_text[stmt_start..], " \t\r\n");
    if (tail.len > 0) try stmts.append(allocator, tail);
    return stmts;
}

test "tokenizer multi-dialect and statement splitter" {
    const gpa = std.testing.allocator;
    var tl = try tokenize(gpa, "SELECT a::int, j->>'$.x', X'0aff', $$hi$$, $1 FROM \"t\"", .{ .dialect = .postgres });
    defer tl.deinit();
    try std.testing.expect(tl.tokens.items[0].isKeyword("SELECT"));
    try std.testing.expectEqual(TokenKind.double_colon, tl.tokens.items[2].kind);
    try std.testing.expectEqual(TokenKind.double_arrow, tl.tokens.items[6].kind);
    try std.testing.expectEqual(TokenKind.blob_hex, tl.tokens.items[9].kind);
    try std.testing.expectEqualSlices(u8, "\x0a\xff", tl.tokens.items[9].text);
    try std.testing.expectEqualStrings("hi", tl.tokens.items[11].text);
    try std.testing.expectEqual(TokenKind.param_dollar, tl.tokens.items[13].kind);

    var stmts = try splitStatements(gpa, "CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO log VALUES (1); UPDATE t SET x=2; END; SELECT 1;", false);
    defer stmts.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 2), stmts.items.len);
}
