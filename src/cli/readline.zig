const std = @import("std");
const Io = std.Io;

extern "c" fn getenv(name: [*:0]const u8) ?[*:0]const u8;

pub const DOT_COMMANDS = [_][]const u8{
    ".backup",    ".bail",     ".cd",        ".changes",   ".databases",
    ".dump",      ".echo",     ".exit",      ".explain",   ".fullschema",
    ".help",      ".import",   ".indexes",   ".integrity", ".locks",
    ".manifest",  ".mode",     ".nullvalue", ".once",      ".open",
    ".output",    ".plan",     ".print",     ".quit",      ".read",
    ".save",      ".schema",   ".shell",     ".stats",     ".status",
    ".system",    ".tables",   ".timer",     ".trace",     ".triggers",
    ".version",   ".views",
};

pub const SQL_KEYWORDS = [_][]const u8{
    "SELECT",     "INSERT",     "INTO",        "VALUES",     "UPDATE",
    "SET",        "DELETE",     "FROM",        "WHERE",      "JOIN",
    "LEFT",       "RIGHT",      "INNER",       "OUTER",      "CROSS",
    "ON",         "GROUP",      "BY",          "HAVING",     "ORDER",
    "ASC",        "DESC",       "LIMIT",       "OFFSET",     "CREATE",
    "TABLE",      "INDEX",      "UNIQUE",      "VIEW",       "TRIGGER",
    "DROP",       "ALTER",      "ADD",         "COLUMN",     "RENAME",
    "BEGIN",      "COMMIT",     "ROLLBACK",    "SAVEPOINT",  "RELEASE",
    "EXPLAIN",    "ANALYZE",    "PRAGMA",      "SHOW",       "DESCRIBE",
    "PRIMARY",    "KEY",        "FOREIGN",     "REFERENCES", "NOT",
    "NULL",       "DEFAULT",    "CHECK",       "CONSTRAINT", "UNION",
    "ALL",        "INTERSECT",  "EXCEPT",      "DISTINCT",   "AS",
    "AND",        "OR",         "IN",          "BETWEEN",    "LIKE",
    "IS",         "CASE",       "WHEN",        "THEN",       "ELSE",
    "END",        "WITH",       "RECURSIVE",   "OVER",       "PARTITION",
    "WINDOW",     "COUNT",      "SUM",         "AVG",        "MIN",
    "MAX",        "COALESCE",   "CAST",        "RETURNING",  "CONFLICT",
    "DO",         "NOTHING",    "FULLTEXT",    "USING",      "VACUUM",
    "REINDEX",    "LOAD",       "DATA",        "LOCAL",      "INFILE",
    "GRANT",      "REVOKE",     "USER",        "WARNINGS",   "ERRORS",
    "JSON_ARRAYAGG", "JSON_OBJECTAGG", "DATE_FORMAT", "TO_CHAR",
};

/// In-memory line editing buffer with cursor manipulation (unit-testable without a TTY).
pub const EditBuffer = struct {
    buf: std.ArrayList(u8) = .empty,
    cursor: usize = 0,

    pub fn deinit(self: *EditBuffer, allocator: std.mem.Allocator) void {
        self.buf.deinit(allocator);
    }

    pub fn clear(self: *EditBuffer) void {
        self.buf.clearRetainingCapacity();
        self.cursor = 0;
    }

    pub fn setText(self: *EditBuffer, allocator: std.mem.Allocator, text: []const u8) !void {
        self.buf.clearRetainingCapacity();
        try self.buf.appendSlice(allocator, text);
        self.cursor = self.buf.items.len;
    }

    pub fn insertByte(self: *EditBuffer, allocator: std.mem.Allocator, b: u8) !void {
        try self.buf.insert(allocator, self.cursor, b);
        self.cursor += 1;
    }

    pub fn insertSlice(self: *EditBuffer, allocator: std.mem.Allocator, s: []const u8) !void {
        try self.buf.insertSlice(allocator, self.cursor, s);
        self.cursor += s.len;
    }

    pub fn backspace(self: *EditBuffer) void {
        if (self.cursor == 0) return;
        // Step back over UTF-8 continuation bytes
        var start = self.cursor - 1;
        while (start > 0 and (self.buf.items[start] & 0xc0) == 0x80) : (start -= 1) {}
        const count = self.cursor - start;
        const tail = self.buf.items[self.cursor..];
        std.mem.copyForwards(u8, self.buf.items[start .. start + tail.len], tail);
        self.buf.items.len -= count;
        self.cursor = start;
    }

    pub fn deleteForward(self: *EditBuffer) void {
        if (self.cursor >= self.buf.items.len) return;
        var end = self.cursor + 1;
        while (end < self.buf.items.len and (self.buf.items[end] & 0xc0) == 0x80) : (end += 1) {}
        const count = end - self.cursor;
        const tail = self.buf.items[end..];
        std.mem.copyForwards(u8, self.buf.items[self.cursor .. self.cursor + tail.len], tail);
        self.buf.items.len -= count;
    }

    pub fn moveLeft(self: *EditBuffer) void {
        if (self.cursor == 0) return;
        self.cursor -= 1;
        while (self.cursor > 0 and (self.buf.items[self.cursor] & 0xc0) == 0x80) : (self.cursor -= 1) {}
    }

    pub fn moveRight(self: *EditBuffer) void {
        if (self.cursor >= self.buf.items.len) return;
        self.cursor += 1;
        while (self.cursor < self.buf.items.len and (self.buf.items[self.cursor] & 0xc0) == 0x80) : (self.cursor += 1) {}
    }

    pub fn moveHome(self: *EditBuffer) void {
        self.cursor = 0;
    }

    pub fn moveEnd(self: *EditBuffer) void {
        self.cursor = self.buf.items.len;
    }

    pub fn killToEnd(self: *EditBuffer) void {
        self.buf.items.len = self.cursor;
    }

    pub fn killLine(self: *EditBuffer) void {
        if (self.cursor == 0) return;
        const tail = self.buf.items[self.cursor..];
        std.mem.copyForwards(u8, self.buf.items[0..tail.len], tail);
        self.buf.items.len = tail.len;
        self.cursor = 0;
    }

    pub fn killPrevWord(self: *EditBuffer) void {
        if (self.cursor == 0) return;
        var pos = self.cursor;
        while (pos > 0 and self.buf.items[pos - 1] == ' ') : (pos -= 1) {}
        while (pos > 0 and self.buf.items[pos - 1] != ' ') : (pos -= 1) {}
        const count = self.cursor - pos;
        const tail = self.buf.items[self.cursor..];
        std.mem.copyForwards(u8, self.buf.items[pos .. pos + tail.len], tail);
        self.buf.items.len -= count;
        self.cursor = pos;
    }

    pub fn moveWordLeft(self: *EditBuffer) void {
        while (self.cursor > 0 and !isWordByte(self.buf.items[self.cursor - 1])) : (self.cursor -= 1) {}
        while (self.cursor > 0 and isWordByte(self.buf.items[self.cursor - 1])) : (self.cursor -= 1) {}
    }

    pub fn moveWordRight(self: *EditBuffer) void {
        while (self.cursor < self.buf.items.len and !isWordByte(self.buf.items[self.cursor])) : (self.cursor += 1) {}
        while (self.cursor < self.buf.items.len and isWordByte(self.buf.items[self.cursor])) : (self.cursor += 1) {}
    }

    pub fn slice(self: *const EditBuffer) []const u8 {
        return self.buf.items;
    }
};

fn isWordByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '.';
}

pub const CompletionResult = struct {
    word_start: usize,
    matches: std.ArrayList([]const u8) = .empty,

    pub fn deinit(self: *CompletionResult, allocator: std.mem.Allocator) void {
        self.matches.deinit(allocator);
    }

    pub fn longestCommonPrefix(self: *const CompletionResult) []const u8 {
        if (self.matches.items.len == 0) return "";
        var lcp = self.matches.items[0];
        for (self.matches.items[1..]) |m| {
            var k: usize = 0;
            while (k < lcp.len and k < m.len and std.ascii.toLower(lcp[k]) == std.ascii.toLower(m[k])) : (k += 1) {}
            lcp = lcp[0..k];
            if (lcp.len == 0) break;
        }
        return lcp;
    }
};

/// Compute tab-completion candidates for the token ending at `cursor`.
pub fn findCompletions(
    allocator: std.mem.Allocator,
    line: []const u8,
    cursor: usize,
    extra_idents: []const []const u8,
) !CompletionResult {
    const cur = @min(cursor, line.len);
    var start = cur;
    while (start > 0 and isWordByte(line[start - 1])) : (start -= 1) {}
    const prefix = line[start..cur];

    var res = CompletionResult{ .word_start = start };
    errdefer res.deinit(allocator);

    const trimmed_before = std.mem.trimStart(u8, line[0..start], " \t");
    if (trimmed_before.len == 0 and prefix.len > 0 and prefix[0] == '.') {
        for (DOT_COMMANDS) |dc| {
            if (startsWithIgnoreCase(dc, prefix)) {
                try res.matches.append(allocator, dc);
            }
        }
        return res;
    }

    if (prefix.len == 0) return res;

    // Live table/view/index names first
    for (extra_idents) |ident| {
        if (startsWithIgnoreCase(ident, prefix)) {
            try res.matches.append(allocator, ident);
        }
    }
    // Built-in SQL keywords
    for (SQL_KEYWORDS) |kw| {
        if (startsWithIgnoreCase(kw, prefix)) {
            var dup = false;
            for (res.matches.items) |existing| {
                if (std.ascii.eqlIgnoreCase(existing, kw)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) try res.matches.append(allocator, kw);
        }
    }
    return res;
}

fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    if (prefix.len > haystack.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

pub const ReadResult = union(enum) {
    line: []u8,
    interrupted, // Ctrl-C
    eof, // Ctrl-D on empty line or closed stdin
};

pub const LineEditor = struct {
    allocator: std.mem.Allocator,
    io: Io,
    history: std.ArrayList([]u8) = .empty,
    history_path: ?[]u8 = null,
    max_history: usize = 1000,

    pub fn init(allocator: std.mem.Allocator, io: Io) LineEditor {
        var ed = LineEditor{
            .allocator = allocator,
            .io = io,
        };
        if (getenv("HOME")) |home_z| {
            const home = std.mem.sliceTo(home_z, 0);
            if (home.len > 0) {
                ed.history_path = std.fmt.allocPrint(allocator, "{s}/.zlopdb_history", .{home}) catch null;
                if (ed.history_path) |hp| ed.loadHistoryFile(hp);
            }
        }
        return ed;
    }

    pub fn deinit(self: *LineEditor) void {
        if (self.history_path) |hp| {
            self.saveHistoryFile(hp);
            self.allocator.free(hp);
        }
        for (self.history.items) |h| self.allocator.free(h);
        self.history.deinit(self.allocator);
    }

    pub fn addHistory(self: *LineEditor, line: []const u8) !void {
        const trimmed = std.mem.trim(u8, line, " \t\r\n");
        if (trimmed.len == 0) return;
        if (self.history.items.len > 0 and std.mem.eql(u8, self.history.items[self.history.items.len - 1], trimmed)) {
            return;
        }
        if (self.history.items.len >= self.max_history) {
            self.allocator.free(self.history.orderedRemove(0));
        }
        try self.history.append(self.allocator, try self.allocator.dupe(u8, trimmed));
    }

    fn loadHistoryFile(self: *LineEditor, path: []const u8) void {
        const data = Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(2 * 1024 * 1024)) catch return;
        defer self.allocator.free(data);
        var it = std.mem.splitScalar(u8, data, '\n');
        while (it.next()) |line| {
            self.addHistory(line) catch break;
        }
    }

    fn saveHistoryFile(self: *LineEditor, path: []const u8) void {
        if (self.history.items.len == 0) return;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        for (self.history.items) |h| {
            out.appendSlice(self.allocator, h) catch return;
            out.append(self.allocator, '\n') catch return;
        }
        var f = Io.Dir.cwd().createFile(self.io, path, .{ .truncate = true }) catch return;
        defer f.close(self.io);
        f.writeStreamingAll(self.io, out.items) catch {};
    }

    /// Read one interactive line from TTY fd 0 using raw termios mode.
    /// Caller owns returned `.line` slice.
    pub fn readLine(self: *LineEditor, prompt: []const u8, extra_idents: []const []const u8) !ReadResult {
        const orig = std.posix.tcgetattr(0) catch {
            // Fallback for non-termios streams
            writeFd(1, prompt);
            var fallback: std.ArrayList(u8) = .empty;
            errdefer fallback.deinit(self.allocator);
            var b: [1]u8 = undefined;
            var any = false;
            while (true) {
                const n = std.c.read(0, &b, 1);
                if (n <= 0) {
                    if (!any) {
                        fallback.deinit(self.allocator);
                        return .eof;
                    }
                    break;
                }
                any = true;
                if (b[0] == '\n') break;
                if (b[0] != '\r') try fallback.append(self.allocator, b[0]);
            }
            return .{ .line = try fallback.toOwnedSlice(self.allocator) };
        };

        var raw = orig;
        raw.lflag.ECHO = false;
        raw.lflag.ICANON = false;
        raw.lflag.ISIG = false;
        raw.lflag.IEXTEN = false;
        raw.iflag.ICRNL = false;
        raw.iflag.IXON = false;
        raw.cc[@intFromEnum(std.c.V.MIN)] = 1;
        raw.cc[@intFromEnum(std.c.V.TIME)] = 0;

        try std.posix.tcsetattr(0, .NOW, raw);
        defer std.posix.tcsetattr(0, .NOW, orig) catch {};

        var eb = EditBuffer{};
        defer eb.deinit(self.allocator);

        var hist_idx: usize = self.history.items.len;
        var saved_draft: ?[]u8 = null;
        defer if (saved_draft) |sd| self.allocator.free(sd);

        refreshLine(prompt, &eb);

        var byte: [1]u8 = undefined;
        while (true) {
            const n = std.c.read(0, &byte, 1);
            if (n <= 0) {
                writeFd(1, "\r\n");
                return .eof;
            }
            const c = byte[0];
            switch (c) {
                '\r', '\n' => {
                    writeFd(1, "\r\n");
                    return .{ .line = try self.allocator.dupe(u8, eb.slice()) };
                },
                3 => { // Ctrl-C
                    writeFd(1, "^C\r\n");
                    return .interrupted;
                },
                4 => { // Ctrl-D
                    if (eb.slice().len == 0) {
                        writeFd(1, "\r\n");
                        return .eof;
                    }
                    eb.deleteForward();
                    refreshLine(prompt, &eb);
                },
                127, 8 => { // Backspace / Ctrl-H
                    eb.backspace();
                    refreshLine(prompt, &eb);
                },
                1 => { // Ctrl-A (Home)
                    eb.moveHome();
                    refreshLine(prompt, &eb);
                },
                5 => { // Ctrl-E (End)
                    eb.moveEnd();
                    refreshLine(prompt, &eb);
                },
                2 => { // Ctrl-B (Left)
                    eb.moveLeft();
                    refreshLine(prompt, &eb);
                },
                6 => { // Ctrl-F (Right)
                    eb.moveRight();
                    refreshLine(prompt, &eb);
                },
                11 => { // Ctrl-K (Kill to end)
                    eb.killToEnd();
                    refreshLine(prompt, &eb);
                },
                21 => { // Ctrl-U (Kill to start)
                    eb.killLine();
                    refreshLine(prompt, &eb);
                },
                23 => { // Ctrl-W (Kill prev word)
                    eb.killPrevWord();
                    refreshLine(prompt, &eb);
                },
                12 => { // Ctrl-L (Clear screen)
                    writeFd(1, "\x1b[H\x1b[2J");
                    refreshLine(prompt, &eb);
                },
                16 => { // Ctrl-P (History Up)
                    try self.historyStep(&eb, &hist_idx, &saved_draft, -1);
                    refreshLine(prompt, &eb);
                },
                14 => { // Ctrl-N (History Down)
                    try self.historyStep(&eb, &hist_idx, &saved_draft, 1);
                    refreshLine(prompt, &eb);
                },
                '\t' => { // Tab completion
                    try self.handleTab(prompt, &eb, extra_idents);
                    refreshLine(prompt, &eb);
                },
                27 => { // ESC sequences
                    var seq: [4]u8 = undefined;
                    if (std.c.read(0, seq[0..1], 1) <= 0) continue;
                    if (seq[0] == '[') {
                        if (std.c.read(0, seq[1..2], 1) <= 0) continue;
                        switch (seq[1]) {
                            'A' => try self.historyStep(&eb, &hist_idx, &saved_draft, -1),
                            'B' => try self.historyStep(&eb, &hist_idx, &saved_draft, 1),
                            'C' => eb.moveRight(),
                            'D' => eb.moveLeft(),
                            'H' => eb.moveHome(),
                            'F' => eb.moveEnd(),
                            '1', '3', '4', '7', '8' => {
                                if (std.c.read(0, seq[2..3], 1) <= 0) continue;
                                if (seq[2] == '~') {
                                    switch (seq[1]) {
                                        '3' => eb.deleteForward(),
                                        '1', '7' => eb.moveHome(),
                                        '4', '8' => eb.moveEnd(),
                                        else => {},
                                    }
                                } else if (seq[1] == '1' and seq[2] == ';') {
                                    var mod: [2]u8 = undefined;
                                    if (std.c.read(0, mod[0..2], 2) == 2) {
                                        if (mod[1] == 'C') eb.moveWordRight();
                                        if (mod[1] == 'D') eb.moveWordLeft();
                                    }
                                }
                            },
                            else => {},
                        }
                    } else if (seq[0] == 'b' or seq[0] == 'B') {
                        eb.moveWordLeft();
                    } else if (seq[0] == 'f' or seq[0] == 'F') {
                        eb.moveWordRight();
                    } else if (seq[0] == 'O') {
                        if (std.c.read(0, seq[1..2], 1) > 0) {
                            if (seq[1] == 'H') eb.moveHome();
                            if (seq[1] == 'F') eb.moveEnd();
                        }
                    }
                    refreshLine(prompt, &eb);
                },
                else => {
                    if (c >= 32) {
                        try eb.insertByte(self.allocator, c);
                        refreshLine(prompt, &eb);
                    }
                },
            }
        }
    }

    fn historyStep(self: *LineEditor, eb: *EditBuffer, hist_idx: *usize, saved_draft: *?[]u8, delta: i32) !void {
        if (self.history.items.len == 0) return;
        if (delta < 0) {
            if (hist_idx.* == 0) return;
            if (hist_idx.* == self.history.items.len) {
                if (saved_draft.*) |sd| self.allocator.free(sd);
                saved_draft.* = try self.allocator.dupe(u8, eb.slice());
            }
            hist_idx.* -= 1;
            try eb.setText(self.allocator, self.history.items[hist_idx.*]);
        } else {
            if (hist_idx.* >= self.history.items.len) return;
            hist_idx.* += 1;
            if (hist_idx.* == self.history.items.len) {
                try eb.setText(self.allocator, saved_draft.* orelse "");
            } else {
                try eb.setText(self.allocator, self.history.items[hist_idx.*]);
            }
        }
    }

    fn handleTab(self: *LineEditor, prompt: []const u8, eb: *EditBuffer, extra_idents: []const []const u8) !void {
        _ = prompt;
        var comp = try findCompletions(self.allocator, eb.slice(), eb.cursor, extra_idents);
        defer comp.deinit(self.allocator);
        if (comp.matches.items.len == 0) return;

        const cur_word_len = eb.cursor - comp.word_start;
        if (comp.matches.items.len == 1) {
            const match = comp.matches.items[0];
            try replaceRange(self.allocator, eb, comp.word_start, eb.cursor, match);
            if (eb.cursor == eb.slice().len) {
                try eb.insertByte(self.allocator, ' ');
            }
            return;
        }

        const lcp = comp.longestCommonPrefix();
        if (lcp.len > cur_word_len) {
            try replaceRange(self.allocator, eb, comp.word_start, eb.cursor, lcp);
            return;
        }

        // Display all matching candidates
        writeFd(1, "\r\n");
        var col: usize = 0;
        for (comp.matches.items) |m| {
            if (col > 0 and col + m.len + 2 > 78) {
                writeFd(1, "\r\n");
                col = 0;
            }
            writeFd(1, m);
            writeFd(1, "  ");
            col += m.len + 2;
        }
        writeFd(1, "\r\n");
    }
};

fn replaceRange(allocator: std.mem.Allocator, eb: *EditBuffer, start: usize, end: usize, repl: []const u8) !void {
    const tail_len = eb.buf.items.len - end;
    const old_len = end - start;
    if (repl.len > old_len) {
        const grow = repl.len - old_len;
        try eb.buf.resize(allocator, eb.buf.items.len + grow);
        std.mem.copyBackwards(u8, eb.buf.items[start + repl.len .. start + repl.len + tail_len], eb.buf.items[end .. end + tail_len]);
    } else if (repl.len < old_len) {
        std.mem.copyForwards(u8, eb.buf.items[start + repl.len .. start + repl.len + tail_len], eb.buf.items[end .. end + tail_len]);
        eb.buf.items.len -= (old_len - repl.len);
    }
    @memcpy(eb.buf.items[start .. start + repl.len], repl);
    eb.cursor = start + repl.len;
}

fn refreshLine(prompt: []const u8, eb: *const EditBuffer) void {
    writeFd(1, "\r");
    writeFd(1, prompt);
    writeFd(1, eb.slice());
    writeFd(1, "\x1b[K");
    const target_col = prompt.len + eb.cursor;
    var seq: [32]u8 = undefined;
    const s = if (target_col == 0)
        "\r"
    else
        std.fmt.bufPrint(&seq, "\r\x1b[{d}C", .{target_col}) catch "\r";
    writeFd(1, s);
}

fn writeFd(fd: c_int, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const n = std.c.write(fd, data.ptr + off, data.len - off);
        if (n <= 0) return;
        off += @intCast(n);
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

test "EditBuffer cursor movement, word kill, and edits" {
    const gpa = std.testing.allocator;
    var eb = EditBuffer{};
    defer eb.deinit(gpa);

    try eb.insertSlice(gpa, "SELECT * FROM users");
    try std.testing.expectEqualStrings("SELECT * FROM users", eb.slice());

    eb.moveLeft();
    eb.backspace(); // removes 'r' -> "SELECT * FROM uses"
    try std.testing.expectEqualStrings("SELECT * FROM uses", eb.slice());

    eb.moveEnd();
    eb.killPrevWord(); // removes "uses" -> "SELECT * FROM "
    try std.testing.expectEqualStrings("SELECT * FROM ", eb.slice());

    try eb.insertSlice(gpa, "orders WHERE id = 1");
    eb.moveHome();
    eb.moveWordRight(); // after "SELECT"
    try std.testing.expectEqual(@as(usize, 6), eb.cursor);

    eb.killToEnd();
    try std.testing.expectEqualStrings("SELECT", eb.slice());
}

test "Tab completion for dot commands, SQL keywords, and table names" {
    const gpa = std.testing.allocator;
    const tables = [_][]const u8{ "users", "user_events", "orders" };

    // Dot command completion
    {
        var c = try findCompletions(gpa, ".integ", 6, &tables);
        defer c.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), c.matches.items.len);
        try std.testing.expectEqualStrings(".integrity", c.matches.items[0]);
    }

    // Live table completion + LCP
    {
        var c = try findCompletions(gpa, "SELECT * FROM use", 17, &tables);
        defer c.deinit(gpa);
        try std.testing.expect(c.matches.items.len >= 2);
        try std.testing.expectEqualStrings("user", c.longestCommonPrefix());
    }

    // SQL keyword completion
    {
        var c = try findCompletions(gpa, "sel", 3, &tables);
        defer c.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 1), c.matches.items.len);
        try std.testing.expectEqualStrings("SELECT", c.matches.items[0]);
    }
}

test "LineEditor history navigation and deduplication" {
    const gpa = std.testing.allocator;
    var ed = LineEditor{ .allocator = gpa, .io = std.testing.io };
    defer ed.deinit();

    try ed.addHistory("SELECT 1;");
    try ed.addHistory("SELECT 1;"); // deduplicated
    try ed.addHistory("SELECT 2;");
    try std.testing.expectEqual(@as(usize, 2), ed.history.items.len);

    var eb = EditBuffer{};
    defer eb.deinit(gpa);
    try eb.setText(gpa, "draft");

    var idx: usize = ed.history.items.len;
    var draft: ?[]u8 = null;
    defer if (draft) |d| gpa.free(d);

    try ed.historyStep(&eb, &idx, &draft, -1);
    try std.testing.expectEqualStrings("SELECT 2;", eb.slice());
    try ed.historyStep(&eb, &idx, &draft, -1);
    try std.testing.expectEqualStrings("SELECT 1;", eb.slice());
    try ed.historyStep(&eb, &idx, &draft, 1);
    try std.testing.expectEqualStrings("SELECT 2;", eb.slice());
    try ed.historyStep(&eb, &idx, &draft, 1);
    try std.testing.expectEqualStrings("draft", eb.slice());
}
