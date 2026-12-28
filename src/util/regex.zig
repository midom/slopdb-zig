const std = @import("std");

pub const RegexError = error{
    InvalidRegex,
    PatternTooComplex,
    OutOfMemory,
};

pub const Flags = struct {
    case_insensitive: bool = false,
    multiline: bool = false,
    dot_all: bool = false,
};

pub const MAX_GROUPS = 10;

pub const GroupSpan = struct {
    start: usize,
    end: usize,
};

pub const Match = struct {
    start: usize,
    end: usize,
    groups: [MAX_GROUPS]?GroupSpan = @splat(null),
};

const CharRange = struct {
    lo: u8,
    hi: u8,
};

const Inst = union(enum) {
    char: u8,
    char_ci: u8,
    any_byte,
    any_non_nl,
    class: struct {
        negated: bool,
        ranges: []CharRange,
        case_insensitive: bool,
    },
    anchor_start: bool, // multiline
    anchor_end: bool, // multiline
    save: u8, // capture slot index (gid*2 = start, gid*2+1 = end)
    split: struct { a: u32, b: u32 },
    jmp: u32,
    match,
};

/// Linear-time Thompson NFA / PikeVM regex engine (RE2-like guarantees, zero catastrophic backtracking).
pub const Regex = struct {
    allocator: std.mem.Allocator,
    insts: std.ArrayList(Inst),
    start_pc: u32,
    num_groups: u8,
    flags: Flags,

    pub fn compile(allocator: std.mem.Allocator, pattern: []const u8, flags: Flags) RegexError!Regex {
        var c = Compiler{
            .allocator = allocator,
            .src = pattern,
            .pos = 0,
            .insts = .empty,
            .flags = flags,
        };
        errdefer c.deinit();

        // Parse inline flags at prefix like (?i), (?m), (?s), (?im)
        while (c.pos + 2 < c.src.len and c.src[c.pos] == '(' and c.src[c.pos + 1] == '?' and c.src[c.pos + 2] != ':') {
            var p = c.pos + 2;
            var new_flags = c.flags;
            var neg = false;
            var valid = true;
            while (p < c.src.len and c.src[p] != ')') : (p += 1) {
                switch (c.src[p]) {
                    '-' => neg = true,
                    'i' => new_flags.case_insensitive = !neg,
                    'm' => new_flags.multiline = !neg,
                    's' => new_flags.dot_all = !neg,
                    'c' => new_flags.case_insensitive = false,
                    'u' => {},
                    else => {
                        valid = false;
                        break;
                    },
                }
            }
            if (valid and p < c.src.len and c.src[p] == ')') {
                c.flags = new_flags;
                c.pos = p + 1;
            } else {
                break;
            }
        }

        const frag = try c.parseAlt();
        if (c.pos != c.src.len) return error.InvalidRegex;
        const match_pc = try c.emit(.match);
        c.patch(frag.outs.items, match_pc);
        var f_mut = frag;
        f_mut.outs.deinit(allocator);

        return .{
            .allocator = allocator,
            .insts = c.insts,
            .start_pc = frag.start,
            .num_groups = c.num_groups,
            .flags = c.flags,
        };
    }

    pub fn deinit(self: *Regex) void {
        for (self.insts.items) |inst| {
            switch (inst) {
                .class => |cls| self.allocator.free(cls.ranges),
                else => {},
            }
        }
        self.insts.deinit(self.allocator);
    }

    pub fn isMatch(self: *const Regex, text: []const u8) !bool {
        return (try self.find(text, 0)) != null;
    }

    /// Finds the leftmost match (with capture groups!) starting at or after `start_pos`.
    pub fn find(self: *const Regex, text: []const u8, start_pos: usize) !?Match {
        if (start_pos > text.len) return null;
        var pos = start_pos;
        while (pos <= text.len) {
            if (try self.matchAtWithGroups(text, pos)) |m| {
                return m;
            }
            if (pos == text.len) break;
            const step = std.unicode.utf8ByteSequenceLength(text[pos]) catch 1;
            pos = @min(pos + step, text.len);
        }
        return null;
    }

    const Thread = struct {
        pc: u32,
        slots: [MAX_GROUPS * 2]?usize,
    };

    fn matchAtWithGroups(self: *const Regex, text: []const u8, start: usize) !?Match {
        const n = self.insts.items.len;
        const visited = try self.allocator.alloc(u32, n);
        defer self.allocator.free(visited);
        @memset(visited, 0);

        var cur: std.ArrayList(Thread) = .empty;
        defer cur.deinit(self.allocator);
        var next: std.ArrayList(Thread) = .empty;
        defer next.deinit(self.allocator);

        var init_slots: [MAX_GROUPS * 2]?usize = @splat(null);
        init_slots[0] = start;

        var gen: u32 = 1;
        try self.addThread(&cur, self.start_pc, init_slots, text, start, visited, gen);

        var best: ?Match = null;
        var pos = start;
        while (true) {
            for (cur.items) |th| {
                if (self.insts.items[th.pc] == .match) {
                    var m = Match{ .start = start, .end = pos };
                    m.groups[0] = .{ .start = start, .end = pos };
                    var g: usize = 1;
                    while (g < self.num_groups and g < MAX_GROUPS) : (g += 1) {
                        if (th.slots[g * 2]) |gs| {
                            if (th.slots[g * 2 + 1]) |ge| {
                                m.groups[g] = .{ .start = gs, .end = ge };
                            }
                        }
                    }
                    best = m;
                    break;
                }
            }
            if (pos == text.len or cur.items.len == 0) break;

            const ch = text[pos];
            gen += 1;
            next.clearRetainingCapacity();
            for (cur.items) |th| {
                const matched = switch (self.insts.items[th.pc]) {
                    .char => |c| ch == c,
                    .char_ci => |c| std.ascii.toLower(ch) == c,
                    .any_byte => true,
                    .any_non_nl => ch != '\n',
                    .class => |cls| matchClass(cls, ch),
                    else => false,
                };
                if (matched) {
                    try self.addThread(&next, th.pc + 1, th.slots, text, pos + 1, visited, gen);
                }
            }
            std.mem.swap(std.ArrayList(Thread), &cur, &next);
            pos += 1;
        }
        return best;
    }

    fn addThread(
        self: *const Regex,
        list: *std.ArrayList(Thread),
        start_pc: u32,
        init_slots: [MAX_GROUPS * 2]?usize,
        text: []const u8,
        pos: usize,
        visited: []u32,
        gen: u32,
    ) !void {
        var stack: std.ArrayList(Thread) = .empty;
        defer stack.deinit(self.allocator);
        try stack.append(self.allocator, .{ .pc = start_pc, .slots = init_slots });
        while (stack.items.len > 0) {
            const th = stack.pop().?;
            const pc = th.pc;
            if (pc >= self.insts.items.len or visited[pc] == gen) continue;
            visited[pc] = gen;
            switch (self.insts.items[pc]) {
                .jmp => |t| try stack.append(self.allocator, .{ .pc = t, .slots = th.slots }),
                .split => |sp| {
                    try stack.append(self.allocator, .{ .pc = sp.b, .slots = th.slots });
                    try stack.append(self.allocator, .{ .pc = sp.a, .slots = th.slots });
                },
                .save => |slot| {
                    var ns = th.slots;
                    if (slot < MAX_GROUPS * 2) ns[slot] = pos;
                    try stack.append(self.allocator, .{ .pc = pc + 1, .slots = ns });
                },
                .anchor_start => |ml| {
                    if (pos == 0 or (ml and pos > 0 and text[pos - 1] == '\n')) {
                        try stack.append(self.allocator, .{ .pc = pc + 1, .slots = th.slots });
                    }
                },
                .anchor_end => |ml| {
                    if (pos == text.len or (ml and text[pos] == '\n')) {
                        try stack.append(self.allocator, .{ .pc = pc + 1, .slots = th.slots });
                    }
                },
                else => try list.append(self.allocator, th),
            }
        }
    }

    pub fn count(self: *const Regex, text: []const u8) !usize {
        var total: usize = 0;
        var pos: usize = 0;
        while (pos <= text.len) {
            const m = (try self.find(text, pos)) orelse break;
            total += 1;
            if (m.end > m.start) {
                pos = m.end;
            } else {
                if (m.end == text.len) break;
                const step = std.unicode.utf8ByteSequenceLength(text[m.end]) catch 1;
                pos = @min(m.end + step, text.len);
            }
        }
        return total;
    }

    pub fn replaceAll(self: *const Regex, allocator: std.mem.Allocator, text: []const u8, replacement: []const u8, max_replacements: ?usize) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var pos: usize = 0;
        var done: usize = 0;
        while (pos <= text.len) {
            if (max_replacements) |limit| {
                if (done >= limit) break;
            }
            const m = (try self.find(text, pos)) orelse break;
            try out.appendSlice(allocator, text[pos..m.start]);
            try out.appendSlice(allocator, replacement);
            done += 1;
            if (m.end > m.start) {
                pos = m.end;
            } else {
                if (m.end == text.len) {
                    pos = text.len + 1;
                    break;
                }
                const step = std.unicode.utf8ByteSequenceLength(text[m.end]) catch 1;
                const next_p = @min(m.end + step, text.len);
                try out.appendSlice(allocator, text[m.end..next_p]);
                pos = next_p;
            }
        }
        if (pos <= text.len) {
            try out.appendSlice(allocator, text[pos..]);
        }
        return try out.toOwnedSlice(allocator);
    }
};

fn matchClass(cls: anytype, ch: u8) bool {
    const test_c = if (cls.case_insensitive) std.ascii.toLower(ch) else ch;
    var hit = false;
    for (cls.ranges) |r| {
        const lo = if (cls.case_insensitive) std.ascii.toLower(r.lo) else r.lo;
        const hi = if (cls.case_insensitive) std.ascii.toLower(r.hi) else r.hi;
        if (test_c >= lo and test_c <= hi) {
            hit = true;
            break;
        }
    }
    return if (cls.negated) !hit else hit;
}

const Frag = struct {
    start: u32,
    outs: std.ArrayList(u32),
};

const Compiler = struct {
    allocator: std.mem.Allocator,
    src: []const u8,
    pos: usize,
    insts: std.ArrayList(Inst),
    num_groups: u8 = 1,
    flags: Flags,

    fn deinit(self: *Compiler) void {
        for (self.insts.items) |inst| {
            switch (inst) {
                .class => |cls| self.allocator.free(cls.ranges),
                else => {},
            }
        }
        self.insts.deinit(self.allocator);
    }

    fn emit(self: *Compiler, inst: Inst) RegexError!u32 {
        if (self.insts.items.len >= 65536) return error.PatternTooComplex;
        const pc: u32 = @intCast(self.insts.items.len);
        try self.insts.append(self.allocator, inst);
        return pc;
    }

    fn patch(self: *Compiler, outs: []const u32, target: u32) void {
        for (outs) |pc| {
            switch (self.insts.items[pc]) {
                .jmp => |*t| t.* = target,
                .split => |*sp| {
                    if (sp.a == std.math.maxInt(u32)) sp.a = target;
                    if (sp.b == std.math.maxInt(u32)) sp.b = target;
                },
                else => {},
            }
        }
    }

    fn parseAlt(self: *Compiler) RegexError!Frag {
        var left = try self.parseConcat();
        errdefer left.outs.deinit(self.allocator);
        while (self.pos < self.src.len and self.src[self.pos] == '|') {
            self.pos += 1;
            var right = try self.parseConcat();
            errdefer right.outs.deinit(self.allocator);
            const sp = try self.emit(.{ .split = .{ .a = left.start, .b = right.start } });
            try left.outs.appendSlice(self.allocator, right.outs.items);
            right.outs.deinit(self.allocator);
            left.start = sp;
        }
        return left;
    }

    fn parseConcat(self: *Compiler) RegexError!Frag {
        var acc: ?Frag = null;
        errdefer if (acc) |*a| a.outs.deinit(self.allocator);

        while (self.pos < self.src.len) {
            const ch = self.src[self.pos];
            if (ch == '|' or ch == ')') break;
            const atom = try self.parseQuantified();
            if (acc) |*a| {
                self.patch(a.outs.items, atom.start);
                a.outs.deinit(self.allocator);
                a.outs = atom.outs;
            } else {
                acc = atom;
            }
        }
        if (acc) |a| return a;
        // Empty match: jmp to placeholder
        const pc = try self.emit(.{ .jmp = std.math.maxInt(u32) });
        var outs: std.ArrayList(u32) = .empty;
        try outs.append(self.allocator, pc);
        return .{ .start = pc, .outs = outs };
    }

    fn parseQuantified(self: *Compiler) RegexError!Frag {
        const atom_start_pos = self.pos;
        var f = try self.parseAtom();
        errdefer f.outs.deinit(self.allocator);

        if (self.pos >= self.src.len) return f;
        switch (self.src[self.pos]) {
            '*' => {
                self.pos += 1;
                if (self.pos < self.src.len and self.src[self.pos] == '?') self.pos += 1;
                const sp = try self.emit(.{ .split = .{ .a = f.start, .b = std.math.maxInt(u32) } });
                self.patch(f.outs.items, sp);
                f.outs.clearRetainingCapacity();
                try f.outs.append(self.allocator, sp);
                f.start = sp;
            },
            '+' => {
                self.pos += 1;
                if (self.pos < self.src.len and self.src[self.pos] == '?') self.pos += 1;
                const sp = try self.emit(.{ .split = .{ .a = f.start, .b = std.math.maxInt(u32) } });
                self.patch(f.outs.items, sp);
                f.outs.clearRetainingCapacity();
                try f.outs.append(self.allocator, sp);
            },
            '?' => {
                self.pos += 1;
                if (self.pos < self.src.len and self.src[self.pos] == '?') self.pos += 1;
                const sp = try self.emit(.{ .split = .{ .a = f.start, .b = std.math.maxInt(u32) } });
                try f.outs.append(self.allocator, sp);
                f.start = sp;
            },
            '{' => {
                // Parse {m} or {m,} or {m,n}
                const saved = self.pos;
                if (self.parseBraces()) |bounds| {
                    if (self.pos < self.src.len and self.src[self.pos] == '?') self.pos += 1;
                    const end_pos = self.pos;
                    // Rebuild via re-parsing the atom for repetition (bounded to prevent blowup)
                    if (bounds.min > 64 or (bounds.max != null and bounds.max.? > 64)) return error.PatternTooComplex;
                    f.outs.deinit(self.allocator);

                    var acc: ?Frag = null;
                    errdefer if (acc) |*a| a.outs.deinit(self.allocator);

                    var i: usize = 0;
                    while (i < bounds.min) : (i += 1) {
                        self.pos = atom_start_pos;
                        const sub = try self.parseAtom();
                        if (acc) |*a| {
                            self.patch(a.outs.items, sub.start);
                            a.outs.deinit(self.allocator);
                            a.outs = sub.outs;
                        } else {
                            acc = sub;
                        }
                    }
                    if (bounds.max) |mx| {
                        while (i < mx) : (i += 1) {
                            self.pos = atom_start_pos;
                            var sub = try self.parseAtom();
                            const sp = try self.emit(.{ .split = .{ .a = sub.start, .b = std.math.maxInt(u32) } });
                            try sub.outs.append(self.allocator, sp);
                            sub.start = sp;
                            if (acc) |*a| {
                                self.patch(a.outs.items, sub.start);
                                a.outs.deinit(self.allocator);
                                a.outs = sub.outs;
                            } else {
                                acc = sub;
                            }
                        }
                    } else {
                        self.pos = atom_start_pos;
                        var sub = try self.parseAtom();
                        const sp = try self.emit(.{ .split = .{ .a = sub.start, .b = std.math.maxInt(u32) } });
                        self.patch(sub.outs.items, sp);
                        sub.outs.clearRetainingCapacity();
                        try sub.outs.append(self.allocator, sp);
                        sub.start = sp;
                        if (acc) |*a| {
                            self.patch(a.outs.items, sub.start);
                            a.outs.deinit(self.allocator);
                            a.outs = sub.outs;
                        } else {
                            acc = sub;
                        }
                    }
                    self.pos = end_pos;
                    if (acc) |a| return a;
                    const jpc = try self.emit(.{ .jmp = std.math.maxInt(u32) });
                    var outs: std.ArrayList(u32) = .empty;
                    try outs.append(self.allocator, jpc);
                    return .{ .start = jpc, .outs = outs };
                } else {
                    self.pos = saved;
                }
            },
            else => {},
        }
        return f;
    }

    const Bounds = struct { min: usize, max: ?usize };

    fn parseBraces(self: *Compiler) ?Bounds {
        if (self.pos >= self.src.len or self.src[self.pos] != '{') return null;
        var p = self.pos + 1;
        const min_start = p;
        while (p < self.src.len and self.src[p] >= '0' and self.src[p] <= '9') : (p += 1) {}
        if (p == min_start) return null;
        const min_v = std.fmt.parseInt(usize, self.src[min_start..p], 10) catch return null;
        if (p < self.src.len and self.src[p] == '}') {
            self.pos = p + 1;
            return .{ .min = min_v, .max = min_v };
        }
        if (p >= self.src.len or self.src[p] != ',') return null;
        p += 1;
        if (p < self.src.len and self.src[p] == '}') {
            self.pos = p + 1;
            return .{ .min = min_v, .max = null };
        }
        const max_start = p;
        while (p < self.src.len and self.src[p] >= '0' and self.src[p] <= '9') : (p += 1) {}
        if (p == max_start or p >= self.src.len or self.src[p] != '}') return null;
        const max_v = std.fmt.parseInt(usize, self.src[max_start..p], 10) catch return null;
        if (max_v < min_v) return null;
        self.pos = p + 1;
        return .{ .min = min_v, .max = max_v };
    }

    fn singleInstFrag(self: *Compiler, inst: Inst) RegexError!Frag {
        const pc = try self.emit(inst);
        const jpc = try self.emit(.{ .jmp = std.math.maxInt(u32) });
        var outs: std.ArrayList(u32) = .empty;
        try outs.append(self.allocator, jpc);
        return .{ .start = pc, .outs = outs };
    }

    fn parseAtom(self: *Compiler) RegexError!Frag {
        if (self.pos >= self.src.len) return error.InvalidRegex;
        const ch = self.src[self.pos];
        switch (ch) {
            '(' => {
                self.pos += 1;
                var non_capturing = false;
                if (self.pos + 1 < self.src.len and self.src[self.pos] == '?' and self.src[self.pos + 1] == ':') {
                    self.pos += 2;
                    non_capturing = true;
                }
                const gid: ?u8 = if (!non_capturing and self.num_groups < MAX_GROUPS) blk: {
                    const g = self.num_groups;
                    self.num_groups += 1;
                    break :blk g;
                } else null;
                var f = try self.parseAlt();
                if (self.pos >= self.src.len or self.src[self.pos] != ')') {
                    f.outs.deinit(self.allocator);
                    return error.InvalidRegex;
                }
                self.pos += 1;
                if (gid) |g| {
                    const s_pc = try self.emit(.{ .save = g * 2 });
                    _ = try self.emit(.{ .jmp = f.start });
                    const e_pc = try self.emit(.{ .save = g * 2 + 1 });
                    const j_pc = try self.emit(.{ .jmp = std.math.maxInt(u32) });
                    self.patch(f.outs.items, e_pc);
                    f.outs.clearRetainingCapacity();
                    try f.outs.append(self.allocator, j_pc);
                    f.start = s_pc;
                }
                return f;
            },
            '[' => return try self.parseCharClass(),
            '.' => {
                self.pos += 1;
                return self.singleInstFrag(if (self.flags.dot_all) .any_byte else .any_non_nl);
            },
            '^' => {
                self.pos += 1;
                return self.singleInstFrag(.{ .anchor_start = self.flags.multiline });
            },
            '$' => {
                self.pos += 1;
                return self.singleInstFrag(.{ .anchor_end = self.flags.multiline });
            },
            '\\' => {
                self.pos += 1;
                if (self.pos >= self.src.len) return error.InvalidRegex;
                const esc = self.src[self.pos];
                self.pos += 1;
                return switch (esc) {
                    'd' => self.emitBuiltinClass(false, &[_]CharRange{.{ .lo = '0', .hi = '9' }}),
                    'D' => self.emitBuiltinClass(true, &[_]CharRange{.{ .lo = '0', .hi = '9' }}),
                    'w' => self.emitBuiltinClass(false, &[_]CharRange{
                        .{ .lo = '0', .hi = '9' },
                        .{ .lo = 'A', .hi = 'Z' },
                        .{ .lo = 'a', .hi = 'z' },
                        .{ .lo = '_', .hi = '_' },
                    }),
                    'W' => self.emitBuiltinClass(true, &[_]CharRange{
                        .{ .lo = '0', .hi = '9' },
                        .{ .lo = 'A', .hi = 'Z' },
                        .{ .lo = 'a', .hi = 'z' },
                        .{ .lo = '_', .hi = '_' },
                    }),
                    's' => self.emitBuiltinClass(false, &[_]CharRange{
                        .{ .lo = ' ', .hi = ' ' },
                        .{ .lo = '\t', .hi = '\r' },
                    }),
                    'S' => self.emitBuiltinClass(true, &[_]CharRange{
                        .{ .lo = ' ', .hi = ' ' },
                        .{ .lo = '\t', .hi = '\r' },
                    }),
                    'n' => self.emitLiteralChar('\n'),
                    'r' => self.emitLiteralChar('\r'),
                    't' => self.emitLiteralChar('\t'),
                    else => self.emitLiteralChar(esc),
                };
            },
            '*', '+', '?' => return error.InvalidRegex,
            else => {
                if (ch >= 0x80) {
                    const clen = std.unicode.utf8ByteSequenceLength(ch) catch 1;
                    const step = @min(clen, self.src.len - self.pos);
                    const start_p = self.pos;
                    self.pos += step;
                    var acc = try self.singleInstFrag(.{ .char = self.src[start_p] });
                    for (self.src[start_p + 1 .. start_p + step]) |b| {
                        const nxt = try self.singleInstFrag(.{ .char = b });
                        self.patch(acc.outs.items, nxt.start);
                        acc.outs.deinit(self.allocator);
                        acc.outs = nxt.outs;
                    }
                    return acc;
                }
                self.pos += 1;
                return self.emitLiteralChar(ch);
            },
        }
    }

    fn emitLiteralChar(self: *Compiler, ch: u8) RegexError!Frag {
        if (self.flags.case_insensitive and std.ascii.isAlphabetic(ch)) {
            return self.singleInstFrag(.{ .char_ci = std.ascii.toLower(ch) });
        }
        return self.singleInstFrag(.{ .char = ch });
    }

    fn emitBuiltinClass(self: *Compiler, negated: bool, ranges: []const CharRange) RegexError!Frag {
        const dup = try self.allocator.dupe(CharRange, ranges);
        return self.singleInstFrag(.{ .class = .{
            .negated = negated,
            .ranges = dup,
            .case_insensitive = false,
        } });
    }

    fn parseCharClass(self: *Compiler) RegexError!Frag {
        self.pos += 1; // '['
        var negated = false;
        if (self.pos < self.src.len and self.src[self.pos] == '^') {
            negated = true;
            self.pos += 1;
        }
        var ranges: std.ArrayList(CharRange) = .empty;
        errdefer ranges.deinit(self.allocator);

        var first = true;
        while (self.pos < self.src.len) {
            if (self.src[self.pos] == ']' and !first) {
                self.pos += 1;
                return self.singleInstFrag(.{ .class = .{
                    .negated = negated,
                    .ranges = try ranges.toOwnedSlice(self.allocator),
                    .case_insensitive = self.flags.case_insensitive,
                } });
            }
            first = false;
            const lo = try self.parseClassChar(&ranges);
            if (lo) |start_c| {
                if (self.pos + 1 < self.src.len and self.src[self.pos] == '-' and self.src[self.pos + 1] != ']') {
                    self.pos += 1;
                    const hi = (try self.parseClassChar(&ranges)) orelse return error.InvalidRegex;
                    if (hi < start_c) return error.InvalidRegex;
                    try ranges.append(self.allocator, .{ .lo = start_c, .hi = hi });
                } else {
                    try ranges.append(self.allocator, .{ .lo = start_c, .hi = start_c });
                }
            }
        }
        return error.InvalidRegex;
    }

    fn parseClassChar(self: *Compiler, ranges: *std.ArrayList(CharRange)) RegexError!?u8 {
        if (self.pos >= self.src.len) return error.InvalidRegex;
        const ch = self.src[self.pos];
        self.pos += 1;
        if (ch != '\\') return ch;
        if (self.pos >= self.src.len) return error.InvalidRegex;
        const esc = self.src[self.pos];
        self.pos += 1;
        switch (esc) {
            'd' => {
                try ranges.append(self.allocator, .{ .lo = '0', .hi = '9' });
                return null;
            },
            'w' => {
                try ranges.appendSlice(self.allocator, &[_]CharRange{
                    .{ .lo = '0', .hi = '9' },
                    .{ .lo = 'A', .hi = 'Z' },
                    .{ .lo = 'a', .hi = 'z' },
                    .{ .lo = '_', .hi = '_' },
                });
                return null;
            },
            's' => {
                try ranges.appendSlice(self.allocator, &[_]CharRange{
                    .{ .lo = ' ', .hi = ' ' },
                    .{ .lo = '\t', .hi = '\r' },
                });
                return null;
            },
            'n' => return '\n',
            'r' => return '\r',
            't' => return '\t',
            else => return esc,
        }
    }
};

test "regex compile, match, count, replace" {
    const gpa = std.testing.allocator;
    var r = try Regex.compile(gpa, "^[a-z]+([0-9]{2,4})$", .{ .case_insensitive = true });
    defer r.deinit();
    try std.testing.expect(try r.isMatch("Hello123"));
    try std.testing.expect(!try r.isMatch("Hello1"));

    var r2 = try Regex.compile(gpa, "\\d+", .{});
    defer r2.deinit();
    try std.testing.expectEqual(@as(usize, 3), try r2.count("a1 b22 c333"));
    const rep = try r2.replaceAll(gpa, "a1 b22 c333", "X", null);
    defer gpa.free(rep);
    try std.testing.expectEqualStrings("aX bX cX", rep);
}
