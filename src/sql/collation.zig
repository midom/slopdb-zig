const std = @import("std");
const unicode = @import("../util/unicode.zig");

pub const Collation = enum {
    binary,
    nfc,
    nfd,
    nfkc,
    nfkd,
    nfc_ci,
    nfd_ci,
    nfkc_ci,
    nfkd_ci,
    utf8mb4_bin,
    utf8mb4_general_ci,
    utf8mb4_unicode_ci,
    utf8mb4_unicode_520_ci,
    utf8mb4_0900_ai_ci,

    pub fn parse(raw: []const u8) !Collation {
        var buf: [64]u8 = undefined;
        if (raw.len == 0 or raw.len > buf.len) return error.InvalidCollation;
        for (raw, 0..) |ch, i| buf[i] = std.ascii.toUpper(ch);
        const s = buf[0..raw.len];

        if (std.mem.eql(u8, s, "BINARY") or std.mem.eql(u8, s, "C") or std.mem.eql(u8, s, "POSIX")) return .binary;
        if (std.mem.eql(u8, s, "NFC")) return .nfc;
        if (std.mem.eql(u8, s, "NFD")) return .nfd;
        if (std.mem.eql(u8, s, "NFKC")) return .nfkc;
        if (std.mem.eql(u8, s, "NFKD")) return .nfkd;
        if (std.mem.eql(u8, s, "NFC_CI")) return .nfc_ci;
        if (std.mem.eql(u8, s, "NFD_CI")) return .nfd_ci;
        if (std.mem.eql(u8, s, "NFKC_CI")) return .nfkc_ci;
        if (std.mem.eql(u8, s, "NFKD_CI")) return .nfkd_ci;
        if (std.mem.eql(u8, s, "UTF8_BIN") or std.mem.eql(u8, s, "UTF8MB3_BIN") or std.mem.eql(u8, s, "UTF8MB4_BIN")) return .utf8mb4_bin;
        if (std.mem.eql(u8, s, "UTF8_GENERAL_CI") or std.mem.eql(u8, s, "UTF8MB3_GENERAL_CI") or std.mem.eql(u8, s, "UTF8MB4_GENERAL_CI")) return .utf8mb4_general_ci;
        if (std.mem.eql(u8, s, "UTF8_UNICODE_CI") or std.mem.eql(u8, s, "UTF8MB3_UNICODE_CI") or std.mem.eql(u8, s, "UTF8MB4_UNICODE_CI")) return .utf8mb4_unicode_ci;
        if (std.mem.eql(u8, s, "UTF8_UNICODE_520_CI") or std.mem.eql(u8, s, "UTF8MB3_UNICODE_520_CI") or std.mem.eql(u8, s, "UTF8MB4_UNICODE_520_CI")) return .utf8mb4_unicode_520_ci;
        if (std.mem.eql(u8, s, "UTF8MB4_0900_AI_CI") or std.mem.eql(u8, s, "UTF8MB4_0900_AS_CI")) return .utf8mb4_0900_ai_ci;
        return error.InvalidCollation;
    }

    pub fn name(self: Collation) []const u8 {
        return switch (self) {
            .binary => "BINARY",
            .nfc => "NFC",
            .nfd => "NFD",
            .nfkc => "NFKC",
            .nfkd => "NFKD",
            .nfc_ci => "NFC_CI",
            .nfd_ci => "NFD_CI",
            .nfkc_ci => "NFKC_CI",
            .nfkd_ci => "NFKD_CI",
            .utf8mb4_bin => "utf8mb4_bin",
            .utf8mb4_general_ci => "utf8mb4_general_ci",
            .utf8mb4_unicode_ci => "utf8mb4_unicode_ci",
            .utf8mb4_unicode_520_ci => "utf8mb4_unicode_520_ci",
            .utf8mb4_0900_ai_ci => "utf8mb4_0900_ai_ci",
        };
    }

    pub fn isBinary(self: Collation) bool {
        return self == .binary;
    }

    pub fn isPadSpace(self: Collation) bool {
        return switch (self) {
            .utf8mb4_bin, .utf8mb4_general_ci, .utf8mb4_unicode_ci, .utf8mb4_unicode_520_ci => true,
            else => false,
        };
    }

    /// Produces the normalized comparison/index key for `text`.
    pub fn key(self: Collation, allocator: std.mem.Allocator, text: []const u8) ![]u8 {
        var input = text;
        if (self.isPadSpace()) {
            while (input.len > 0 and input[input.len - 1] == ' ') {
                input = input[0 .. input.len - 1];
            }
        }
        return switch (self) {
            .binary, .utf8mb4_bin => try allocator.dupe(u8, input),
            .nfc => try unicode.normalize(allocator, input, .nfc, false),
            .nfd => try unicode.normalize(allocator, input, .nfd, false),
            .nfkc => try unicode.normalize(allocator, input, .nfkc, false),
            .nfkd => try unicode.normalize(allocator, input, .nfkd, false),
            .nfc_ci => try unicode.normalize(allocator, input, .nfc, true),
            .nfd_ci => try unicode.normalize(allocator, input, .nfd, true),
            .nfkc_ci => try unicode.normalize(allocator, input, .nfkc, true),
            .nfkd_ci => try unicode.normalize(allocator, input, .nfkd, true),
            .utf8mb4_general_ci => try mysqlGeneralCiKey(allocator, input),
            .utf8mb4_unicode_ci, .utf8mb4_unicode_520_ci, .utf8mb4_0900_ai_ci => try unicode.foldAccentInsensitive(allocator, input),
        };
    }

    /// MySQL `utf8mb4_general_ci` single-weight mapping (maps BMP Latin/Extended/Greek/Cyrillic,
    /// folds German `ß` to single `'S'` unlike `unicode_ci` which expands to `"ss"`).
    fn mysqlGeneralCiKey(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var i: usize = 0;
        while (i < input.len) {
            const len = std.unicode.utf8ByteSequenceLength(input[i]) catch {
                try out.append(allocator, std.ascii.toUpper(input[i]));
                i += 1;
                continue;
            };
            if (i + len > input.len) break;
            const cp = std.unicode.utf8Decode(input[i .. i + len]) catch {
                try out.append(allocator, std.ascii.toUpper(input[i]));
                i += 1;
                continue;
            };
            i += len;
            const w: u21 = switch (cp) {
                'a'...'z' => cp - 32,
                0x00DF => 'S', // MySQL utf8mb4_general_ci single-weight ß == 'S'
                0x00C0...0x00C5, 0x00E0...0x00E5 => 'A',
                0x00C7, 0x00E7 => 'C',
                0x00C8...0x00CB, 0x00E8...0x00EB => 'E',
                0x00CC...0x00CF, 0x00EC...0x00EF => 'I',
                0x00D1, 0x00F1 => 'N',
                0x00D2...0x00D6, 0x00D8, 0x00F2...0x00F6, 0x00F8 => 'O',
                0x00D9...0x00DC, 0x00F9...0x00FC => 'U',
                0x00DD, 0x00FD, 0x00FF => 'Y',
                0x03B1...0x03C9 => cp - 0x20, // Greek lowercase -> uppercase
                0x0430...0x044F => cp - 0x20, // Cyrillic lowercase -> uppercase
                else => cp,
            };
            var enc: [4]u8 = undefined;
            const elen = std.unicode.utf8Encode(w, &enc) catch continue;
            try out.appendSlice(allocator, enc[0..elen]);
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn compare(self: Collation, allocator: std.mem.Allocator, a: []const u8, b: []const u8) !std.math.Order {
        if (self == .binary) return std.mem.order(u8, a, b);
        const ka = try self.key(allocator, a);
        defer allocator.free(ka);
        const kb = try self.key(allocator, b);
        defer allocator.free(kb);
        return std.mem.order(u8, ka, kb);
    }

    /// SQL LIKE pattern matching (`%` matches 0+ chars, `_` matches 1 codepoint), with optional escape char.
    pub fn likeMatch(
        self: Collation,
        allocator: std.mem.Allocator,
        text: []const u8,
        pattern: []const u8,
        escape_char: ?u8,
        force_ci: bool,
    ) !bool {
        if (force_ci) {
            const ta = try unicode.toLowerUtf8(allocator, text);
            defer allocator.free(ta);
            const pa = try unicode.toLowerUtf8(allocator, pattern);
            defer allocator.free(pa);
            return likeMatchRaw(ta, pa, escape_char);
        }
        if (self == .binary) {
            // Default SQLite/Native LIKE is ASCII case-insensitive unless BINARY override is explicit
            return likeMatchRaw(text, pattern, escape_char);
        }
        const ta = try self.key(allocator, text);
        defer allocator.free(ta);
        const pa = try self.key(allocator, pattern);
        defer allocator.free(pa);
        return likeMatchRaw(ta, pa, escape_char);
    }
};

pub fn likeMatchRaw(text: []const u8, pattern: []const u8, escape_char: ?u8) bool {
    return likeRec(text, pattern, escape_char);
}

fn likeRec(text: []const u8, pat: []const u8, esc: ?u8) bool {
    var ti: usize = 0;
    var pi: usize = 0;
    var star_pi: ?usize = null;
    var star_ti: usize = 0;

    while (ti < text.len) {
        if (pi < pat.len) {
            if (esc) |e| {
                if (pat[pi] == e and pi + 1 < pat.len) {
                    if (text[ti] == pat[pi + 1]) {
                        ti += 1;
                        pi += 2;
                        continue;
                    }
                    if (star_pi) |sp| {
                        star_ti += 1;
                        ti = star_ti;
                        pi = sp;
                        continue;
                    }
                    return false;
                }
            }
            if (pat[pi] == '%') {
                pi += 1;
                star_pi = pi;
                star_ti = ti;
                continue;
            }
            if (pat[pi] == '_') {
                // Consume 1 UTF-8 codepoint from text
                const step = std.unicode.utf8ByteSequenceLength(text[ti]) catch 1;
                ti = @min(ti + step, text.len);
                pi += 1;
                continue;
            }
            if (pat[pi] == text[ti]) {
                ti += 1;
                pi += 1;
                continue;
            }
        }
        if (star_pi) |sp| {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
            continue;
        }
        return false;
    }

    while (pi < pat.len and pat[pi] == '%') : (pi += 1) {}
    return pi == pat.len;
}

/// SQLite GLOB matching (`*` matches 0+ chars, `?` matches 1 char, `[abc]` char class, case-sensitive).
pub fn globMatch(text: []const u8, pat: []const u8) bool {
    var ti: usize = 0;
    var pi: usize = 0;
    var star_pi: ?usize = null;
    var star_ti: usize = 0;

    while (ti < text.len) {
        if (pi < pat.len) {
            if (pat[pi] == '*') {
                pi += 1;
                star_pi = pi;
                star_ti = ti;
                continue;
            }
            if (pat[pi] == '?') {
                ti += 1;
                pi += 1;
                continue;
            }
            if (pat[pi] == '[') {
                if (matchGlobClass(pat[pi + 1 ..], text[ti])) |consumed| {
                    ti += 1;
                    pi += 1 + consumed;
                    continue;
                }
            }
            if (pat[pi] == text[ti]) {
                ti += 1;
                pi += 1;
                continue;
            }
        }
        if (star_pi) |sp| {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
            continue;
        }
        return false;
    }
    while (pi < pat.len and pat[pi] == '*') : (pi += 1) {}
    return pi == pat.len;
}

fn matchGlobClass(rest: []const u8, ch: u8) ?usize {
    var i: usize = 0;
    var negated = false;
    if (i < rest.len and (rest[i] == '^' or rest[i] == '!')) {
        negated = true;
        i += 1;
    }
    var matched = false;
    while (i < rest.len and rest[i] != ']') : (i += 1) {
        if (i + 2 < rest.len and rest[i + 1] == '-' and rest[i + 2] != ']') {
            if (ch >= rest[i] and ch <= rest[i + 2]) matched = true;
            i += 2;
        } else if (rest[i] == ch) {
            matched = true;
        }
    }
    if (i >= rest.len or rest[i] != ']') return null;
    if (negated) matched = !matched;
    return if (matched) i + 1 else null;
}

test "collations and LIKE/GLOB" {
    const gpa = std.testing.allocator;
    try std.testing.expectEqual(std.math.Order.eq, try Collation.utf8mb4_general_ci.compare(gpa, "Caf\xc3\xa9  ", "cafe"));
    try std.testing.expectEqual(std.math.Order.gt, try Collation.utf8mb4_0900_ai_ci.compare(gpa, "cafe ", "cafe"));
    try std.testing.expect(try Collation.nfc_ci.likeMatch(gpa, "Hello World", "hello%", null, false));
    try std.testing.expect(globMatch("file09.txt", "file[0-9]?.txt"));
}
