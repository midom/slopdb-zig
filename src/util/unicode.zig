const std = @import("std");

pub const NormForm = enum {
    nfc,
    nfd,
    nfkc,
    nfkd,
};

/// Returns the number of UTF-8 codepoints (counting invalid bytes as 1 replacement rune, matching Go utf8.RuneCountInString).
pub fn runeCount(s: []const u8) usize {
    var count: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch {
            count += 1;
            i += 1;
            continue;
        };
        if (i + len > s.len) {
            count += 1;
            i += 1;
            continue;
        }
        _ = std.unicode.utf8Decode(s[i .. i + len]) catch {
            count += 1;
            i += 1;
            continue;
        };
        count += 1;
        i += len;
    }
    return count;
}

/// Truncates `s` to at most `max_runes` UTF-8 codepoints.
pub fn truncateRunes(s: []const u8, max_runes: usize) []const u8 {
    var count: usize = 0;
    var i: usize = 0;
    while (i < s.len and count < max_runes) {
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch {
            i += 1;
            count += 1;
            continue;
        };
        if (i + len > s.len) {
            i += 1;
            count += 1;
            continue;
        }
        i += len;
        count += 1;
    }
    return s[0..i];
}

/// Terminal display width (ASCII printable = 1, combining marks = 0, CJK wide = 2).
pub fn displayWidth(s: []const u8) usize {
    var width: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch {
            width += 1;
            i += 1;
            continue;
        };
        if (i + len > s.len) {
            width += 1;
            i += 1;
            continue;
        }
        const cp = std.unicode.utf8Decode(s[i .. i + len]) catch {
            width += 1;
            i += 1;
            continue;
        };
        i += len;
        if (cp < 0x20 or cp == 0x7f) continue;
        if (isCombiningMark(cp)) continue;
        if (isWideRune(cp)) {
            width += 2;
        } else {
            width += 1;
        }
    }
    return width;
}

pub fn isCombiningMark(cp: u21) bool {
    return (cp >= 0x0300 and cp <= 0x036F) or
        (cp >= 0x1AB0 and cp <= 0x1AFF) or
        (cp >= 0x1DC0 and cp <= 0x1DFF) or
        (cp >= 0x20D0 and cp <= 0x20FF) or
        (cp >= 0xFE20 and cp <= 0xFE2F);
}

fn isWideRune(cp: u21) bool {
    return (cp >= 0x1100 and cp <= 0x115F) or
        (cp >= 0x2E80 and cp <= 0xA4CF and cp != 0x303F) or
        (cp >= 0xAC00 and cp <= 0xD7A3) or
        (cp >= 0xF900 and cp <= 0xFAFF) or
        (cp >= 0xFE10 and cp <= 0xFE19) or
        (cp >= 0xFE30 and cp <= 0xFE6F) or
        (cp >= 0xFF00 and cp <= 0xFF60) or
        (cp >= 0xFFE0 and cp <= 0xFFE6) or
        (cp >= 0x20000 and cp <= 0x2FFFD) or
        (cp >= 0x30000 and cp <= 0x3FFFD);
}

pub fn toLowerRune(cp: u21) u21 {
    if (cp >= 'A' and cp <= 'Z') return cp + 32;
    if (cp >= 0x00C0 and cp <= 0x00D6) return cp + 32;
    if (cp >= 0x00D8 and cp <= 0x00DE) return cp + 32;
    if (cp >= 0x0100 and cp <= 0x012E and (cp & 1) == 0) return cp + 1;
    if (cp >= 0x0132 and cp <= 0x0136 and (cp & 1) == 0) return cp + 1;
    if (cp >= 0x0139 and cp <= 0x0147 and (cp & 1) == 1) return cp + 1;
    if (cp >= 0x014A and cp <= 0x0176 and (cp & 1) == 0) return cp + 1;
    if (cp == 0x0178) return 0x00FF;
    if (cp >= 0x0179 and cp <= 0x017D and (cp & 1) == 1) return cp + 1;
    // Greek uppercase
    if (cp >= 0x0391 and cp <= 0x03A1) return cp + 32;
    if (cp >= 0x03A3 and cp <= 0x03AB) return cp + 32;
    // Cyrillic uppercase
    if (cp >= 0x0410 and cp <= 0x042F) return cp + 32;
    if (cp >= 0x0401 and cp <= 0x040F) return cp + 0x50;
    return cp;
}

pub fn toUpperRune(cp: u21) u21 {
    if (cp >= 'a' and cp <= 'z') return cp - 32;
    if (cp >= 0x00E0 and cp <= 0x00F6) return cp - 32;
    if (cp >= 0x00F8 and cp <= 0x00FE) return cp - 32;
    if (cp >= 0x0101 and cp <= 0x012F and (cp & 1) == 1) return cp - 1;
    if (cp >= 0x0133 and cp <= 0x0137 and (cp & 1) == 1) return cp - 1;
    if (cp >= 0x013A and cp <= 0x0148 and (cp & 1) == 0) return cp - 1;
    if (cp >= 0x014B and cp <= 0x0177 and (cp & 1) == 1) return cp - 1;
    if (cp == 0x00FF) return 0x0178;
    if (cp >= 0x017A and cp <= 0x017E and (cp & 1) == 0) return cp - 1;
    // Greek lowercase
    if (cp >= 0x03B1 and cp <= 0x03C1) return cp - 32;
    if (cp >= 0x03C3 and cp <= 0x03CB) return cp - 32;
    if (cp == 0x03C2) return 0x03A3; // final sigma
    // Cyrillic lowercase
    if (cp >= 0x0430 and cp <= 0x044F) return cp - 32;
    if (cp >= 0x0451 and cp <= 0x045F) return cp - 0x50;
    return cp;
}

pub fn toLowerUtf8(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] < 0x80) {
            try out.append(allocator, std.ascii.toLower(s[i]));
            i += 1;
            continue;
        }
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch {
            try out.append(allocator, s[i]);
            i += 1;
            continue;
        };
        if (i + len > s.len) {
            try out.append(allocator, s[i]);
            i += 1;
            continue;
        }
        const cp = std.unicode.utf8Decode(s[i .. i + len]) catch {
            try out.append(allocator, s[i]);
            i += 1;
            continue;
        };
        i += len;
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(toLowerRune(cp), &buf) catch unreachable;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return try out.toOwnedSlice(allocator);
}

pub fn toUpperUtf8(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] < 0x80) {
            try out.append(allocator, std.ascii.toUpper(s[i]));
            i += 1;
            continue;
        }
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch {
            try out.append(allocator, s[i]);
            i += 1;
            continue;
        };
        if (i + len > s.len) {
            try out.append(allocator, s[i]);
            i += 1;
            continue;
        }
        const cp = std.unicode.utf8Decode(s[i .. i + len]) catch {
            try out.append(allocator, s[i]);
            i += 1;
            continue;
        };
        i += len;
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(toUpperRune(cp), &buf) catch unreachable;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return try out.toOwnedSlice(allocator);
}

const DecompEntry = struct { cp: u21, base: u21, comb: u21 };

// Core Latin-1 & Latin Extended-A canonical decompositions (base + combining mark)
const canonical_decomps = [_]DecompEntry{
    .{ .cp = 0x00C0, .base = 'A', .comb = 0x0300 }, .{ .cp = 0x00C1, .base = 'A', .comb = 0x0301 },
    .{ .cp = 0x00C2, .base = 'A', .comb = 0x0302 }, .{ .cp = 0x00C3, .base = 'A', .comb = 0x0303 },
    .{ .cp = 0x00C4, .base = 'A', .comb = 0x0308 }, .{ .cp = 0x00C5, .base = 'A', .comb = 0x030A },
    .{ .cp = 0x00C7, .base = 'C', .comb = 0x0327 }, .{ .cp = 0x00C8, .base = 'E', .comb = 0x0300 },
    .{ .cp = 0x00C9, .base = 'E', .comb = 0x0301 }, .{ .cp = 0x00CA, .base = 'E', .comb = 0x0302 },
    .{ .cp = 0x00CB, .base = 'E', .comb = 0x0308 }, .{ .cp = 0x00CC, .base = 'I', .comb = 0x0300 },
    .{ .cp = 0x00CD, .base = 'I', .comb = 0x0301 }, .{ .cp = 0x00CE, .base = 'I', .comb = 0x0302 },
    .{ .cp = 0x00CF, .base = 'I', .comb = 0x0308 }, .{ .cp = 0x00D1, .base = 'N', .comb = 0x0303 },
    .{ .cp = 0x00D2, .base = 'O', .comb = 0x0300 }, .{ .cp = 0x00D3, .base = 'O', .comb = 0x0301 },
    .{ .cp = 0x00D4, .base = 'O', .comb = 0x0302 }, .{ .cp = 0x00D5, .base = 'O', .comb = 0x0303 },
    .{ .cp = 0x00D6, .base = 'O', .comb = 0x0308 }, .{ .cp = 0x00D9, .base = 'U', .comb = 0x0300 },
    .{ .cp = 0x00DA, .base = 'U', .comb = 0x0301 }, .{ .cp = 0x00DB, .base = 'U', .comb = 0x0302 },
    .{ .cp = 0x00DC, .base = 'U', .comb = 0x0308 }, .{ .cp = 0x00DD, .base = 'Y', .comb = 0x0301 },
    .{ .cp = 0x00E0, .base = 'a', .comb = 0x0300 }, .{ .cp = 0x00E1, .base = 'a', .comb = 0x0301 },
    .{ .cp = 0x00E2, .base = 'a', .comb = 0x0302 }, .{ .cp = 0x00E3, .base = 'a', .comb = 0x0303 },
    .{ .cp = 0x00E4, .base = 'a', .comb = 0x0308 }, .{ .cp = 0x00E5, .base = 'a', .comb = 0x030A },
    .{ .cp = 0x00E7, .base = 'c', .comb = 0x0327 }, .{ .cp = 0x00E8, .base = 'e', .comb = 0x0300 },
    .{ .cp = 0x00E9, .base = 'e', .comb = 0x0301 }, .{ .cp = 0x00EA, .base = 'e', .comb = 0x0302 },
    .{ .cp = 0x00EB, .base = 'e', .comb = 0x0308 }, .{ .cp = 0x00EC, .base = 'i', .comb = 0x0300 },
    .{ .cp = 0x00ED, .base = 'i', .comb = 0x0301 }, .{ .cp = 0x00EE, .base = 'i', .comb = 0x0302 },
    .{ .cp = 0x00EF, .base = 'i', .comb = 0x0308 }, .{ .cp = 0x00F1, .base = 'n', .comb = 0x0303 },
    .{ .cp = 0x00F2, .base = 'o', .comb = 0x0300 }, .{ .cp = 0x00F3, .base = 'o', .comb = 0x0301 },
    .{ .cp = 0x00F4, .base = 'o', .comb = 0x0302 }, .{ .cp = 0x00F5, .base = 'o', .comb = 0x0303 },
    .{ .cp = 0x00F6, .base = 'o', .comb = 0x0308 }, .{ .cp = 0x00F9, .base = 'u', .comb = 0x0300 },
    .{ .cp = 0x00FA, .base = 'u', .comb = 0x0301 }, .{ .cp = 0x00FB, .base = 'u', .comb = 0x0302 },
    .{ .cp = 0x00FC, .base = 'u', .comb = 0x0308 }, .{ .cp = 0x00FD, .base = 'y', .comb = 0x0301 },
    .{ .cp = 0x00FF, .base = 'y', .comb = 0x0308 }, .{ .cp = 0x0100, .base = 'A', .comb = 0x0304 },
    .{ .cp = 0x0101, .base = 'a', .comb = 0x0304 }, .{ .cp = 0x0102, .base = 'A', .comb = 0x0306 },
    .{ .cp = 0x0103, .base = 'a', .comb = 0x0306 }, .{ .cp = 0x0104, .base = 'A', .comb = 0x0328 },
    .{ .cp = 0x0105, .base = 'a', .comb = 0x0328 }, .{ .cp = 0x0106, .base = 'C', .comb = 0x0301 },
    .{ .cp = 0x0107, .base = 'c', .comb = 0x0301 }, .{ .cp = 0x010C, .base = 'C', .comb = 0x030C },
    .{ .cp = 0x010D, .base = 'c', .comb = 0x030C }, .{ .cp = 0x0118, .base = 'E', .comb = 0x0328 },
    .{ .cp = 0x0119, .base = 'e', .comb = 0x0328 }, .{ .cp = 0x011A, .base = 'E', .comb = 0x030C },
    .{ .cp = 0x011B, .base = 'e', .comb = 0x030C }, .{ .cp = 0x015A, .base = 'S', .comb = 0x0301 },
    .{ .cp = 0x015B, .base = 's', .comb = 0x0301 }, .{ .cp = 0x0160, .base = 'S', .comb = 0x030C },
    .{ .cp = 0x0161, .base = 's', .comb = 0x030C }, .{ .cp = 0x0179, .base = 'Z', .comb = 0x0301 },
    .{ .cp = 0x017A, .base = 'z', .comb = 0x0301 }, .{ .cp = 0x017B, .base = 'Z', .comb = 0x0307 },
    .{ .cp = 0x017C, .base = 'z', .comb = 0x0307 }, .{ .cp = 0x017D, .base = 'Z', .comb = 0x030C },
    .{ .cp = 0x017E, .base = 'z', .comb = 0x030C }, .{ .cp = 0x212B, .base = 'A', .comb = 0x030A },
};

fn findDecomp(cp: u21) ?DecompEntry {
    for (canonical_decomps) |e| {
        if (e.cp == cp) return e;
    }
    return null;
}

fn findCompose(base: u21, comb: u21) ?u21 {
    for (canonical_decomps) |e| {
        if (e.base == base and e.comb == comb and e.cp != 0x212B) return e.cp;
    }
    return null;
}

fn decomposeCompat(out: *std.ArrayList(u21), allocator: std.mem.Allocator, cp: u21, compat: bool) !void {
    if (compat) {
        // Fullwidth ASCII (U+FF01..U+FF5E -> U+0021..U+007E) & ideographic space
        if (cp >= 0xFF01 and cp <= 0xFF5E) {
            try out.append(allocator, cp - 0xFEE0);
            return;
        }
        // Circled digits ①..⑨ (U+2460..U+2468 -> '1'..'9')
        if (cp >= 0x2460 and cp <= 0x2468) {
            try out.append(allocator, '1' + (cp - 0x2460));
            return;
        }
        if (cp == 0x3000 or cp == 0x00A0) {
            try out.append(allocator, ' ');
            return;
        }
        // Common compatibility ligatures & superscripts
        switch (cp) {
            0xFB00 => { try out.appendSlice(allocator, &[_]u21{ 'f', 'f' }); return; },
            0xFB01 => { try out.appendSlice(allocator, &[_]u21{ 'f', 'i' }); return; },
            0xFB02 => { try out.appendSlice(allocator, &[_]u21{ 'f', 'l' }); return; },
            0xFB03 => { try out.appendSlice(allocator, &[_]u21{ 'f', 'f', 'i' }); return; },
            0xFB04 => { try out.appendSlice(allocator, &[_]u21{ 'f', 'f', 'l' }); return; },
            0x00B2 => { try out.append(allocator, '2'); return; },
            0x00B3 => { try out.append(allocator, '3'); return; },
            0x00B9 => { try out.append(allocator, '1'); return; },
            0x2126 => { try out.append(allocator, 0x03A9); return; }, // Ohm -> Omega
            0x212A => { try out.append(allocator, 'K'); return; }, // Kelvin -> K
            else => {},
        }
    }
    if (findDecomp(cp)) |d| {
        try out.append(allocator, d.base);
        try out.append(allocator, d.comb);
        return;
    }
    try out.append(allocator, cp);
}

/// Normalizes valid UTF-8 text into NFC, NFD, NFKC, or NFKD (with optional Unicode case folding).
/// Invalid UTF-8 is returned unchanged bytewise, matching SlopDB semantics.
pub fn normalize(allocator: std.mem.Allocator, s: []const u8, form: NormForm, case_fold: bool) ![]u8 {
    if (!std.unicode.utf8ValidateSlice(s)) {
        return try allocator.dupe(u8, s);
    }

    const compat = (form == .nfkc or form == .nfkd);
    const compose = (form == .nfc or form == .nfkc);

    var cps: std.ArrayList(u21) = .empty;
    defer cps.deinit(allocator);

    var view = std.unicode.Utf8View.initUnchecked(s);
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        if (case_fold) {
            if (cp == 0x00DF or cp == 0x1E9E) {
                try cps.appendSlice(allocator, &[_]u21{ 's', 's' });
                continue;
            }
            try decomposeCompat(&cps, allocator, toLowerRune(cp), compat);
        } else {
            try decomposeCompat(&cps, allocator, cp, compat);
        }
    }

    if (case_fold) {
        for (cps.items) |*cp| cp.* = toLowerRune(cp.*);
    }

    // Re-compose adjacent (base, combining) pairs for NFC/NFKC
    if (compose and cps.items.len >= 2) {
        var dst: usize = 0;
        var src: usize = 0;
        while (src < cps.items.len) {
            if (src + 1 < cps.items.len) {
                if (findCompose(cps.items[src], cps.items[src + 1])) |composed| {
                    cps.items[dst] = composed;
                    dst += 1;
                    src += 2;
                    continue;
                }
            }
            cps.items[dst] = cps.items[src];
            dst += 1;
            src += 1;
        }
        cps.items.len = dst;
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (cps.items) |cp| {
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(cp, &buf) catch continue;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return try out.toOwnedSlice(allocator);
}

/// Case-folds + NFD-decomposes + strips combining marks (used for fulltext `fold` & accent-insensitive MySQL collations).
pub fn foldAccentInsensitive(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    if (!std.unicode.utf8ValidateSlice(s)) {
        return try allocator.dupe(u8, s);
    }
    var cps: std.ArrayList(u21) = .empty;
    defer cps.deinit(allocator);

    var view = std.unicode.Utf8View.initUnchecked(s);
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp == 0x00DF or cp == 0x1E9E) {
            try cps.appendSlice(allocator, &[_]u21{ 's', 's' });
            continue;
        }
        try decomposeCompat(&cps, allocator, toLowerRune(cp), false);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (cps.items) |cp| {
        const lower = toLowerRune(cp);
        if (isCombiningMark(lower)) continue;
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(lower, &buf) catch continue;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return try out.toOwnedSlice(allocator);
}

pub fn isUnicodeLetterOrDigit(cp: u21) bool {
    if ((cp >= 'a' and cp <= 'z') or (cp >= 'A' and cp <= 'Z') or (cp >= '0' and cp <= '9')) return true;
    if (cp >= 0x00C0 and cp <= 0x024F and cp != 0x00D7 and cp != 0x00F7) return true;
    if (cp >= 0x0370 and cp <= 0x052F) return true;
    if (cp >= 0x3040 and cp <= 0x9FFF) return true;
    if (cp >= 0xAC00 and cp <= 0xD7AF) return true;
    return false;
}

test "unicode normalization, folding, display width" {
    const gpa = std.testing.allocator;
    // "e\u0301" (NFD) vs "\u00e9" (NFC)
    const nfd_e = "e\xcc\x81";
    const nfc_e = "\xc3\xa9";

    const k1 = try normalize(gpa, nfd_e, .nfc, false);
    defer gpa.free(k1);
    const k2 = try normalize(gpa, nfc_e, .nfc, false);
    defer gpa.free(k2);
    try std.testing.expectEqualStrings(k2, k1);

    const folded = try foldAccentInsensitive(gpa, "Caf\xc3\xa9");
    defer gpa.free(folded);
    try std.testing.expectEqualStrings("cafe", folded);

    const compat = try normalize(gpa, "\xef\xac\x81le", .nfkc, true);
    defer gpa.free(compat);
    try std.testing.expectEqualStrings("file", compat);

    try std.testing.expectEqual(@as(usize, 4), runeCount("Caf\xc3\xa9"));
}
