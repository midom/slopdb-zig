const std = @import("std");
const Managed = std.math.big.int.Managed;

pub const max_precision: u16 = 65;
pub const max_scale: u16 = 30;
pub const max_internal_digits: usize = 4096;

pub const DecimalError = error{
    InvalidDecimal,
    Overflow,
    DivisionByZero,
    OutOfMemory,
};

/// Exact base-10 decimal: value = coeff * 10^(-scale), where coeff is a signed arbitrary-precision integer.
pub const Decimal = struct {
    coeff: Managed,
    scale: i32,

    pub fn zero(allocator: std.mem.Allocator) !Decimal {
        return .{
            .coeff = try Managed.initSet(allocator, 0),
            .scale = 0,
        };
    }

    pub fn fromInt(allocator: std.mem.Allocator, v: i64) !Decimal {
        return .{
            .coeff = try Managed.initSet(allocator, v),
            .scale = 0,
        };
    }

    pub fn fromUint(allocator: std.mem.Allocator, v: u64) !Decimal {
        return .{
            .coeff = try Managed.initSet(allocator, v),
            .scale = 0,
        };
    }

    /// Exact IEEE-754 binary64 -> exact base-10 Decimal (so 0.5 == 0.500, while 0.1 != 0.100!).
    pub fn fromFloat(allocator: std.mem.Allocator, v: f64) DecimalError!Decimal {
        if (std.math.isNan(v) or std.math.isInf(v)) return error.InvalidDecimal;
        if (v == 0.0) return fromInt(allocator, 0);

        const bits: u64 = @bitCast(v);
        const neg = (bits >> 63) != 0;
        const exp_bits: u11 = @truncate(bits >> 52);
        const frac_bits: u52 = @truncate(bits);

        var mant: u64 = if (exp_bits == 0) frac_bits else (@as(u64, 1) << 52) | frac_bits;
        var exp2: i32 = if (exp_bits == 0) -1074 else @as(i32, exp_bits) - 1023 - 52;

        // Strip trailing factors of 2 from mantissa
        const tz: u6 = @intCast(@ctz(mant));
        mant >>= tz;
        exp2 += tz;

        var coeff = Managed.initSet(allocator, mant) catch return error.OutOfMemory;
        errdefer coeff.deinit();

        var scale: u32 = 0;
        if (exp2 > 0) {
            coeff.shiftLeft(&coeff, @intCast(exp2)) catch return error.OutOfMemory;
        } else if (exp2 < 0) {
            const k: u32 = @intCast(-exp2);
            scale = k;
            var five = Managed.initSet(allocator, 5) catch return error.OutOfMemory;
            defer five.deinit();
            var p5 = Managed.initSet(allocator, 1) catch return error.OutOfMemory;
            defer p5.deinit();
            var exp_rem = k;
            while (exp_rem > 0) : (exp_rem >>= 1) {
                if ((exp_rem & 1) != 0) p5.mul(&p5, &five) catch return error.OutOfMemory;
                if (exp_rem > 1) five.mul(&five, &five) catch return error.OutOfMemory;
            }
            coeff.mul(&coeff, &p5) catch return error.OutOfMemory;
        }
        if (neg) coeff.negate();
        return .{ .coeff = coeff, .scale = @intCast(scale) };
    }

    pub fn clone(self: *const Decimal, allocator: std.mem.Allocator) !Decimal {
        return .{
            .coeff = try self.coeff.cloneWithDifferentAllocator(allocator),
            .scale = self.scale,
        };
    }

    pub fn deinit(self: *Decimal) void {
        self.coeff.deinit();
    }

    pub fn isZero(self: *const Decimal) bool {
        return self.coeff.eqlZero();
    }

    pub fn isNegative(self: *const Decimal) bool {
        return !self.coeff.isPositive() and !self.coeff.eqlZero();
    }

    /// Parses decimal strings like "-123.45", "+.5", "1.5e-3", "0", "100.".
    pub fn parse(allocator: std.mem.Allocator, raw: []const u8) DecimalError!Decimal {
        const s = std.mem.trim(u8, raw, " \t\r\n");
        if (s.len == 0) return error.InvalidDecimal;

        var pos: usize = 0;
        var neg = false;
        if (s[pos] == '+') {
            pos += 1;
        } else if (s[pos] == '-') {
            neg = true;
            pos += 1;
        }
        if (pos >= s.len) return error.InvalidDecimal;

        var digits: std.ArrayList(u8) = .empty;
        defer digits.deinit(allocator);

        var saw_dot = false;
        var saw_digit = false;
        var frac_digits: i64 = 0;

        while (pos < s.len) : (pos += 1) {
            const ch = s[pos];
            if (ch >= '0' and ch <= '9') {
                saw_digit = true;
                if (digits.items.len > 0 or ch != '0') {
                    if (digits.items.len >= max_internal_digits) return error.Overflow;
                    try digits.append(allocator, ch);
                }
                if (saw_dot) frac_digits += 1;
            } else if (ch == '.' and !saw_dot) {
                saw_dot = true;
            } else if (ch == 'e' or ch == 'E') {
                pos += 1;
                break;
            } else {
                return error.InvalidDecimal;
            }
        }
        if (!saw_digit) return error.InvalidDecimal;

        var exp: i64 = 0;
        if (pos < s.len) {
            // Parse exponent
            var exp_neg = false;
            if (s[pos] == '+') {
                pos += 1;
            } else if (s[pos] == '-') {
                exp_neg = true;
                pos += 1;
            }
            if (pos >= s.len) return error.InvalidDecimal;
            while (pos < s.len) : (pos += 1) {
                const ch = s[pos];
                if (ch < '0' or ch > '9') return error.InvalidDecimal;
                exp = exp * 10 + (ch - '0');
                if (exp > 100000) return error.Overflow;
            }
            if (exp_neg) exp = -exp;
        }

        if (digits.items.len == 0) {
            // Zero value; keep scale >= 0 if fractional digits exist
            const eff_scale = frac_digits - exp;
            const sc: i32 = if (eff_scale > 0 and eff_scale <= max_internal_digits) @intCast(eff_scale) else 0;
            return .{
                .coeff = try Managed.initSet(allocator, 0),
                .scale = sc,
            };
        }

        const total_scale = frac_digits - exp;
        if (total_scale > @as(i64, max_internal_digits) or total_scale < -@as(i64, max_internal_digits)) {
            return error.Overflow;
        }

        if (total_scale < 0) {
            const zeros: usize = @intCast(-total_scale);
            if (digits.items.len + zeros > max_internal_digits) return error.Overflow;
            try digits.appendNTimes(allocator, '0', zeros);
        }

        var coeff = try Managed.init(allocator);
        errdefer coeff.deinit();
        coeff.setString(10, digits.items) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidDecimal,
        };
        if (neg and !coeff.eqlZero()) {
            coeff.negate();
        }
        return .{
            .coeff = coeff,
            .scale = if (total_scale > 0) @intCast(total_scale) else 0,
        };
    }

    pub fn toString(self: *const Decimal, allocator: std.mem.Allocator) ![]u8 {
        if (self.coeff.eqlZero()) {
            if (self.scale <= 0) return try allocator.dupe(u8, "0");
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.appendSlice(allocator, "0.");
            try out.appendNTimes(allocator, '0', @intCast(self.scale));
            return try out.toOwnedSlice(allocator);
        }

        const neg = self.isNegative();
        var abs_coeff = try self.coeff.cloneWithDifferentAllocator(allocator);
        defer abs_coeff.deinit();
        abs_coeff.abs();

        const raw_digits = try abs_coeff.toString(allocator, 10, .lower);
        defer allocator.free(raw_digits);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        if (neg) try out.append(allocator, '-');

        if (self.scale <= 0) {
            try out.appendSlice(allocator, raw_digits);
            if (self.scale < 0) {
                try out.appendNTimes(allocator, '0', @intCast(-self.scale));
            }
            return try out.toOwnedSlice(allocator);
        }

        const sc: usize = @intCast(self.scale);
        if (raw_digits.len <= sc) {
            try out.appendSlice(allocator, "0.");
            try out.appendNTimes(allocator, '0', sc - raw_digits.len);
            try out.appendSlice(allocator, raw_digits);
        } else {
            const split = raw_digits.len - sc;
            try out.appendSlice(allocator, raw_digits[0..split]);
            try out.append(allocator, '.');
            try out.appendSlice(allocator, raw_digits[split..]);
        }
        return try out.toOwnedSlice(allocator);
    }

    pub fn toFloat64(self: *const Decimal, allocator: std.mem.Allocator) !f64 {
        const s = try self.toString(allocator);
        defer allocator.free(s);
        return std.fmt.parseFloat(f64, s) catch error.Overflow;
    }

    pub fn toInt64(self: *const Decimal, allocator: std.mem.Allocator) !i64 {
        var rounded = try self.round(allocator, 0);
        defer rounded.deinit();
        return rounded.coeff.toInt(i64) catch error.Overflow;
    }

    pub fn toUint64(self: *const Decimal, allocator: std.mem.Allocator) !u64 {
        var rounded = try self.round(allocator, 0);
        defer rounded.deinit();
        return rounded.coeff.toInt(u64) catch error.Overflow;
    }

    fn pow10(allocator: std.mem.Allocator, exp: u32) !Managed {
        var res = try Managed.initSet(allocator, 1);
        errdefer res.deinit();
        var base = try Managed.initSet(allocator, 10);
        defer base.deinit();
        var e = exp;
        while (e > 0) : (e >>= 1) {
            if ((e & 1) != 0) {
                try res.mul(&res, &base);
            }
            if (e > 1) {
                try base.mul(&base, &base);
            }
        }
        return res;
    }

    pub fn compare(allocator: std.mem.Allocator, a: *const Decimal, b: *const Decimal) !std.math.Order {
        if (a.isZero() and b.isZero()) return .eq;
        if (a.isNegative() and !b.isNegative()) return .lt;
        if (!a.isNegative() and b.isNegative()) return .gt;

        if (a.scale == b.scale) {
            return a.coeff.order(b.coeff);
        }
        if (a.scale < b.scale) {
            var factor = try pow10(allocator, @intCast(b.scale - a.scale));
            defer factor.deinit();
            var scaled = try Managed.init(allocator);
            defer scaled.deinit();
            try scaled.mul(&a.coeff, &factor);
            return scaled.order(b.coeff);
        } else {
            var factor = try pow10(allocator, @intCast(a.scale - b.scale));
            defer factor.deinit();
            var scaled = try Managed.init(allocator);
            defer scaled.deinit();
            try scaled.mul(&b.coeff, &factor);
            return a.coeff.order(scaled);
        }
    }

    pub fn add(allocator: std.mem.Allocator, a: *const Decimal, b: *const Decimal) !Decimal {
        const target_scale = @max(a.scale, b.scale);
        var ac = try a.coeff.cloneWithDifferentAllocator(allocator);
        defer ac.deinit();
        var bc = try b.coeff.cloneWithDifferentAllocator(allocator);
        defer bc.deinit();

        if (a.scale < target_scale) {
            var f = try pow10(allocator, @intCast(target_scale - a.scale));
            defer f.deinit();
            try ac.mul(&ac, &f);
        }
        if (b.scale < target_scale) {
            var f = try pow10(allocator, @intCast(target_scale - b.scale));
            defer f.deinit();
            try bc.mul(&bc, &f);
        }
        var res = try Managed.init(allocator);
        errdefer res.deinit();
        try res.add(&ac, &bc);
        return .{ .coeff = res, .scale = target_scale };
    }

    pub fn sub(allocator: std.mem.Allocator, a: *const Decimal, b: *const Decimal) !Decimal {
        var neg_b = try b.clone(allocator);
        defer neg_b.deinit();
        if (!neg_b.coeff.eqlZero()) neg_b.coeff.negate();
        return add(allocator, a, &neg_b);
    }

    pub fn mul(allocator: std.mem.Allocator, a: *const Decimal, b: *const Decimal) !Decimal {
        var res = try Managed.init(allocator);
        errdefer res.deinit();
        try res.mul(&a.coeff, &b.coeff);
        return .{ .coeff = res, .scale = a.scale + b.scale };
    }

    /// Exact division with target scale (default MySQL/PG scale increment >= 4), half-away-from-zero rounding.
    pub fn div(allocator: std.mem.Allocator, a: *const Decimal, b: *const Decimal, result_scale: i32) DecimalError!Decimal {
        if (b.isZero()) return error.DivisionByZero;
        if (a.isZero()) {
            return .{ .coeff = try Managed.initSet(allocator, 0), .scale = @max(result_scale, 0) };
        }

        const neg = a.isNegative() != b.isNegative();
        var num = try a.coeff.cloneWithDifferentAllocator(allocator);
        defer num.deinit();
        num.abs();
        var den = try b.coeff.cloneWithDifferentAllocator(allocator);
        defer den.deinit();
        den.abs();

        // We want (a.coeff * 10^(-a.scale)) / (b.coeff * 10^(-b.scale)) * 10^result_scale
        // = (num / den) * 10^(result_scale + b.scale - a.scale)
        const shift = result_scale + b.scale - a.scale;
        if (shift > 0) {
            var f = try pow10(allocator, @intCast(shift));
            defer f.deinit();
            try num.mul(&num, &f);
        } else if (shift < 0) {
            var f = try pow10(allocator, @intCast(-shift));
            defer f.deinit();
            try den.mul(&den, &f);
        }

        var q = try Managed.init(allocator);
        errdefer q.deinit();
        var r = try Managed.init(allocator);
        defer r.deinit();
        try q.divTrunc(&r, &num, &den);

        // Half-away-from-zero: if 2*r >= den, increment q
        var two_r = try Managed.init(allocator);
        defer two_r.deinit();
        try two_r.add(&r, &r);
        if (two_r.order(den) != .lt) {
            var one = try Managed.initSet(allocator, 1);
            defer one.deinit();
            try q.add(&q, &one);
        }

        if (neg and !q.eqlZero()) q.negate();
        return .{ .coeff = q, .scale = @max(result_scale, 0) };
    }

    pub fn rem(allocator: std.mem.Allocator, a: *const Decimal, b: *const Decimal) DecimalError!Decimal {
        if (b.isZero()) return error.DivisionByZero;
        const target_scale = @max(a.scale, b.scale);
        var ac = try a.coeff.cloneWithDifferentAllocator(allocator);
        defer ac.deinit();
        var bc = try b.coeff.cloneWithDifferentAllocator(allocator);
        defer bc.deinit();
        if (a.scale < target_scale) {
            var f = try pow10(allocator, @intCast(target_scale - a.scale));
            defer f.deinit();
            try ac.mul(&ac, &f);
        }
        if (b.scale < target_scale) {
            var f = try pow10(allocator, @intCast(target_scale - b.scale));
            defer f.deinit();
            try bc.mul(&bc, &f);
        }
        var q = try Managed.init(allocator);
        defer q.deinit();
        var r = try Managed.init(allocator);
        errdefer r.deinit();
        try q.divTrunc(&r, &ac, &bc);
        return .{ .coeff = r, .scale = target_scale };
    }

    /// Half-away-from-zero rounding to `new_scale` decimal places (may be negative to round left of decimal point).
    pub fn round(self: *const Decimal, allocator: std.mem.Allocator, new_scale: i32) !Decimal {
        if (new_scale >= self.scale) {
            var c = try self.coeff.cloneWithDifferentAllocator(allocator);
            errdefer c.deinit();
            if (new_scale > self.scale) {
                var f = try pow10(allocator, @intCast(new_scale - self.scale));
                defer f.deinit();
                try c.mul(&c, &f);
            }
            return .{ .coeff = c, .scale = new_scale };
        }
        const drop: u32 = @intCast(self.scale - new_scale);
        const neg = self.isNegative();
        var abs_c = try self.coeff.cloneWithDifferentAllocator(allocator);
        defer abs_c.deinit();
        abs_c.abs();

        var f = try pow10(allocator, drop);
        defer f.deinit();
        var q = try Managed.init(allocator);
        errdefer q.deinit();
        var r = try Managed.init(allocator);
        defer r.deinit();
        try q.divTrunc(&r, &abs_c, &f);

        var two_r = try Managed.init(allocator);
        defer two_r.deinit();
        try two_r.add(&r, &r);
        if (two_r.order(f) != .lt) {
            var one = try Managed.initSet(allocator, 1);
            defer one.deinit();
            try q.add(&q, &one);
        }

        if (new_scale < 0) {
            var mul_back = try pow10(allocator, @intCast(-new_scale));
            defer mul_back.deinit();
            try q.mul(&q, &mul_back);
        }
        if (neg and !q.eqlZero()) q.negate();
        return .{ .coeff = q, .scale = @max(new_scale, 0) };
    }

    /// Rounds to `scale` and enforces DECIMAL(precision, scale) bounds.
    pub fn quantize(self: *const Decimal, allocator: std.mem.Allocator, precision: u16, scale: u16) DecimalError!Decimal {
        var r = try self.round(allocator, @intCast(scale));
        errdefer r.deinit();
        if (r.isZero()) return r;

        var abs_c = try r.coeff.cloneWithDifferentAllocator(allocator);
        defer abs_c.deinit();
        abs_c.abs();
        const digits = abs_c.toString(allocator, 10, .lower) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidDecimal,
        };
        defer allocator.free(digits);
        if (digits.len > precision) return error.Overflow;
        return r;
    }

    /// Truncates toward zero to `new_scale` decimal places.
    pub fn trunc(self: *const Decimal, allocator: std.mem.Allocator, new_scale: i32) !Decimal {
        if (new_scale >= self.scale) {
            return self.round(allocator, new_scale);
        }
        const drop: u32 = @intCast(self.scale - new_scale);
        var f = try pow10(allocator, drop);
        defer f.deinit();
        var q = try Managed.init(allocator);
        errdefer q.deinit();
        var r = try Managed.init(allocator);
        defer r.deinit();
        try q.divTrunc(&r, &self.coeff, &f);
        if (new_scale < 0) {
            var mul_back = try pow10(allocator, @intCast(-new_scale));
            defer mul_back.deinit();
            try q.mul(&q, &mul_back);
        }
        return .{ .coeff = q, .scale = @max(new_scale, 0) };
    }

    /// Produces SlopDB's exact order-preserving `decimalSortKey`:
    /// - Zero: [0x01]
    /// - Positive: [0x02] || (BE int32(exp) ^ (1<<31)) || trimmed_sig_digits || 0x00
    /// - Negative: [0x00] || bitwise_inverted(positive_payload)
    /// Equal numeric values with different scales (e.g. 1.0 and 1.00) yield identical keys!
    pub fn sortKey(self: *const Decimal, allocator: std.mem.Allocator) ![]u8 {
        if (self.isZero()) {
            const out = try allocator.alloc(u8, 1);
            out[0] = 0x01;
            return out;
        }
        const neg = self.isNegative();
        var abs_c = try self.coeff.cloneWithDifferentAllocator(allocator);
        defer abs_c.deinit();
        abs_c.abs();
        const digits = abs_c.toString(allocator, 10, .lower) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidDecimal,
        };
        defer allocator.free(digits);

        // Value is 0.<digits> * 10^(digits.len - scale) -> scientific exp = (digits.len - 1) - scale
        const exp: i32 = @as(i32, @intCast(digits.len)) - 1 - self.scale;
        var sig = digits;
        while (sig.len > 0 and sig[sig.len - 1] == '0') {
            sig = sig[0 .. sig.len - 1];
        }

        const out = try allocator.alloc(u8, 1 + 4 + sig.len + 1);
        out[0] = if (neg) 0x00 else 0x02;
        const biased: u32 = @as(u32, @bitCast(exp)) ^ (@as(u32, 1) << 31);
        std.mem.writeInt(u32, out[1..5], biased, .big);
        @memcpy(out[5 .. 5 + sig.len], sig);
        out[5 + sig.len] = 0x00;

        if (neg) {
            for (out[1..]) |*b| {
                b.* = ~b.*;
            }
        }
        return out;
    }
};

test "decimal arithmetic, rounding, quantize, and sortKey" {
    const gpa = std.testing.allocator;

    var a = try Decimal.parse(gpa, "123.450");
    defer a.deinit();
    var b = try Decimal.parse(gpa, "123.45");
    defer b.deinit();
    try std.testing.expectEqual(std.math.Order.eq, try Decimal.compare(gpa, &a, &b));

    const ka = try a.sortKey(gpa);
    defer gpa.free(ka);
    const kb = try b.sortKey(gpa);
    defer gpa.free(kb);
    try std.testing.expectEqualSlices(u8, ka, kb);

    // Ordering check: -100 < -1.5 < -0.01 < 0 < 0.01 < 1.5 < 100
    const strs = [_][]const u8{ "-100", "-1.5", "-0.01", "0", "0.01", "1.5", "100" };
    var prev: ?[]u8 = null;
    defer if (prev) |p| gpa.free(p);
    for (strs) |st| {
        var d = try Decimal.parse(gpa, st);
        defer d.deinit();
        const k = try d.sortKey(gpa);
        if (prev) |p| {
            try std.testing.expect(std.mem.order(u8, p, k) == .lt);
            gpa.free(p);
        }
        prev = k;
    }

    var x = try Decimal.parse(gpa, "10.00");
    defer x.deinit();
    var y = try Decimal.parse(gpa, "3");
    defer y.deinit();
    var q = try Decimal.div(gpa, &x, &y, 4);
    defer q.deinit();
    const qs = try q.toString(gpa);
    defer gpa.free(qs);
    try std.testing.expectEqualStrings("3.3333", qs);

    var r = try Decimal.parse(gpa, "2.5");
    defer r.deinit();
    var r0 = try r.round(gpa, 0);
    defer r0.deinit();
    const r0s = try r0.toString(gpa);
    defer gpa.free(r0s);
    try std.testing.expectEqualStrings("3", r0s);
}
