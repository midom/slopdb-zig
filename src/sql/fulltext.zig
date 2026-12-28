const std = @import("std");
const unicode = @import("../util/unicode.zig");
const ast = @import("ast.zig");
const json_mod = @import("../util/json.zig");

pub const TokenizerMode = enum { unicode_tok, whitespace };
pub const NormMode = enum { fold, lower, none };
pub const StopwordMode = enum { legacy, none, custom };
pub const RankingMode = enum { tf_idf, term_frequency, bm25f };

pub const Config = struct {
    tokenizer: TokenizerMode = .unicode_tok,
    normalization: NormMode = .fold,
    min_token_length: usize = 4,
    max_token_length: usize = 84,
    stopword_mode: StopwordMode = .legacy,
    custom_stopwords: std.ArrayList([]u8) = .empty,
    ranking: RankingMode = .tf_idf,
    field_weights: std.ArrayList(f64) = .empty,
    bm25_b: f64 = 0.75,
    bm25_k1: f64 = 1.2,

    pub fn deinit(self: *Config, allocator: std.mem.Allocator) void {
        for (self.custom_stopwords.items) |w| allocator.free(w);
        self.custom_stopwords.deinit(allocator);
        self.field_weights.deinit(allocator);
    }

    pub fn clone(self: *const Config, allocator: std.mem.Allocator) !Config {
        var sw: std.ArrayList([]u8) = .empty;
        for (self.custom_stopwords.items) |w| try sw.append(allocator, try allocator.dupe(u8, w));
        var fw: std.ArrayList(f64) = .empty;
        try fw.appendSlice(allocator, self.field_weights.items);
        return .{
            .tokenizer = self.tokenizer,
            .normalization = self.normalization,
            .min_token_length = self.min_token_length,
            .max_token_length = self.max_token_length,
            .stopword_mode = self.stopword_mode,
            .custom_stopwords = sw,
            .ranking = self.ranking,
            .field_weights = fw,
            .bm25_b = self.bm25_b,
            .bm25_k1 = self.bm25_k1,
        };
    }

    pub fn fromOptions(allocator: std.mem.Allocator, opts: []const ast.KeyValueOption) !Config {
        var cfg = Config{};
        errdefer cfg.deinit(allocator);

        for (opts) |kv| {
            if (std.ascii.eqlIgnoreCase(kv.key, "tokenizer")) {
                if (std.ascii.eqlIgnoreCase(kv.value, "unicode")) cfg.tokenizer = .unicode_tok else if (std.ascii.eqlIgnoreCase(kv.value, "whitespace")) cfg.tokenizer = .whitespace else return error.InvalidFulltextOption;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "normalization")) {
                if (std.ascii.eqlIgnoreCase(kv.value, "fold")) cfg.normalization = .fold else if (std.ascii.eqlIgnoreCase(kv.value, "lower")) cfg.normalization = .lower else if (std.ascii.eqlIgnoreCase(kv.value, "none")) cfg.normalization = .none else return error.InvalidFulltextOption;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "min_token_length")) {
                cfg.min_token_length = std.fmt.parseInt(usize, kv.value, 10) catch return error.InvalidFulltextOption;
                if (cfg.min_token_length < 1) return error.InvalidFulltextOption;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "max_token_length")) {
                cfg.max_token_length = std.fmt.parseInt(usize, kv.value, 10) catch return error.InvalidFulltextOption;
                if (cfg.max_token_length > 1048576) return error.InvalidFulltextOption;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "stopword_mode")) {
                if (std.ascii.eqlIgnoreCase(kv.value, "legacy")) cfg.stopword_mode = .legacy else if (std.ascii.eqlIgnoreCase(kv.value, "none")) cfg.stopword_mode = .none else if (std.ascii.eqlIgnoreCase(kv.value, "custom")) cfg.stopword_mode = .custom else return error.InvalidFulltextOption;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "stopwords")) {
                var jv = json_mod.parse(allocator, kv.value) catch return error.InvalidFulltextOption;
                defer jv.deinit(allocator);
                if (jv != .array) return error.InvalidFulltextOption;
                for (jv.array.items) |it| {
                    if (it != .string) return error.InvalidFulltextOption;
                    try cfg.custom_stopwords.append(allocator, try unicode.toLowerUtf8(allocator, it.string));
                }
            } else if (std.ascii.eqlIgnoreCase(kv.key, "ranking")) {
                if (std.ascii.eqlIgnoreCase(kv.value, "tf_idf")) cfg.ranking = .tf_idf else if (std.ascii.eqlIgnoreCase(kv.value, "term_frequency")) cfg.ranking = .term_frequency else if (std.ascii.eqlIgnoreCase(kv.value, "bm25f")) cfg.ranking = .bm25f else return error.InvalidFulltextOption;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "field_weights")) {
                var jv = json_mod.parse(allocator, kv.value) catch return error.InvalidFulltextOption;
                defer jv.deinit(allocator);
                if (jv != .array) return error.InvalidFulltextOption;
                for (jv.array.items) |it| {
                    if (it != .number) return error.InvalidFulltextOption;
                    const w = std.fmt.parseFloat(f64, it.number) catch return error.InvalidFulltextOption;
                    if (w <= 0 or w > 100) return error.InvalidFulltextOption;
                    try cfg.field_weights.append(allocator, w);
                }
            } else if (std.ascii.eqlIgnoreCase(kv.key, "bm25_b")) {
                cfg.bm25_b = std.fmt.parseFloat(f64, kv.value) catch return error.InvalidFulltextOption;
                if (cfg.bm25_b < 0 or cfg.bm25_b > 1) return error.InvalidFulltextOption;
            } else if (std.ascii.eqlIgnoreCase(kv.key, "bm25_k1")) {
                cfg.bm25_k1 = std.fmt.parseFloat(f64, kv.value) catch return error.InvalidFulltextOption;
                if (cfg.bm25_k1 <= 0 or cfg.bm25_k1 > 100) return error.InvalidFulltextOption;
            } else {
                return error.InvalidFulltextOption;
            }
        }
        return cfg;
    }

    pub fn isStopword(self: *const Config, term: []const u8) bool {
        return switch (self.stopword_mode) {
            .none => false,
            .custom => blk: {
                for (self.custom_stopwords.items) |w| {
                    if (std.mem.eql(u8, w, term)) break :blk true;
                }
                break :blk false;
            },
            .legacy => isLegacyStopword(term),
        };
    }
};

const legacy_stopwords = [_][]const u8{
    "about", "after", "all",   "also",  "and",   "any",   "are",   "because",
    "been",  "before", "being", "between", "both", "but", "came",  "can",
    "come",  "could", "did",   "each",  "for",   "from",  "get",   "got",
    "has",   "had",   "have",  "her",   "here",  "him",   "himself", "his",
    "how",   "into",  "its",   "just",  "like",  "make",  "many",  "might",
    "more",  "most",  "much",  "must",  "never", "not",   "now",   "only",
    "other", "our",   "out",   "over",  "said",  "same",  "see",   "should",
    "since", "some",  "still", "such",  "take",  "than",  "that",  "the",
    "their", "them",  "then",  "there", "these", "they",  "this",  "those",
    "through", "too", "under", "very",  "was",   "way",   "well",  "were",
    "what",  "where", "which", "while", "who",   "with",  "would", "you",
    "your",
};

fn isLegacyStopword(w: []const u8) bool {
    for (legacy_stopwords) |sw| {
        if (std.mem.eql(u8, sw, w)) return true;
    }
    return false;
}

pub const TokenOccurrence = struct {
    term: []u8,
    pos: usize,
    field: usize,
};

pub fn normalizeTerm(allocator: std.mem.Allocator, raw: []const u8, mode: NormMode) ![]u8 {
    return switch (mode) {
        .fold => unicode.foldAccentInsensitive(allocator, raw),
        .lower => unicode.toLowerUtf8(allocator, raw),
        .none => allocator.dupe(u8, raw),
    };
}

/// Tokenizes one or more text fields according to `cfg`.
pub fn tokenizeFields(allocator: std.mem.Allocator, fields: []const []const u8, cfg: *const Config) !std.ArrayList(TokenOccurrence) {
    var out: std.ArrayList(TokenOccurrence) = .empty;
    errdefer {
        for (out.items) |t| allocator.free(t.term);
        out.deinit(allocator);
    }

    var global_pos: usize = 0;
    for (fields, 0..) |field_text, fidx| {
        if (fidx > 0) global_pos += 1; // field boundary gap prevents cross-field phrase match
        var i: usize = 0;
        while (i < field_text.len) {
            if (cfg.tokenizer == .whitespace) {
                while (i < field_text.len and std.ascii.isWhitespace(field_text[i])) : (i += 1) {}
                const start = i;
                while (i < field_text.len and !std.ascii.isWhitespace(field_text[i])) : (i += 1) {}
                if (i > start) {
                    const tok = field_text[start..i];
                    const rlen = unicode.runeCount(tok);
                    if (rlen >= cfg.min_token_length and rlen <= cfg.max_token_length) {
                        const norm = try normalizeTerm(allocator, tok, cfg.normalization);
                        if (!cfg.isStopword(norm)) {
                            try out.append(allocator, .{ .term = norm, .pos = global_pos, .field = fidx });
                        } else {
                            allocator.free(norm);
                        }
                    }
                    global_pos += 1;
                }
            } else {
                // Unicode word tokenizer: letters, digits, '_', '\'' (trim outer '\'')
                const start = i;
                while (i < field_text.len) {
                    const ch = field_text[i];
                    if (ch < 0x80) {
                        if (std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '\'') {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    const step = std.unicode.utf8ByteSequenceLength(ch) catch break;
                    if (i + step > field_text.len) break;
                    const cp = std.unicode.utf8Decode(field_text[i .. i + step]) catch break;
                    if (unicode.isUnicodeLetterOrDigit(cp)) {
                        i += step;
                        continue;
                    }
                    break;
                }
                if (i == start) {
                    const step = std.unicode.utf8ByteSequenceLength(field_text[i]) catch 1;
                    i = @min(i + step, field_text.len);
                    continue;
                }
                const tok = std.mem.trim(u8, field_text[start..i], "'");
                if (tok.len > 0) {
                    const rlen = unicode.runeCount(tok);
                    if (rlen >= cfg.min_token_length and rlen <= cfg.max_token_length) {
                        const norm = try normalizeTerm(allocator, tok, cfg.normalization);
                        if (!cfg.isStopword(norm)) {
                            try out.append(allocator, .{ .term = norm, .pos = global_pos, .field = fidx });
                        } else {
                            allocator.free(norm);
                        }
                    }
                    global_pos += 1;
                }
            }
        }
    }
    return out;
}

/// Evaluates FULLTEXT relevance score for `fields` against `query` in natural language or boolean mode.
pub fn scoreDocument(
    allocator: std.mem.Allocator,
    fields: []const []const u8,
    query: []const u8,
    mode: ast.FulltextMode,
    cfg: *const Config,
) !f64 {
    var doc_toks = try tokenizeFields(allocator, fields, cfg);
    defer {
        for (doc_toks.items) |t| allocator.free(t.term);
        doc_toks.deinit(allocator);
    }
    if (doc_toks.items.len == 0) return 0.0;

    if (mode == .boolean) {
        return evalBooleanScore(allocator, doc_toks.items, query, cfg);
    }

    // Natural language mode
    var q_toks = try tokenizeFields(allocator, &[_][]const u8{query}, cfg);
    defer {
        for (q_toks.items) |t| allocator.free(t.term);
        q_toks.deinit(allocator);
    }
    if (q_toks.items.len == 0) return 0.0;

    // Count distinct query terms & compute TF / BM25F score
    var score: f64 = 0.0;
    var distinct_matched: usize = 0;

    // Compute per-field lengths
    const field_lens = try allocator.alloc(f64, fields.len);
    defer allocator.free(field_lens);
    @memset(field_lens, 0.0);
    for (doc_toks.items) |dt| {
        if (dt.field < field_lens.len) field_lens[dt.field] += 1.0;
    }

    var seen_q = std.StringHashMap(void).init(allocator);
    defer seen_q.deinit();

    for (q_toks.items) |qt| {
        if (seen_q.contains(qt.term)) continue;
        try seen_q.put(qt.term, {});

        if (cfg.ranking == .bm25f) {
            var weighted_tf: f64 = 0.0;
            for (doc_toks.items) |dt| {
                if (std.mem.eql(u8, dt.term, qt.term)) {
                    const fw: f64 = if (dt.field < cfg.field_weights.items.len)
                        cfg.field_weights.items[dt.field]
                    else if (dt.field == 0)
                        3.0
                    else
                        1.0;
                    const fl = @max(field_lens[dt.field], 1.0);
                    const norm_factor = (1.0 - cfg.bm25_b) + cfg.bm25_b * (fl / 20.0);
                    weighted_tf += fw / @max(norm_factor, 0.1);
                }
            }
            if (weighted_tf > 0) {
                distinct_matched += 1;
                score += (weighted_tf * (cfg.bm25_k1 + 1.0)) / (weighted_tf + cfg.bm25_k1);
            }
        } else {
            var tf: f64 = 0.0;
            for (doc_toks.items) |dt| {
                if (std.mem.eql(u8, dt.term, qt.term)) tf += 1.0;
            }
            if (tf > 0) {
                distinct_matched += 1;
                if (cfg.ranking == .term_frequency) {
                    score += tf;
                } else {
                    // TF-IDF style log-damped score
                    score += (1.0 + @log(tf));
                }
            }
        }
    }

    if (cfg.ranking == .bm25f and distinct_matched > 1) {
        score *= 1.1; // multi-term coverage boost
    }
    return score;
}

fn evalBooleanScore(allocator: std.mem.Allocator, doc_toks: []const TokenOccurrence, query: []const u8, cfg: *const Config) !f64 {
    var score: f64 = 0.0;
    var i: usize = 0;

    while (i < query.len) {
        while (i < query.len and std.ascii.isWhitespace(query[i])) : (i += 1) {}
        if (i >= query.len) break;

        var op: u8 = 0;
        if (query[i] == '+' or query[i] == '-' or query[i] == '~' or query[i] == '>' or query[i] == '<') {
            op = query[i];
            i += 1;
        }
        if (i >= query.len) break;

        var matched = false;
        if (query[i] == '"') {
            // Exact phrase match
            i += 1;
            const pstart = i;
            while (i < query.len and query[i] != '"') : (i += 1) {}
            const phrase = query[pstart..i];
            if (i < query.len and query[i] == '"') i += 1;
            var ptoks = try tokenizeFields(allocator, &[_][]const u8{phrase}, cfg);
            defer {
                for (ptoks.items) |t| allocator.free(t.term);
                ptoks.deinit(allocator);
            }
            if (ptoks.items.len > 0) {
                matched = matchPhrase(doc_toks, ptoks.items);
            }
        } else {
            const wstart = i;
            while (i < query.len and !std.ascii.isWhitespace(query[i]) and query[i] != '(' and query[i] != ')') : (i += 1) {}
            var word = query[wstart..i];
            if (word.len == 0) {
                i += 1;
                continue;
            }
            var is_prefix = false;
            if (word[word.len - 1] == '*') {
                is_prefix = true;
                word = word[0 .. word.len - 1];
            }
            const norm = try normalizeTerm(allocator, word, cfg.normalization);
            defer allocator.free(norm);
            for (doc_toks) |dt| {
                if (is_prefix) {
                    if (std.mem.startsWith(u8, dt.term, norm)) {
                        matched = true;
                        break;
                    }
                } else {
                    if (std.mem.eql(u8, dt.term, norm)) {
                        matched = true;
                        break;
                    }
                }
            }
        }

        switch (op) {
            '+' => {
                if (!matched) return 0.0;
                score += 1.0;
            },
            '-' => {
                if (matched) return 0.0;
            },
            '~' => {
                if (matched) score = @max(score - 0.5, 0.001);
            },
            '>' => {
                if (matched) score += 1.5;
            },
            '<' => {
                if (matched) score += 0.5;
            },
            else => {
                if (matched) score += 1.0;
            },
        }
    }
    return score;
}

fn matchPhrase(doc_toks: []const TokenOccurrence, phrase: []const TokenOccurrence) bool {
    if (phrase.len == 0 or doc_toks.len < phrase.len) return false;
    var i: usize = 0;
    while (i + phrase.len <= doc_toks.len) : (i += 1) {
        if (!std.mem.eql(u8, doc_toks[i].term, phrase[0].term)) continue;
        var ok = true;
        for (1..phrase.len) |j| {
            if (!std.mem.eql(u8, doc_toks[i + j].term, phrase[j].term) or
                doc_toks[i + j].pos != doc_toks[i].pos + j)
            {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

test "fulltext natural language, BM25F, and boolean mode scoring" {
    const gpa = std.testing.allocator;
    const cfg = Config{ .min_token_length = 1, .stopword_mode = .none, .ranking = .bm25f };
    const fields = [_][]const u8{ "Zig Database Engine", "Fast embedded LSM tree storage in Zig" };

    const s1 = try scoreDocument(gpa, &fields, "zig storage", .natural_language, &cfg);
    try std.testing.expect(s1 > 0.0);

    const b1 = try scoreDocument(gpa, &fields, "+zig +\"lsm tree\" -rust", .boolean, &cfg);
    try std.testing.expect(b1 > 0.0);

    const b2 = try scoreDocument(gpa, &fields, "+zig -storage", .boolean, &cfg);
    try std.testing.expectEqual(@as(f64, 0.0), b2);
}
