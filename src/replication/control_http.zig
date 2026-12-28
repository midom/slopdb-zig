const std = @import("std");
const Io = std.Io;
const net_conn = @import("../protocol/net_conn.zig");
const tls = @import("../util/tls.zig");

pub const HttpRequest = struct {
    method: []u8,
    path: []u8,
    auth_header: []u8,
    body: []u8,

    pub fn deinit(self: *HttpRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.method);
        allocator.free(self.path);
        allocator.free(self.auth_header);
        allocator.free(self.body);
    }
};

pub const HttpResponse = struct {
    status: u16 = 200,
    content_type: []const u8 = "application/json",
    extra_headers: []const u8 = "",
    body: []u8,

    pub fn deinit(self: *HttpResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
    }
};

pub const ControlHandler = struct {
    ctx: *anyopaque,
    handle: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, req: *const HttpRequest) anyerror!HttpResponse,
    stream_handle: ?*const fn (ctx: *anyopaque, allocator: std.mem.Allocator, req: *const HttpRequest, conn: *net_conn.Conn) anyerror!bool = null,
};

pub const ControlServer = struct {
    allocator: std.mem.Allocator,
    io: Io,
    cluster_token: []u8,
    server_tls: ?*const tls.ServerContext = null,
    handler: ControlHandler,
    stopped: std.atomic.Value(bool),

    pub fn init(
        allocator: std.mem.Allocator,
        io: Io,
        cluster_token: []const u8,
        server_tls: ?*const tls.ServerContext,
        handler: ControlHandler,
    ) !*ControlServer {
        if (cluster_token.len < 16) return error.WeakClusterToken;
        const s = try allocator.create(ControlServer);
        s.* = .{
            .allocator = allocator,
            .io = io,
            .cluster_token = try allocator.dupe(u8, cluster_token),
            .server_tls = server_tls,
            .handler = handler,
            .stopped = std.atomic.Value(bool).init(false),
        };
        return s;
    }

    pub fn deinit(self: *ControlServer) void {
        self.stopped.store(true, .release);
        self.allocator.free(self.cluster_token);
        self.allocator.destroy(self);
    }

    pub fn stop(self: *ControlServer) void {
        self.stopped.store(true, .release);
    }

    pub fn serveConn(self: *ControlServer, conn: *net_conn.Conn) void {
        if (self.server_tls) |sctx| {
            conn.upgradeServerTls(sctx) catch return;
        }
        var req = readHttpRequest(self.allocator, conn, 64 * 1024 * 1024) catch return;
        defer req.deinit(self.allocator);

        // Verify Authorization: Bearer <cluster_token> in constant time
        if (!verifyBearerToken(req.auth_header, self.cluster_token)) {
            writeHttpResponse(self.allocator, conn, 401, "application/json", "", "{\"error\":\"unauthorized\"}") catch {};
            return;
        }

        // Optional zero-buffering streaming handler (e.g. GET /v1/snapshot disk-to-socket streaming)
        if (self.handler.stream_handle) |sh| {
            const handled = sh(self.handler.ctx, self.allocator, &req, conn) catch |err| {
                const msg = std.fmt.allocPrint(self.allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch return;
                defer self.allocator.free(msg);
                writeHttpResponse(self.allocator, conn, 500, "application/json", "", msg) catch {};
                return;
            };
            if (handled) return;
        }

        var resp = self.handler.handle(self.handler.ctx, self.allocator, &req) catch |err| {
            const msg = std.fmt.allocPrint(self.allocator, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch return;
            defer self.allocator.free(msg);
            writeHttpResponse(self.allocator, conn, 500, "application/json", "", msg) catch {};
            return;
        };
        defer resp.deinit(self.allocator);

        writeHttpResponse(self.allocator, conn, resp.status, resp.content_type, resp.extra_headers, resp.body) catch {};
    }

    const WorkerCtx = struct {
        server: *ControlServer,
        conn: net_conn.Conn,
    };

    fn workerThread(ctx: *WorkerCtx) void {
        const s = ctx.server;
        var c = ctx.conn;
        s.allocator.destroy(ctx);
        defer c.close();
        s.serveConn(&c);
    }

    pub fn serve(self: *ControlServer, listener: *net_conn.Listener) void {
        while (!self.stopped.load(.acquire)) {
            const conn = listener.accept() catch {
                if (self.stopped.load(.acquire)) return;
                continue;
            };
            const ctx = self.allocator.create(WorkerCtx) catch {
                var c = conn;
                c.close();
                continue;
            };
            ctx.* = .{ .server = self, .conn = conn };
            const th = std.Thread.spawn(.{}, workerThread, .{ctx}) catch {
                ctx.conn.close();
                self.allocator.destroy(ctx);
                continue;
            };
            th.detach();
        }
    }
};

pub const ClientResponse = struct {
    status: u16,
    headers: []u8,
    body: []u8,
};

pub const ControlClient = struct {
    allocator: std.mem.Allocator,
    io: Io,
    cluster_token: []const u8,
    client_tls: ?*const tls.ClientContext = null,

    pub fn request(
        self: *const ControlClient,
        addr: []const u8,
        method: []const u8,
        path: []const u8,
        body: []const u8,
    ) !ClientResponse {
        const ep = try net_conn.Endpoint.parseUri(addr);
        var conn = try net_conn.Conn.dialEndpoint(self.io, ep);
        defer conn.close();
        if (self.client_tls) |cctx| {
            try conn.upgradeClientTls(cctx);
        }
        return self.requestOverConn(&conn, method, path, body);
    }

    pub fn requestOverConn(
        self: *const ControlClient,
        conn: *net_conn.Conn,
        method: []const u8,
        path: []const u8,
        body: []const u8,
    ) !ClientResponse {
        const req_str = try std.fmt.allocPrint(
            self.allocator,
            "{s} {s} HTTP/1.1\r\nHost: slopdb\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ method, path, self.cluster_token, body.len },
        );
        defer self.allocator.free(req_str);
        try conn.writeAll(req_str);
        if (body.len > 0) try conn.writeAll(body);

        // Read HTTP response
        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(self.allocator);
        var buf: [4096]u8 = undefined;
        while (true) {
            const n = conn.read(&buf) catch break;
            if (n == 0) break;
            try raw.appendSlice(self.allocator, buf[0..n]);
        }

        const hdr_end = std.mem.indexOf(u8, raw.items, "\r\n\r\n") orelse return error.InvalidHttpResponse;
        const hdr_part = raw.items[0..hdr_end];
        const body_part = raw.items[hdr_end + 4 ..];

        // Parse status line: HTTP/1.1 200 OK
        const first_line_end = std.mem.indexOf(u8, hdr_part, "\r\n") orelse hdr_part.len;
        const status_line = hdr_part[0..first_line_end];
        var parts = std.mem.splitScalar(u8, status_line, ' ');
        _ = parts.next();
        const code_str = parts.next() orelse return error.InvalidHttpResponse;
        const status = try std.fmt.parseInt(u16, code_str, 10);

        return .{
            .status = status,
            .headers = try self.allocator.dupe(u8, hdr_part),
            .body = try self.allocator.dupe(u8, body_part),
        };
    }
};

fn verifyBearerToken(auth_header: []const u8, expected_token: []const u8) bool {
    const prefix = "Bearer ";
    if (!std.mem.startsWith(u8, auth_header, prefix)) return false;
    const provided = auth_header[prefix.len..];
    if (provided.len != expected_token.len) return false;
    var diff: u8 = 0;
    for (provided, expected_token) |a, b| diff |= a ^ b;
    return diff == 0;
}

fn readHttpRequest(allocator: std.mem.Allocator, conn: *net_conn.Conn, max_body: usize) !HttpRequest {
    var hdr_buf: std.ArrayList(u8) = .empty;
    defer hdr_buf.deinit(allocator);
    var one: [1]u8 = undefined;
    var hdr_end: ?usize = null;

    while (hdr_buf.items.len < 65536) {
        const n = try conn.read(&one);
        if (n == 0) return error.EndOfStream;
        try hdr_buf.append(allocator, one[0]);
        if (hdr_buf.items.len >= 4 and std.mem.eql(u8, hdr_buf.items[hdr_buf.items.len - 4 ..], "\r\n\r\n")) {
            hdr_end = hdr_buf.items.len - 4;
            break;
        }
    }
    const hend = hdr_end orelse return error.HeadersTooLarge;
    const hdr_str = hdr_buf.items[0..hend];

    var lines = std.mem.splitSequence(u8, hdr_str, "\r\n");
    const req_line = lines.next() orelse return error.MalformedHttp;
    var rl_parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = rl_parts.next() orelse return error.MalformedHttp;
    const path = rl_parts.next() orelse return error.MalformedHttp;

    var content_len: usize = 0;
    var auth_hdr: []const u8 = "";

    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(k, "Content-Length")) {
            content_len = std.fmt.parseInt(usize, v, 10) catch 0;
        } else if (std.ascii.eqlIgnoreCase(k, "Authorization")) {
            auth_hdr = v;
        }
    }
    if (content_len > max_body) return error.BodyTooLarge;

    const body = try allocator.alloc(u8, content_len);
    errdefer allocator.free(body);
    if (content_len > 0) try conn.readExact(body);

    return .{
        .method = try allocator.dupe(u8, method),
        .path = try allocator.dupe(u8, path),
        .auth_header = try allocator.dupe(u8, auth_hdr),
        .body = body,
    };
}

fn writeHttpResponse(
    allocator: std.mem.Allocator,
    conn: *net_conn.Conn,
    status: u16,
    content_type: []const u8,
    extra_headers: []const u8,
    body: []const u8,
) !void {
    const reason = switch (status) {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        503 => "Service Unavailable",
        else => "Internal Server Error",
    };
    const hdr = try std.fmt.allocPrint(
        allocator,
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\n{s}Connection: close\r\n\r\n",
        .{ status, reason, content_type, body.len, extra_headers },
    );
    defer allocator.free(hdr);
    try conn.writeAll(hdr);
    if (body.len > 0) try conn.writeAll(body);
}

test "Control HTTP Bearer auth and request/response over socketpair" {
    const gpa = std.testing.allocator;
    const token = "control-plane-secret-token-2026";
    const Dummy = struct {
        fn handle(_: *anyopaque, alloc: std.mem.Allocator, req: *const HttpRequest) anyerror!HttpResponse {
            return .{
                .status = 200,
                .body = try std.fmt.allocPrint(alloc, "{{\"path\":\"{s}\"}}", .{req.path}),
            };
        }
    };
    var dummy_ctx: u8 = 0;
    const srv = try ControlServer.init(gpa, std.testing.io, token, null, .{
        .ctx = &dummy_ctx,
        .handle = Dummy.handle,
    });
    defer srv.deinit();

    const pair = try net_conn.Conn.socketPair(std.testing.io);
    const SrvRunner = struct {
        srv: *ControlServer,
        conn: net_conn.Conn,
        fn run(self: *@This()) void {
            defer self.conn.close();
            self.srv.serveConn(&self.conn);
        }
    };
    var runner = SrvRunner{ .srv = srv, .conn = pair[0] };
    const th = try std.Thread.spawn(.{}, SrvRunner.run, .{&runner});

    {
        var cli_conn = pair[1];
        defer cli_conn.close();
        const cli = ControlClient{ .allocator = gpa, .io = std.testing.io, .cluster_token = token };
        const resp = try cli.requestOverConn(&cli_conn, "GET", "/v1/status", "");
        defer gpa.free(resp.headers);
        defer gpa.free(resp.body);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("{\"path\":\"/v1/status\"}", resp.body);
    }
    th.join();
}
