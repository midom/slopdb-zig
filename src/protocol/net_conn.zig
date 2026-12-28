const std = @import("std");
const Io = std.Io;
const tls = @import("../util/tls.zig");

extern "c" fn chmod(path: [*:0]const u8, mode: std.c.mode_t) c_int;
extern "c" fn unlink(path: [*:0]const u8) c_int;
extern "c" fn shutdown(fd: c_int, how: c_int) c_int;
extern "c" fn socketpair(domain: c_int, sock_type: c_int, protocol: c_int, sv: *[2]c_int) c_int;

pub const Endpoint = union(enum) {
    tcp: struct { host: []const u8, port: u16 },
    unix: []const u8,

    pub fn parseTcp(addr: []const u8) !Endpoint {
        const colon = std.mem.lastIndexOfScalar(u8, addr, ':') orelse return error.InvalidAddress;
        var host = addr[0..colon];
        if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
            host = host[1 .. host.len - 1];
        }
        if (host.len == 0) host = "0.0.0.0";
        const port = std.fmt.parseInt(u16, addr[colon + 1 ..], 10) catch return error.InvalidAddress;
        return .{ .tcp = .{ .host = host, .port = port } };
    }

    pub fn parseUri(uri: []const u8) !Endpoint {
        if (std.mem.startsWith(u8, uri, "tcp://")) {
            return parseTcp(uri[6..]);
        }
        if (std.mem.startsWith(u8, uri, "unix://")) {
            return .{ .unix = uri[7..] };
        }
        if (std.mem.startsWith(u8, uri, "/")) {
            return .{ .unix = uri };
        }
        return parseTcp(uri);
    }
};

pub const Listener = struct {
    io: Io,
    server: Io.net.Server,
    unix_path: ?[]u8 = null,
    allocator: std.mem.Allocator,
    bound_port: u16 = 0,

    pub fn bindTcp(allocator: std.mem.Allocator, io: Io, host: []const u8, port: u16) !Listener {
        const ip = Io.net.IpAddress.parseIp4(host, port) catch
            Io.net.IpAddress.parseIp6(host, port) catch return error.InvalidAddress;
        const srv = try ip.listen(io, .{ .reuse_address = true });
        const actual_port: u16 = switch (srv.socket.address) {
            .ip4 => |a| a.port,
            .ip6 => |a| a.port,
        };
        return .{
            .io = io,
            .server = srv,
            .allocator = allocator,
            .bound_port = actual_port,
        };
    }

    pub fn bindUnix(allocator: std.mem.Allocator, io: Io, path: []const u8) !Listener {
        // Refuse to overwrite an existing socket/file (SlopDB safety rule)
        if (Io.Dir.cwd().access(io, path, .{})) |_| {
            return error.SocketAlreadyExists;
        } else |_| {}

        const ua = try Io.net.UnixAddress.init(path);
        const srv = try ua.listen(io, .{});

        // chmod 0600
        var path_z: [std.fs.max_path_bytes]u8 = undefined;
        if (path.len < path_z.len) {
            @memcpy(path_z[0..path.len], path);
            path_z[path.len] = 0;
            _ = chmod(path_z[0..path.len :0], 0o600);
        }

        return .{
            .io = io,
            .server = srv,
            .unix_path = try allocator.dupe(u8, path),
            .allocator = allocator,
        };
    }

    pub fn bindEndpoint(allocator: std.mem.Allocator, io: Io, ep: Endpoint) !Listener {
        return switch (ep) {
            .tcp => |t| bindTcp(allocator, io, t.host, t.port),
            .unix => |p| bindUnix(allocator, io, p),
        };
    }

    pub fn accept(self: *Listener) !Conn {
        const stream = try self.server.accept(self.io);
        var c = Conn.fromStream(self.io, stream);
        c.enableTcpNoDelay();
        return c;
    }

    pub fn close(self: *Listener) void {
        _ = shutdown(self.server.socket.handle, 2);
        self.server.deinit(self.io);
        if (self.unix_path) |up| {
            var path_z: [std.fs.max_path_bytes]u8 = undefined;
            if (up.len < path_z.len) {
                @memcpy(path_z[0..up.len], up);
                path_z[up.len] = 0;
                _ = unlink(path_z[0..up.len :0]);
            }
            self.allocator.free(up);
            self.unix_path = null;
        }
    }
};

/// Unified blocking connection over TCP/Unix socket with optional in-place TLS 1.2/1.3 upgrade
/// and inline read/write buffering to coalesce wire packets into minimal syscalls.
pub const Conn = struct {
    io: Io,
    stream: ?Io.net.Stream = null,
    fd: std.posix.fd_t,
    tls_conn: ?tls.TlsConn = null,
    closed: bool = false,
    rbuf: [8192]u8 = undefined,
    rpos: usize = 0,
    rlen: usize = 0,
    wbuf: [16384]u8 = undefined,
    wlen: usize = 0,

    pub fn fromStream(io: Io, stream: Io.net.Stream) Conn {
        return .{
            .io = io,
            .stream = stream,
            .fd = stream.socket.handle,
        };
    }

    pub fn enableTcpNoDelay(self: *Conn) void {
        const one: c_int = 1;
        std.posix.setsockopt(self.fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
    }

    pub fn fromFd(io: Io, fd: std.posix.fd_t) Conn {
        return .{
            .io = io,
            .stream = null,
            .fd = fd,
        };
    }

    /// Creates a connected full-duplex AF_UNIX socketpair (works in hermetic sandboxes without connect()).
    pub fn socketPair(io: Io) ![2]Conn {
        var fds: [2]c_int = .{ -1, -1 };
        if (socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0) {
            return error.SocketPairFailed;
        }
        return .{ fromFd(io, fds[0]), fromFd(io, fds[1]) };
    }

    pub fn dialTcp(io: Io, host: []const u8, port: u16) !Conn {
        const ip = Io.net.IpAddress.parseIp4(host, port) catch
            Io.net.IpAddress.parseIp6(host, port) catch return error.InvalidAddress;
        const stream = try ip.connect(io, .{ .mode = .stream });
        var c = fromStream(io, stream);
        c.enableTcpNoDelay();
        return c;
    }

    pub fn dialUnix(io: Io, path: []const u8) !Conn {
        const ua = try Io.net.UnixAddress.init(path);
        const stream = try ua.connect(io);
        return fromStream(io, stream);
    }

    pub fn dialEndpoint(io: Io, ep: Endpoint) !Conn {
        return switch (ep) {
            .tcp => |t| dialTcp(io, t.host, t.port),
            .unix => |p| dialUnix(io, p),
        };
    }

    pub fn upgradeServerTls(self: *Conn, ctx: *const tls.ServerContext) !void {
        try self.flush();
        self.rpos = 0;
        self.rlen = 0;
        self.tls_conn = try ctx.accept(self.fd);
    }

    pub fn upgradeClientTls(self: *Conn, ctx: *const tls.ClientContext) !void {
        try self.flush();
        self.rpos = 0;
        self.rlen = 0;
        self.tls_conn = try ctx.connect(self.fd);
    }

    pub fn isTls(self: *const Conn) bool {
        return self.tls_conn != null;
    }

    pub fn setReadTimeoutMs(self: *Conn, timeout_ms: u64) void {
        const tv = std.posix.timeval{
            .sec = @intCast(timeout_ms / 1000),
            .usec = @intCast((timeout_ms % 1000) * 1000),
        };
        std.posix.setsockopt(self.fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
    }

    pub fn setWriteTimeoutMs(self: *Conn, timeout_ms: u64) void {
        const tv = std.posix.timeval{
            .sec = @intCast(timeout_ms / 1000),
            .usec = @intCast((timeout_ms % 1000) * 1000),
        };
        std.posix.setsockopt(self.fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
    }

    fn rawRead(self: *Conn, buf: []u8) !usize {
        if (self.tls_conn) |*tc| {
            return tc.read(buf);
        }
        const n = std.c.read(self.fd, buf.ptr, buf.len);
        if (n < 0) return error.ReadFailed;
        return @intCast(n);
    }

    fn rawWriteAll(self: *Conn, data: []const u8) !void {
        var off: usize = 0;
        while (off < data.len) {
            const n: usize = if (self.tls_conn) |*tc|
                try tc.write(data[off..])
            else blk: {
                const r = std.c.write(self.fd, data[off..].ptr, data[off..].len);
                if (r < 0) return error.WriteFailed;
                break :blk @intCast(r);
            };
            if (n == 0) return error.WriteFailed;
            off += n;
        }
    }

    pub fn flush(self: *Conn) !void {
        if (self.wlen == 0) return;
        const n = self.wlen;
        self.wlen = 0;
        try self.rawWriteAll(self.wbuf[0..n]);
    }

    pub fn read(self: *Conn, buf: []u8) !usize {
        if (self.rpos < self.rlen) {
            const avail = self.rlen - self.rpos;
            const take = @min(avail, buf.len);
            @memcpy(buf[0..take], self.rbuf[self.rpos .. self.rpos + take]);
            self.rpos += take;
            if (self.rpos == self.rlen) {
                self.rpos = 0;
                self.rlen = 0;
            }
            return take;
        }
        if (self.wlen > 0) try self.flush();
        // Large reads bypass rbuf directly; small reads fill rbuf to coalesce header+body reads
        if (buf.len >= self.rbuf.len) {
            return self.rawRead(buf);
        }
        const n = try self.rawRead(&self.rbuf);
        if (n == 0) return 0;
        const take = @min(n, buf.len);
        @memcpy(buf[0..take], self.rbuf[0..take]);
        if (take < n) {
            self.rpos = take;
            self.rlen = n;
        }
        return take;
    }

    pub fn readExact(self: *Conn, buf: []u8) !void {
        var off: usize = 0;
        while (off < buf.len) {
            const n = try self.read(buf[off..]);
            if (n == 0) return error.EndOfStream;
            off += n;
        }
    }

    pub fn write(self: *Conn, data: []const u8) !usize {
        try self.writeAll(data);
        return data.len;
    }

    /// Appends `data` into the inline write buffer, flushing only when full.
    /// Call `flush()` at response boundaries (or let the next blocking `read()` auto-flush).
    pub fn writeBuffered(self: *Conn, data: []const u8) !void {
        if (data.len == 0) return;
        if (self.wlen + data.len <= self.wbuf.len) {
            @memcpy(self.wbuf[self.wlen .. self.wlen + data.len], data);
            self.wlen += data.len;
            return;
        }
        try self.flush();
        if (data.len < self.wbuf.len) {
            @memcpy(self.wbuf[0..data.len], data);
            self.wlen = data.len;
        } else {
            try self.rawWriteAll(data);
        }
    }

    pub fn writeAll(self: *Conn, data: []const u8) !void {
        if (self.wlen > 0) try self.flush();
        try self.rawWriteAll(data);
    }

    pub fn close(self: *Conn) void {
        if (self.closed) return;
        self.flush() catch {};
        self.closed = true;
        if (self.tls_conn) |*tc| {
            tc.close();
            self.tls_conn = null;
        }
        if (self.stream) |s| {
            s.close(self.io);
        } else {
            _ = std.c.close(self.fd);
        }
    }
};
