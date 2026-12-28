const std = @import("std");

const SSL_CTX = opaque {};
const SSL = opaque {};
const SSL_METHOD = opaque {};

const SSL_FILETYPE_PEM: c_int = 1;
const SSL_VERIFY_NONE: c_int = 0x00;
const SSL_VERIFY_PEER: c_int = 0x01;
const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const TLSEXT_NAMETYPE_host_name: c_long = 0;
const TLS1_2_VERSION: c_long = 0x0303;
const SSL_ERROR_ZERO_RETURN: c_int = 6;

extern "c" fn TLS_server_method() ?*const SSL_METHOD;
extern "c" fn TLS_client_method() ?*const SSL_METHOD;
extern "c" fn SSL_CTX_new(meth: *const SSL_METHOD) ?*SSL_CTX;
extern "c" fn SSL_CTX_free(ctx: *SSL_CTX) void;
extern "c" fn SSL_CTX_ctrl(ctx: *SSL_CTX, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
extern "c" fn SSL_CTX_use_certificate_chain_file(ctx: *SSL_CTX, file: [*:0]const u8) c_int;
extern "c" fn SSL_CTX_use_PrivateKey_file(ctx: *SSL_CTX, file: [*:0]const u8, file_type: c_int) c_int;
extern "c" fn SSL_CTX_check_private_key(ctx: *SSL_CTX) c_int;
extern "c" fn SSL_CTX_load_verify_locations(ctx: *SSL_CTX, ca_file: ?[*:0]const u8, ca_path: ?[*:0]const u8) c_int;
extern "c" fn SSL_CTX_set_verify(ctx: *SSL_CTX, mode: c_int, cb: ?*const anyopaque) void;
extern "c" fn SSL_new(ctx: *SSL_CTX) ?*SSL;
extern "c" fn SSL_free(ssl: *SSL) void;
extern "c" fn SSL_set_fd(ssl: *SSL, fd: c_int) c_int;
extern "c" fn SSL_accept(ssl: *SSL) c_int;
extern "c" fn SSL_connect(ssl: *SSL) c_int;
extern "c" fn SSL_ctrl(ssl: *SSL, cmd: c_int, larg: c_long, parg: ?*anyopaque) c_long;
extern "c" fn SSL_set1_host(ssl: *SSL, hostname: [*:0]const u8) c_int;
extern "c" fn SSL_read(ssl: *SSL, buf: [*]u8, num: c_int) c_int;
extern "c" fn SSL_write(ssl: *SSL, buf: [*]const u8, num: c_int) c_int;
extern "c" fn SSL_get_error(ssl: *const SSL, ret: c_int) c_int;
extern "c" fn SSL_shutdown(ssl: *SSL) c_int;

pub const TlsError = error{
    InitFailed,
    CertLoadFailed,
    KeyLoadFailed,
    KeyMismatch,
    CaLoadFailed,
    HandshakeFailed,
    ReadFailed,
    WriteFailed,
    VerifyFailed,
};

pub const ServerConfig = struct {
    cert_path: []const u8,
    key_path: []const u8,
    ca_path: ?[]const u8 = null,
    require_client_cert: bool = false,
};

pub const ClientConfig = struct {
    ca_path: ?[]const u8 = null,
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    server_name: ?[]const u8 = null,
    insecure_skip_verify: bool = false,
};

pub const ServerContext = struct {
    ctx: *SSL_CTX,

    pub fn init(cfg: ServerConfig) TlsError!ServerContext {
        const method = TLS_server_method() orelse return error.InitFailed;
        const ctx = SSL_CTX_new(method) orelse return error.InitFailed;
        errdefer SSL_CTX_free(ctx);

        if (SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, null) != 1) {
            return error.InitFailed;
        }

        var cert_z: [std.fs.max_path_bytes]u8 = undefined;
        if (cfg.cert_path.len >= cert_z.len) return error.CertLoadFailed;
        @memcpy(cert_z[0..cfg.cert_path.len], cfg.cert_path);
        cert_z[cfg.cert_path.len] = 0;

        if (SSL_CTX_use_certificate_chain_file(ctx, cert_z[0..cfg.cert_path.len :0]) != 1) {
            return error.CertLoadFailed;
        }

        var key_z: [std.fs.max_path_bytes]u8 = undefined;
        if (cfg.key_path.len >= key_z.len) return error.KeyLoadFailed;
        @memcpy(key_z[0..cfg.key_path.len], cfg.key_path);
        key_z[cfg.key_path.len] = 0;

        if (SSL_CTX_use_PrivateKey_file(ctx, key_z[0..cfg.key_path.len :0], SSL_FILETYPE_PEM) != 1) {
            return error.KeyLoadFailed;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            return error.KeyMismatch;
        }

        if (cfg.ca_path) |ca| {
            var ca_z: [std.fs.max_path_bytes]u8 = undefined;
            if (ca.len >= ca_z.len) return error.CaLoadFailed;
            @memcpy(ca_z[0..ca.len], ca);
            ca_z[ca.len] = 0;
            if (SSL_CTX_load_verify_locations(ctx, ca_z[0..ca.len :0], null) != 1) {
                return error.CaLoadFailed;
            }
            const mode: c_int = if (cfg.require_client_cert)
                SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
            else
                SSL_VERIFY_PEER;
            SSL_CTX_set_verify(ctx, mode, null);
        }

        return .{ .ctx = ctx };
    }

    pub fn deinit(self: *ServerContext) void {
        SSL_CTX_free(self.ctx);
    }

    pub fn accept(self: *const ServerContext, fd: c_int) TlsError!TlsConn {
        const ssl = SSL_new(self.ctx) orelse return error.HandshakeFailed;
        errdefer SSL_free(ssl);
        if (SSL_set_fd(ssl, fd) != 1) return error.HandshakeFailed;
        if (SSL_accept(ssl) != 1) return error.HandshakeFailed;
        return .{ .ssl = ssl };
    }
};

pub const ClientContext = struct {
    ctx: *SSL_CTX,
    server_name: ?[256]u8 = null,
    server_name_len: usize = 0,
    verify_peer: bool = true,

    pub fn init(cfg: ClientConfig) TlsError!ClientContext {
        const method = TLS_client_method() orelse return error.InitFailed;
        const ctx = SSL_CTX_new(method) orelse return error.InitFailed;
        errdefer SSL_CTX_free(ctx);

        if (SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, null) != 1) {
            return error.InitFailed;
        }

        if (cfg.ca_path) |ca| {
            var ca_z: [std.fs.max_path_bytes]u8 = undefined;
            if (ca.len >= ca_z.len) return error.CaLoadFailed;
            @memcpy(ca_z[0..ca.len], ca);
            ca_z[ca.len] = 0;
            if (SSL_CTX_load_verify_locations(ctx, ca_z[0..ca.len :0], null) != 1) {
                return error.CaLoadFailed;
            }
        }
        if (cfg.cert_path) |cp| {
            var cert_z: [std.fs.max_path_bytes]u8 = undefined;
            if (cp.len >= cert_z.len) return error.CertLoadFailed;
            @memcpy(cert_z[0..cp.len], cp);
            cert_z[cp.len] = 0;
            if (SSL_CTX_use_certificate_chain_file(ctx, cert_z[0..cp.len :0]) != 1) return error.CertLoadFailed;
        }
        if (cfg.key_path) |kp| {
            var key_z: [std.fs.max_path_bytes]u8 = undefined;
            if (kp.len >= key_z.len) return error.KeyLoadFailed;
            @memcpy(key_z[0..kp.len], kp);
            key_z[kp.len] = 0;
            if (SSL_CTX_use_PrivateKey_file(ctx, key_z[0..kp.len :0], SSL_FILETYPE_PEM) != 1) return error.KeyLoadFailed;
        }

        if (!cfg.insecure_skip_verify) {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, null);
        } else {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, null);
        }

        var res = ClientContext{
            .ctx = ctx,
            .verify_peer = !cfg.insecure_skip_verify,
        };
        if (cfg.server_name) |sn| {
            if (sn.len < 255) {
                var buf: [256]u8 = @splat(0);
                @memcpy(buf[0..sn.len], sn);
                res.server_name = buf;
                res.server_name_len = sn.len;
            }
        }
        return res;
    }

    pub fn deinit(self: *ClientContext) void {
        SSL_CTX_free(self.ctx);
    }

    pub fn connect(self: *const ClientContext, fd: c_int) TlsError!TlsConn {
        const ssl = SSL_new(self.ctx) orelse return error.HandshakeFailed;
        errdefer SSL_free(ssl);
        if (SSL_set_fd(ssl, fd) != 1) return error.HandshakeFailed;
        if (self.server_name) |sn| {
            var sn_copy = sn;
            _ = SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, @ptrCast(&sn_copy));
            if (self.verify_peer) {
                _ = SSL_set1_host(ssl, sn_copy[0..self.server_name_len :0]);
            }
        }
        if (SSL_connect(ssl) != 1) return error.HandshakeFailed;
        return .{ .ssl = ssl };
    }
};

pub const TlsConn = struct {
    ssl: *SSL,

    pub fn read(self: *TlsConn, buf: []u8) TlsError!usize {
        if (buf.len == 0) return 0;
        const n = SSL_read(self.ssl, buf.ptr, @intCast(@min(buf.len, std.math.maxInt(c_int))));
        if (n > 0) return @intCast(n);
        const err = SSL_get_error(self.ssl, n);
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        return error.ReadFailed;
    }

    pub fn write(self: *TlsConn, data: []const u8) TlsError!usize {
        if (data.len == 0) return 0;
        const n = SSL_write(self.ssl, data.ptr, @intCast(@min(data.len, std.math.maxInt(c_int))));
        if (n > 0) return @intCast(n);
        return error.WriteFailed;
    }

    pub fn writeAll(self: *TlsConn, data: []const u8) TlsError!void {
        var off: usize = 0;
        while (off < data.len) {
            off += try self.write(data[off..]);
        }
    }

    pub fn close(self: *TlsConn) void {
        _ = SSL_shutdown(self.ssl);
        SSL_free(self.ssl);
    }
};
