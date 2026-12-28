const std = @import("std");

extern "c" fn flock(fd: c_int, operation: c_int) c_int;
extern "c" fn getpid() c_int;

const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;
const LOCK_UN: c_int = 8;

pub const LockError = error{
    Locked,
    OpenFailed,
    WriteFailed,
};

pub const FileLock = struct {
    fd: std.posix.fd_t,

    /// Acquires a non-blocking exclusive OS flock on `path`, truncates it, and writes `<pid>\n`.
    /// Never unlinks on release so the inode remains stable against concurrent opens.
    pub fn tryExclusive(path: []const u8) LockError!FileLock {
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        if (path.len >= path_buf.len) return error.OpenFailed;
        @memcpy(path_buf[0..path.len], path);
        path_buf[path.len] = 0;
        const path_z: [*:0]const u8 = path_buf[0..path.len :0];

        const flags: std.c.O = .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .CLOEXEC = true,
        };
        const fd = std.c.open(path_z, flags, @as(std.c.mode_t, 0o600));
        if (fd < 0) return error.OpenFailed;
        errdefer _ = std.c.close(fd);

        if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
            return error.Locked;
        }

        _ = std.c.ftruncate(fd, 0);
        _ = std.c.lseek(fd, 0, std.c.SEEK.SET);
        var pid_buf: [32]u8 = undefined;
        const pid_str = std.fmt.bufPrint(&pid_buf, "{d}\n", .{getpid()}) catch "";
        if (pid_str.len > 0) {
            _ = std.c.write(fd, pid_str.ptr, pid_str.len);
        }

        return .{ .fd = fd };
    }

    pub fn release(self: *FileLock) void {
        if (self.fd >= 0) {
            _ = flock(self.fd, LOCK_UN);
            _ = std.c.close(self.fd);
            self.fd = -1;
        }
    }
};

test "filelock exclusive contention" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const real_len = try tmp_dir.dir.realPath(std.testing.io, &path_buf);
    const real = path_buf[0..real_len];
    var lock_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const lock_path = try std.fmt.bufPrint(&lock_path_buf, "{s}/LOCK", .{real});

    var l1 = try FileLock.tryExclusive(lock_path);
    try std.testing.expectError(error.Locked, FileLock.tryExclusive(lock_path));
    l1.release();

    var l2 = try FileLock.tryExclusive(lock_path);
    l2.release();
}
