const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const openssl_prefix = b.option([]const u8, "openssl-prefix", "Path to OpenSSL prefix") orelse "/opt/homebrew/opt/openssl";
    const zstd_prefix = b.option([]const u8, "zstd-prefix", "Path to zstd prefix") orelse "/opt/homebrew/opt/zstd";

    const mod = b.addModule("zlopdb", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    configureNativeLibs(b, mod, openssl_prefix, zstd_prefix);

    const exe = b.addExecutable(.{
        .name = "zlopdb",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "zlopdb", .module = mod },
            },
        }),
    });
    configureNativeLibs(b, exe.root_module, openssl_prefix, zstd_prefix);

    b.installArtifact(exe);

    // Exported C ABI shared & static library (libzlopdb + include/zlopdb.h)
    const c_lib_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    configureNativeLibs(b, c_lib_mod, openssl_prefix, zstd_prefix);

    const static_lib = b.addLibrary(.{
        .name = "zlopdb",
        .linkage = .static,
        .root_module = c_lib_mod,
    });
    static_lib.installHeader(b.path("include/zlopdb.h"), "zlopdb.h");
    b.installArtifact(static_lib);

    const shared_lib = b.addLibrary(.{
        .name = "zlopdb",
        .linkage = .dynamic,
        .root_module = c_lib_mod,
    });
    b.installArtifact(shared_lib);

    const run_step = b.step("run", "Run zlopdb");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);
    run_cmd.step.dependOn(b.getInstallStep());

    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const exe_tests = b.addTest(.{
        .root_module = exe.root_module,
    });
    const run_exe_tests = b.addRunArtifact(exe_tests);

    const test_step = b.step("test", "Run all tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_exe_tests.step);
}

fn configureNativeLibs(b: *std.Build, mod: *std.Build.Module, openssl_prefix: []const u8, zstd_prefix: []const u8) void {
    mod.addIncludePath(.{ .cwd_relative = b.fmt("{s}/include", .{openssl_prefix}) });
    mod.addLibraryPath(.{ .cwd_relative = b.fmt("{s}/lib", .{openssl_prefix}) });
    mod.addIncludePath(.{ .cwd_relative = b.fmt("{s}/include", .{zstd_prefix}) });
    mod.addLibraryPath(.{ .cwd_relative = b.fmt("{s}/lib", .{zstd_prefix}) });
    mod.linkSystemLibrary("ssl", .{ .use_pkg_config = .no });
    mod.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });
    mod.linkSystemLibrary("zstd", .{ .use_pkg_config = .no });
}
