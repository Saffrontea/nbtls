// SPDX-License-Identifier: BSD-2-Clause
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    // OpenSSL outside the default search paths (ports OpenSSL, unpacked -dev packages, ...)
    // B1: the QUIC part (OpenSSL >= 3.5) only on request
    const quic = b.option(bool, "quic", "build the QUIC part (nbtls_quic.h; needs OpenSSL >= 3.5)") orelse false;
    const ossl: Ossl = .{
        .include = b.option([]const []const u8, "openssl-include", "OpenSSL include dir (repeatable)") orelse &.{},
        .lib = b.option([]const []const u8, "openssl-lib", "OpenSSL library dir (repeatable)") orelse &.{},
    };

    // Static library: libssl/libcrypto are linked by the consumer, not bundled
    // (linkSystemLibrary on this module would put /usr/lib/libssl.so into the archive).
    const lib = b.addLibrary(.{ .name = "nbtls", .linkage = .static, .root_module = nbtlsModule(b, target, optimize, ossl, quic) });
    lib.bundle_compiler_rt = true;
    b.installArtifact(lib);
    b.installFile("include/nbtls.h", "include/nbtls.h");
    if (quic) b.installFile("include/nbtls_quic.h", "include/nbtls_quic.h");
    // B2: the .pc says whether the QUIC part is in
    const pc = b.addWriteFiles().add("nbtls.pc", b.fmt("{s}quic={s}\n", .{ @embedFile("pkgconfig/nbtls.pc"), if (quic) "yes" else "no" }));
    b.getInstallStep().dependOn(&b.addInstallFile(pc, "lib/pkgconfig/nbtls.pc").step);

    // C example (also a compile check of nbtls.h as a consumer sees it)
    const ex_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    ex_mod.addCSourceFile(.{ .file = b.path("examples/https_get.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    ex_mod.addIncludePath(b.path("include"));
    ossl.apply(ex_mod, true);
    ex_mod.linkLibrary(lib);
    ex_mod.linkSystemLibrary("ssl", .{});
    ex_mod.linkSystemLibrary("crypto", .{});
    const ex = b.addExecutable(.{ .name = "https_get", .root_module = ex_mod });
    b.step("example", "build examples/https_get").dependOn(&b.addInstallArtifact(ex, .{}).step);

    // Model build: identical nbtls.zig, OpenSSL replaced by the scripted double.
    const model_mod = b.createModule(.{
        .root_source_file = b.path("src/model_root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
    });
    model_mod.addIncludePath(b.path("include"));
    model_mod.addIncludePath(b.path("abi"));
    model_mod.addOptions("build_options", buildOptions(b, false)); // the double has no QUIC
    ossl.apply(model_mod, false);
    const model = b.addLibrary(.{ .name = "nbtls_model", .linkage = .static, .root_module = model_mod });
    model.bundle_compiler_rt = true;
    // test-only: installed by `zig build model`, not by a plain install
    b.step("model", "install libnbtls_model.a (scripted OpenSSL, for model/)").dependOn(&b.addInstallArtifact(model, .{}).step);

    // Zig unit tests: a separate module instance that links OpenSSL.
    const test_mod = nbtlsModule(b, target, optimize, ossl, quic);
    ossl.apply(test_mod, true);
    test_mod.linkSystemLibrary("ssl", .{});
    test_mod.linkSystemLibrary("crypto", .{});
    const tests = b.addTest(.{ .root_module = test_mod });
    b.step("test", "zig unit tests").dependOn(&b.addRunArtifact(tests).step);
}

const Ossl = struct {
    include: []const []const u8,
    lib: []const []const u8,

    fn apply(o: Ossl, m: *std.Build.Module, link_dirs: bool) void {
        for (o.include) |p| m.addSystemIncludePath(.{ .cwd_relative = p });
        if (link_dirs) for (o.lib) |p| m.addLibraryPath(.{ .cwd_relative = p });
    }
};

fn buildOptions(b: *std.Build, quic: bool) *std.Build.Step.Options {
    const o = b.addOptions();
    o.addOption(bool, "quic", quic);
    return o;
}

fn nbtlsModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, ossl: Ossl, quic: bool) *std.Build.Module {
    const mod = b.createModule(.{
        .root_source_file = b.path("src/nbtls.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true, // consumers (e.g. Rust) link PIE executables
    });
    mod.addIncludePath(b.path("include"));
    mod.addIncludePath(b.path("abi"));
    mod.addCSourceFile(.{ .file = b.path("abi/nbtls_sys.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    if (quic) mod.addCSourceFile(.{ .file = b.path("abi/nbtls_sys_quic.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    mod.addOptions("build_options", buildOptions(b, quic));
    ossl.apply(mod, false);
    return mod;
}
