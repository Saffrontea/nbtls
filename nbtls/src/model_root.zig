// SPDX-License-Identifier: BSD-2-Clause
//! libnbtls_model.a = the real nbtls.zig + the scripted OpenSSL double.
const nbtls = @import("nbtls.zig");

/// Same panic handler as libnbtls.a (it is chosen by the root module).
pub const panic = nbtls.panic;

comptime {
    _ = nbtls;
    _ = @import("sys_model.zig");
}
