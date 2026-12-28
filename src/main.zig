const std = @import("std");
const zlopdb = @import("zlopdb");

pub fn main(init: std.process.Init) !void {
    try zlopdb.cli.cli.run(init);
}

test "main links zlopdb library" {
    _ = zlopdb.cli.cli.VERSION;
}
