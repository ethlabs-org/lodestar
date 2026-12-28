const js = @import("zapi:zapi").js;
const st = @import("state_transition");

pub fn deinitReusedEpochTransitionCache() void {
    st.deinitReusedEpochTransitionCache();
}

pub fn keepLastIzarUpgrade(keep: js.Boolean) !void {
    st.keepLastIzarUpgrade(try keep.toBool());
}
