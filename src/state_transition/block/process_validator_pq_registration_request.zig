const std = @import("std");
const Allocator = std.mem.Allocator;
const ForkSeq = @import("config").ForkSeq;
const BeaconState = @import("fork_types").BeaconState;
const ForkTypes = @import("fork_types").ForkTypes;
const EpochCache = @import("../cache/epoch_cache.zig").EpochCache;
const PqRegistrationPositionsCache = @import("../cache/pq_registration_cache.zig").PqRegistrationPositionsCache;
const getValidatorPqRegistration = @import("../utils/heze.zig").getValidatorPqRegistration;
const isPqPubkeyRegisteredByOther = @import("../utils/heze.zig").isPqPubkeyRegisteredByOther;
const upsertValidatorPqRegistration = @import("../utils/heze.zig").upsertValidatorPqRegistration;
const c = @import("constants");
const ct = @import("consensus_types");
const preset = @import("preset").preset;
const izar = @import("../utils/izar.zig");
const computeEpochAtSlot = @import("../utils/epoch.zig").computeEpochAtSlot;
const hasExecutionWithdrawalCredential = @import("../utils/electra.zig").hasExecutionWithdrawalCredential;
const isActiveValidatorView = @import("../utils/validator.zig").isActiveValidatorView;

pub fn processValidatorPqRegistrationRequest(
    comptime fork: ForkSeq,
    io: std.Io,
    epoch_cache: *EpochCache,
    state: *BeaconState(fork),
    pq_registration_positions: *PqRegistrationPositionsCache,
    request: *const ForkTypes(fork).ValidatorPQRegistrationRequest.Type,
) !void {
    const validator_index = epoch_cache.pubkey_cache.get(io, request.validator_pubkey) orelse return;
    const validator_count = try state.validatorsCount();
    if (validator_index >= validator_count) return;

    var validators = try state.validators();
    var validator = try validators.getReadonly(@intCast(validator_index));
    if (try validator.get("exit_epoch") != c.FAR_FUTURE_EPOCH) return;

    const withdrawal_credentials = try validator.getFieldRoot("withdrawal_credentials");
    if (!hasExecutionWithdrawalCredential(withdrawal_credentials)) return;
    if (!std.mem.eql(u8, withdrawal_credentials[12..], &request.source_address)) return;

    var target_index = validator_index;
    var pq_data = request.pq_data;
    // A request is a consolidation if the first 32 bytes of its PQ data are zero
    if (std.mem.allEqual(u8, request.pq_data[0..32], 0)) {
        // The last 48 bytes of the PQ data are the public key of the target
        target_index = epoch_cache.pubkey_cache.get(io, request.pq_data[32..80].*) orelse return;
        if (target_index >= validator_count) return;
        if (target_index == validator_index) return;
        if (request.sweep_threshold != 0) return;

        const target_validator = try validators.getReadonly(@intCast(target_index));
        if (!try isActiveValidatorView(target_validator, epoch_cache.epoch)) return;
        if (try target_validator.get("exit_epoch") != c.FAR_FUTURE_EPOCH) return;

        // Verify the target has registered for itself
        const target_registration = try getValidatorPqRegistration(fork, state, pq_registration_positions, target_index) orelse return;
        if (target_registration.target_index != target_index) return;
        pq_data = @splat(0);
    } else {
        if (try isPqPubkeyRegisteredByOther(fork, io, epoch_cache, state, pq_registration_positions, validator_index, request.pq_data[0..40].*)) return;
    }

    try upsertValidatorPqRegistration(fork, io, epoch_cache, state, pq_registration_positions, &.{
        .validator_index = validator_index,
        .pq_data = pq_data,
        .target_index = target_index,
        .sweep_threshold = request.sweep_threshold,
        .slot = try state.slot(),
    });
}

/// The requests of one payload in Izar. They let a validator that the upgrade exited for having no registration register:
/// its balance moves to a pending deposit, which creates a validator with the new key once it is finalized.
pub fn processLateRegistrationRequests(
    allocator: Allocator,
    io: std.Io,
    epoch_cache: *const EpochCache,
    state: *BeaconState(.izar),
    requests: []const ct.izar.ValidatorPQRegistrationRequest.Type,
) !void {
    // Loaded for the first request that needs it, the queue can be long
    var pending_pubkeys: ?std.AutoHashMapUnmanaged([48]u8, void) = null;
    defer if (pending_pubkeys) |*pubkeys| pubkeys.deinit(allocator);

    for (requests) |*request| {
        // A request is a consolidation if the first 32 bytes of its PQ data are zero
        if (std.mem.allEqual(u8, request.pq_data[0..32], 0)) continue;

        // Only an unregistered validator holds the key derived from its BLS public key
        const legacy_pubkey = izar.computeLegacyXmssPubkey(&request.validator_pubkey);
        const validator_index = try izar.findXmssValidatorIndex(io, epoch_cache, state, &legacy_pubkey) orelse continue;
        var validators = try state.validators();
        var validator: ct.izar.Validator.Type = undefined;
        try validators.getValue(@intCast(validator_index), &validator);
        if (!std.mem.eql(u8, &validator.execution_address, &request.source_address)) continue;
        if (validator.slashed) continue;
        if (computeEpochAtSlot(try state.slot()) >= validator.withdrawable_epoch) continue;
        var balances = try state.balances();
        const balance = try balances.get(@intCast(validator_index));
        if (balance < preset.MIN_ACTIVATION_BALANCE) continue;
        // The sweep could otherwise withdraw stake without delay
        if (@as(u64, request.sweep_threshold) * preset.EFFECTIVE_BALANCE_INCREMENT < validator.effective_balance) continue;

        const xmss_pubkey = request.pq_data[0..40];
        if (try izar.findXmssValidatorIndex(io, epoch_cache, state, xmss_pubkey) != null) continue;
        var pending_deposits = try state.pendingDeposits();
        if (pending_pubkeys == null) pending_pubkeys = try pendingDepositPubkeys(allocator, pending_deposits);
        const deposit_pubkey = izar.padXmssPubkey(xmss_pubkey);
        if ((try pending_pubkeys.?.getOrPut(allocator, deposit_pubkey)).found_existing) continue;

        try balances.set(@intCast(validator_index), 0);
        var withdrawal_credentials: [32]u8 = @splat(0);
        withdrawal_credentials[0] = c.COMPOUNDING_WITHDRAWAL_PREFIX;
        std.mem.writeInt(u16, withdrawal_credentials[1..3], request.sweep_threshold, .little);
        withdrawal_credentials[12..32].* = validator.execution_address;
        try pending_deposits.pushValue(&.{
            .pubkey = deposit_pubkey,
            .withdrawal_credentials = withdrawal_credentials,
            .amount = balance,
            .signature = request.pq_data[40..80].* ++ @as([56]u8, @splat(0)),
            .slot = try state.slot(),
        });
    }
}

fn pendingDepositPubkeys(allocator: Allocator, pending_deposits: anytype) !std.AutoHashMapUnmanaged([48]u8, void) {
    const deposits = try pending_deposits.getAllReadonlyValues(allocator);
    defer allocator.free(deposits);
    var pubkeys: std.AutoHashMapUnmanaged([48]u8, void) = .empty;
    errdefer pubkeys.deinit(allocator);
    try pubkeys.ensureTotalCapacity(allocator, @intCast(deposits.len));
    for (deposits) |*deposit| pubkeys.putAssumeCapacity(deposit.pubkey, {});
    return pubkeys;
}

test {
    _ = @import("process_validator_pq_registration_request_test.zig");
}
