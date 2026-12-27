const std = @import("std");
const ct = @import("consensus_types");
const c = @import("constants");
const preset = @import("preset").preset;
const CachedBeaconState = @import("../cache/state_cache.zig").CachedBeaconState;
const PubkeyCache = @import("../cache/pubkey_cache.zig").PubkeyCache;
const processWithdrawalRequest = @import("process_withdrawal_request.zig").processWithdrawalRequest;
const getExitChurnLimit = @import("../utils/validator.zig").getExitChurnLimit;
const processLateRegistrationRequests = @import("process_validator_pq_registration_request.zig").processLateRegistrationRequests;
const izar = @import("../utils/izar.zig");
const upgrade_test = @import("../slot/upgrade_state_to_izar_test.zig");
const Fixture = upgrade_test.Fixture;
const pqData = upgrade_test.pqData;
const credentials_a = upgrade_test.credentials_a;
const setDeposits = upgrade_test.setDeposits;
const depositFor = upgrade_test.depositFor;
const getValidator = upgrade_test.getValidator;
const getBalance = upgrade_test.getBalance;
const destroy = upgrade_test.destroy;
const stateRoot = upgrade_test.stateRoot;
const toEpoch = upgrade_test.toEpoch;
const eth = upgrade_test.eth;
const upgrade_epoch = upgrade_test.upgrade_epoch;
const upgrade_slot = upgrade_test.upgrade_slot;
const validator_count = upgrade_test.validator_count;
const unregistered_index = upgrade_test.unregistered_index;
const unfinalized_index = upgrade_test.unfinalized_index;
const overwritten_index = upgrade_test.overwritten_index;
const late_index = upgrade_test.late_index;

const Request = ct.izar.ValidatorPQRegistrationRequest.Type;
const PendingDeposit = ct.electra.PendingDeposit.Type;
const Validator = ct.izar.Validator.Type;
const allocator = std.testing.allocator;
const io = std.testing.io;

fn blsRequest(fixture: *const Fixture, index: usize, key: usize, sweep_threshold: u16) Request {
    return .{
        .source_address = @splat(0),
        .validator_pubkey = fixture.validator_pubkeys[index],
        .pq_data = pqData(key),
        .sweep_threshold = sweep_threshold,
    };
}

fn process(cached: *CachedBeaconState, requests: []const Request) !void {
    try processLateRegistrationRequests(allocator, io, cached.epoch_cache, cached.state.castToFork(.izar), requests);
    try cached.state.commit();
}

fn finalize(cached: *CachedBeaconState, epoch: u64) !void {
    const checkpoint: ct.phase0.Checkpoint.Type = .{ .epoch = epoch, .root = @splat(0x22) };
    try cached.state.castToFork(.izar).inner.setValue("finalized_checkpoint", &checkpoint);
}

/// Finalizes the upgrade epoch and applies the finalized registrations, two epochs after the upgrade
fn settle(cached: *CachedBeaconState) !void {
    try toEpoch(cached, 1);
    try finalize(cached, upgrade_epoch);
    try toEpoch(cached, 2);
}

fn queue(cached: *CachedBeaconState) ![]PendingDeposit {
    var deposits = try cached.state.castToFork(.izar).pendingDeposits();
    return deposits.getAllReadonlyValues(allocator);
}

fn indexOf(cached: *CachedBeaconState, key: [40]u8) !?u64 {
    return izar.findXmssValidatorIndex(io, cached.epoch_cache, cached.state.castToFork(.izar), &key);
}

fn keyOf(id: usize) [40]u8 {
    return pqData(id)[0..40].*;
}

test "a late registration moves the balance of an unregistered validator to a pending deposit" {
    var fixture: Fixture = undefined;
    try fixture.init(allocator);
    defer fixture.deinit();
    try setDeposits(fixture.cached, &.{depositFor(upgrade_test.unknown_bls_pubkey, [_]u8{0x01} ++ @as([31]u8, @splat(0)), 40 * eth)});
    try fixture.upgrade();
    const cached = fixture.cached;
    const state = cached.state.castToFork(.izar);
    var balances = try state.balances();
    const balance = try balances.get(unregistered_index);
    const before = try getValidator(cached, unregistered_index);
    // The balance is below the effective balance and above 32 ETH
    try std.testing.expect(balance < before.effective_balance and before.effective_balance == 40 * eth);

    const valid = blsRequest(&fixture, unregistered_index, 900, 40);
    var consolidation = valid;
    consolidation.pq_data[0..32].* = @splat(0);
    var unknown = valid;
    unknown.validator_pubkey = @splat(0x98);
    var other_sender = valid;
    other_sender.source_address[19] = 1;
    var refund_owner = valid;
    refund_owner.validator_pubkey = upgrade_test.unknown_bls_pubkey;
    var xmss_named = valid;
    xmss_named.validator_pubkey = izar.padXmssPubkey(&before.pubkey);
    try balances.set(overwritten_index, 32 * eth - 1);
    try cached.state.commit();
    const unchanged = try stateRoot(cached);
    for ([_]Request{
        consolidation,
        unknown,
        other_sender,
        refund_owner,
        xmss_named,
        // Registered in time
        blsRequest(&fixture, 1, 900, 8192),
        blsRequest(&fixture, upgrade_test.slashed_index, 900, 8192),
        blsRequest(&fixture, overwritten_index, 900, 8192),
        blsRequest(&fixture, unregistered_index, 900, 39),
        blsRequest(&fixture, unregistered_index, 900, 0),
    }) |request| {
        try process(cached, &.{request});
        try std.testing.expectEqual(unchanged, try stateRoot(cached));
    }

    try balances.set(overwritten_index, 32 * eth);
    // The second request of the same validator finds no balance
    try process(cached, &.{ valid, blsRequest(&fixture, unregistered_index, 901, 40), blsRequest(&fixture, overwritten_index, 902, 0xffff), blsRequest(&fixture, upgrade_test.exiting_index, 903, 40) });
    try std.testing.expectEqual(0, try balances.get(unregistered_index));
    try std.testing.expectEqual(before, try getValidator(cached, unregistered_index));
    const deposits = try queue(cached);
    defer allocator.free(deposits);
    try std.testing.expectEqual(3, deposits.len);
    const pq_data = pqData(900);
    try std.testing.expectEqual(PendingDeposit{
        .pubkey = @as([8]u8, @splat(0)) ++ pq_data[0..40].*,
        .withdrawal_credentials = [_]u8{ 0x02, 40, 0 } ++ @as([29]u8, @splat(0)),
        .amount = balance,
        .signature = pq_data[40..80].* ++ @as([56]u8, @splat(0)),
        .slot = upgrade_slot,
    }, deposits[0]);
    try std.testing.expectEqualSlices(u8, &.{ 0x02, 0xff, 0xff }, deposits[1].withdrawal_credentials[0..3]);
    try std.testing.expectEqual(32 * eth, deposits[1].amount);

    try settle(cached);
    try std.testing.expectEqual(preset.MAX_EFFECTIVE_BALANCE_IZAR, (try getValidator(cached, validator_count + 2)).max_effective_balance);
}

test "every validator without a registration that counts can register late until it is withdrawable" {
    var fixture: Fixture = undefined;
    try fixture.init(allocator);
    defer fixture.deinit();
    const cached = fixture.cached;
    const heze_state = cached.state.castToFork(.heze);
    var balances = try heze_state.balances();
    try balances.set(upgrade_test.exited_index, 33 * eth);
    try cached.state.commit();
    try fixture.upgrade();

    // The upgrade sets the withdrawable epoch of an unregistered validator to the upgrade epoch plus the delay
    const delay = fixture.config.chain.UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY;
    try std.testing.expectEqual(upgrade_epoch + delay, (try getValidator(cached, upgrade_test.exited_index)).withdrawable_epoch);
    try std.testing.expectEqual(upgrade_epoch, (try getValidator(cached, upgrade_test.exiting_index)).exit_epoch);
    const indices = [_]usize{ upgrade_test.exited_index, upgrade_test.exiting_index, unfinalized_index, overwritten_index };
    var requests: [indices.len]Request = undefined;
    // The keys whose registrations did not count can be used again
    for (indices, &requests) |index, *request| request.* = blsRequest(&fixture, index, index, 8192);
    var before: [indices.len]Validator = undefined;
    for (indices, &before) |index, *validator| validator.* = try getValidator(cached, index);
    try process(cached, &requests);
    try settle(cached);
    for (indices, before, validator_count..) |index, validator, new_index| {
        try std.testing.expectEqual(0, try getBalance(cached, index));
        try std.testing.expectEqual(new_index, try indexOf(cached, keyOf(index)));
        const old = try getValidator(cached, index);
        try std.testing.expectEqual(validator.pubkey, old.pubkey);
        try std.testing.expectEqual(validator.exit_epoch, old.exit_epoch);
        try std.testing.expectEqual(validator.withdrawable_epoch, old.withdrawable_epoch);
    }
}

test "a validator withdrawable from the upgrade epoch on cannot register late" {
    var fixture: Fixture = undefined;
    try fixture.init(allocator);
    defer fixture.deinit();
    const cached = fixture.cached;
    try fixture.upgrade();
    // Set after the upgrade, which rewrites the withdrawable epoch of unregistered validators
    var validators = try cached.state.castToFork(.izar).validators();
    var exited = try validators.get(upgrade_test.exited_index);
    try exited.set("withdrawable_epoch", upgrade_epoch);
    try cached.state.commit();

    try std.testing.expectEqual(upgrade_epoch, (try getValidator(cached, upgrade_test.exited_index)).withdrawable_epoch);
    const unchanged = try stateRoot(cached);
    try process(cached, &.{blsRequest(&fixture, upgrade_test.exited_index, 900, 8192)});
    try std.testing.expectEqual(unchanged, try stateRoot(cached));

    // One epoch earlier the same request counts
    var later = try cached.state.castToFork(.izar).validators();
    var still_counted = try later.get(upgrade_test.exited_index);
    try still_counted.set("withdrawable_epoch", upgrade_epoch + 1);
    try cached.state.commit();
    try process(cached, &.{blsRequest(&fixture, upgrade_test.exited_index, 900, 8192)});
    try std.testing.expectEqual(0, try getBalance(cached, upgrade_test.exited_index));
    const deposits = try queue(cached);
    defer allocator.free(deposits);
    try std.testing.expectEqual(1, deposits.len);
}

test "the first valid request of a payload wins its key, an ignored one does not reserve it" {
    var fixture: Fixture = undefined;
    try fixture.init(allocator);
    defer fixture.deinit();
    try fixture.upgrade();
    const cached = fixture.cached;
    const kept = try getBalance(cached, unfinalized_index);
    try process(cached, &.{
        blsRequest(&fixture, unregistered_index, 900, 0),
        blsRequest(&fixture, unregistered_index, 900, 39),
        // Held by a validator
        blsRequest(&fixture, unregistered_index, 1, 40),
        blsRequest(&fixture, overwritten_index, 900, 40),
        blsRequest(&fixture, unfinalized_index, 900, 40),
        blsRequest(&fixture, unregistered_index, 901, 40),
    });
    // Queued by an earlier payload
    try process(cached, &.{blsRequest(&fixture, unfinalized_index, 901, 40)});
    try std.testing.expectEqual(kept, try getBalance(cached, unfinalized_index));
    try std.testing.expectEqual(0, try getBalance(cached, overwritten_index));
    try std.testing.expectEqual(0, try getBalance(cached, unregistered_index));
    const deposits = try queue(cached);
    defer allocator.free(deposits);
    try std.testing.expectEqual(2, deposits.len);
    try std.testing.expectEqual(izar.padXmssPubkey(&keyOf(900)), deposits[0].pubkey);

    // Held by the validator that the queue created
    try settle(cached);
    try process(cached, &.{blsRequest(&fixture, unfinalized_index, 900, 40)});
    try std.testing.expect(try getBalance(cached, unfinalized_index) > 32 * eth);
}

test "finalized registrations create validators in order up to the limit" {
    var fixture: Fixture = undefined;
    try fixture.init(allocator);
    defer fixture.deinit();
    try fixture.upgrade();
    const cached = fixture.cached;
    const limit = preset.MAX_PENDING_DEPOSITS_PER_EPOCH_IZAR;
    // The stall: registrations of two epochs, none finalized
    try process(cached, &.{ blsRequest(&fixture, unregistered_index, 900, 40), blsRequest(&fixture, unfinalized_index, 901, 40) });
    {
        var pending = try cached.state.castToFork(.izar).pendingDeposits();
        for (0..limit - 1) |i| {
            var deposit = depositFor(izar.padXmssPubkey(&keyOf(1000 + i)), [_]u8{ 0x02, 64, 0 } ++ @as([29]u8, @splat(0x44)), 33 * eth);
            deposit.slot = upgrade_slot;
            try pending.pushValue(&deposit);
        }
        try cached.state.commit();
    }
    try toEpoch(cached, 1);
    try process(cached, &.{blsRequest(&fixture, overwritten_index, 902, 40)});
    try toEpoch(cached, 3);
    const state = cached.state.castToFork(.izar);
    try std.testing.expectEqual(validator_count, try state.validatorsCount());

    // The start of the epoch of the first registrations is finalized, one more than the limit is there
    try finalize(cached, upgrade_epoch);
    try toEpoch(cached, 4);
    try std.testing.expectEqual(validator_count + limit, try state.validatorsCount());
    const created = try getValidator(cached, validator_count);
    const pq_data = pqData(900);
    try std.testing.expectEqualSlices(u8, pq_data[0..40], &created.pubkey);
    try std.testing.expectEqualSlices(u8, pq_data[40..80], &created.vrf_root);
    try std.testing.expectEqual(40 * eth, created.max_effective_balance);
    try std.testing.expectEqual(39 * eth, created.effective_balance);
    try std.testing.expectEqual(c.FAR_FUTURE_EPOCH, created.exit_epoch);
    try std.testing.expectEqual(keyOf(901), (try getValidator(cached, validator_count + 1)).pubkey);
    try std.testing.expectEqual(keyOf(1000 + limit - 3), (try getValidator(cached, validator_count + limit - 1)).pubkey);
    try std.testing.expectEqual(pq_data[0..40].*, fixture.pubkeys.getXmssPubkey(io, validator_count).?);
    try std.testing.expectEqual(0, try state.depositBalanceToConsume());

    // The last one of the first epoch, then the first unfinalized one stops the loop
    try toEpoch(cached, 5);
    try std.testing.expectEqual(validator_count + limit + 1, try state.validatorsCount());
    const deposits = try queue(cached);
    defer allocator.free(deposits);
    try std.testing.expectEqual(1, deposits.len);
    try std.testing.expectEqual(izar.padXmssPubkey(&keyOf(902)), deposits[0].pubkey);

    try finalize(cached, upgrade_epoch + 3);
    try toEpoch(cached, 6);
    try std.testing.expectEqual(validator_count + limit + 2, try state.validatorsCount());
    try std.testing.expectEqual(upgrade_epoch + 5, (try getValidator(cached, validator_count)).activation_eligibility_epoch);
    // The finalized eligibility activates it
    try finalize(cached, upgrade_epoch + 5);
    try toEpoch(cached, 8);
    try std.testing.expect((try getValidator(cached, validator_count)).activation_epoch != c.FAR_FUTURE_EPOCH);

    const loaded = try fixture.reload(cached, &fixture.pubkeys);
    defer destroy(loaded);
    try std.testing.expectEqualSlices(u16, loaded.epoch_cache.getEffectiveBalanceIncrements().items, cached.epoch_cache.getEffectiveBalanceIncrements().items);
    try toEpoch(loaded, 9);
    try toEpoch(cached, 9);
    try std.testing.expectEqual(try stateRoot(loaded), try stateRoot(cached));
}

/// Branches from one Heze state. On `registered`, `late_index` has the key it registered. On `derived` that registration
/// is not finalized, the upgrade exits the validator and its owner registers the same key again.
const Branches = struct {
    fixture: Fixture,
    registered: *CachedBeaconState,
    derived: *CachedBeaconState,

    fn init(self: *Branches) !void {
        try self.fixture.init(allocator);
        errdefer self.fixture.deinit();
        self.registered = self.fixture.cached;
        try setDeposits(self.registered, &.{});
        self.derived = try self.registered.clone(allocator, .{});
        errdefer destroy(self.derived);
        // The fixture leaves no room for two finalized checkpoints, so the registration itself is later
        var registrations = try self.derived.state.castToFork(.heze).inner.get("validator_pq_registrations");
        try registrations.setValue(late_index, &.{ .validator_index = late_index, .pq_data = pqData(late_index), .target_index = late_index, .sweep_threshold = 0, .slot = upgrade_test.finalized_slot + 1 });
        const leftovers = [_]PendingDeposit{
            depositFor(@splat(0x91), credentials_a, eth),
            depositFor(@splat(0x92), credentials_a, 2 * eth),
        };
        try setDeposits(self.derived, &leftovers);
        try setDeposits(self.registered, leftovers[1..]);
    }

    fn deinit(self: *Branches) void {
        destroy(self.derived);
        self.fixture.deinit();
    }

    fn upgradeDerived(self: *Branches) !void {
        try toEpoch(self.derived, 0);
        try process(self.derived, &.{blsRequest(&self.fixture, late_index, late_index, 40)});
        try settle(self.derived);
    }

    /// Another validator asks for the key of `late_index`, and for an unused one
    fn finish(self: *Branches, cached: *CachedBeaconState) ![32]u8 {
        try process(cached, &.{ blsRequest(&self.fixture, unregistered_index, late_index, 40), blsRequest(&self.fixture, unfinalized_index, 900, 40), blsRequest(&self.fixture, late_index, 901, 40) });
        try toEpoch(cached, 3);
        try finalize(cached, upgrade_epoch + 2);
        try toEpoch(cached, 4);
        return stateRoot(cached);
    }
};

test "a node that processed both branches computes the roots of nodes that saw one" {
    var registered_root: [32]u8 = undefined;
    var derived_root: [32]u8 = undefined;
    {
        var alone: Branches = undefined;
        try alone.init();
        defer alone.deinit();
        try toEpoch(alone.registered, 2);
        registered_root = try alone.finish(alone.registered);
        // Its owner's key is taken, one validator joins
        try std.testing.expectEqual(validator_count + 2, try alone.registered.state.castToFork(.izar).validatorsCount());
        try std.testing.expect(try getBalance(alone.registered, unregistered_index) > 32 * eth);
    }
    {
        var alone: Branches = undefined;
        try alone.init();
        defer alone.deinit();
        try alone.upgradeDerived();
        derived_root = try alone.finish(alone.derived);
        try std.testing.expectEqual(validator_count + 4, try alone.derived.state.castToFork(.izar).validatorsCount());
        try std.testing.expect(try getBalance(alone.derived, unregistered_index) > 32 * eth);
    }

    for ([_]bool{ false, true }) |derived_last| {
        var both: Branches = undefined;
        try both.init();
        defer both.deinit();
        if (!derived_last) try both.upgradeDerived();
        try toEpoch(both.registered, 2);
        if (derived_last) try both.upgradeDerived();

        const key = keyOf(late_index);
        const derived_key = izar.computeLegacyXmssPubkey(&both.fixture.validator_pubkeys[late_index]);
        const leftover_key = izar.computeRefundPubkey(&@as([48]u8, @splat(0x92)), &credentials_a);
        try std.testing.expectEqual(late_index, try indexOf(both.registered, key));
        try std.testing.expectEqual(validator_count + 2, try indexOf(both.derived, key));
        try std.testing.expectEqual(null, try indexOf(both.registered, derived_key));
        try std.testing.expectEqual(late_index, try indexOf(both.derived, derived_key));
        try std.testing.expectEqual(validator_count, try indexOf(both.registered, leftover_key));
        try std.testing.expectEqual(validator_count + 1, try indexOf(both.derived, leftover_key));
        // The branch where the validator is active needs its key at the old index, the other one at the new
        try std.testing.expectEqual(key, both.fixture.pubkeys.getXmssPubkey(io, late_index));
        try std.testing.expectEqual(key, both.fixture.pubkeys.getXmssPubkey(io, validator_count + 2));

        try std.testing.expectEqual(derived_root, try both.finish(both.derived));
        try std.testing.expectEqual(registered_root, try both.finish(both.registered));
    }
}

test "a leftover of an abandoned branch does not replace the key of a returned validator" {
    var branches: Branches = undefined;
    try branches.init();
    defer branches.deinit();
    const cached = branches.registered;
    try toEpoch(cached, 0);
    try process(cached, &.{blsRequest(&branches.fixture, unregistered_index, 900, 40)});
    try settle(cached);
    try std.testing.expectEqual(validator_count + 1, try indexOf(cached, keyOf(900)));

    // The other branch has a leftover at that index
    try toEpoch(branches.derived, 0);
    try std.testing.expectEqual(upgrade_epoch, (try getValidator(branches.derived, validator_count + 1)).exit_epoch);
    try std.testing.expectEqual(keyOf(900), branches.fixture.pubkeys.getXmssPubkey(io, validator_count + 1));
    const loaded = try branches.fixture.reload(branches.derived, &branches.fixture.pubkeys);
    defer destroy(loaded);
    try std.testing.expectEqual(keyOf(900), branches.fixture.pubkeys.getXmssPubkey(io, validator_count + 1));
}

fn expectSameDuties(expected: *CachedBeaconState, actual: *CachedBeaconState) !void {
    for ([_]u64{ expected.epoch_cache.epoch - 1, expected.epoch_cache.epoch, expected.epoch_cache.epoch + 1 }) |epoch| {
        const committees = expected.epoch_cache.getShufflingAtEpochOrNull(epoch).?;
        const actual_committees = actual.epoch_cache.getShufflingAtEpochOrNull(epoch).?;
        try std.testing.expectEqualSlices(u32, committees.active_indices, actual_committees.active_indices);
        try std.testing.expectEqualSlices(u32, committees.shuffling, actual_committees.shuffling);
    }
    try std.testing.expectEqual(expected.epoch_cache.proposers, actual.epoch_cache.proposers);
}

test "both branches continue the same from a state loaded before or after the fork" {
    var branches: Branches = undefined;
    try branches.init();
    defer branches.deinit();
    const fixture = &branches.fixture;
    for ([_]*CachedBeaconState{ branches.registered, branches.derived }) |cached| {
        // A restart with the keys of nobody, and a load beside the states of the other branch
        var fresh = [_]PubkeyCache{ PubkeyCache.init(allocator, io), PubkeyCache.init(allocator, io) };
        defer for (&fresh) |*pubkeys| pubkeys.deinit();
        var heze_loaded: [2]*CachedBeaconState = undefined;
        for (&heze_loaded, [_]*PubkeyCache{ &fresh[0], &fixture.pubkeys }) |*loaded, pubkeys| loaded.* = try fixture.reload(cached, pubkeys);
        defer for (heze_loaded) |loaded| destroy(loaded);
        const requests = [_]Request{ blsRequest(fixture, unregistered_index, late_index, 40), blsRequest(fixture, late_index, late_index, 40), blsRequest(fixture, unfinalized_index, 900, 40) };
        for ([_]*CachedBeaconState{ cached, heze_loaded[0], heze_loaded[1] }) |state| {
            try toEpoch(state, 0);
            // The finalized state is still from Heze, whose committees of these epochs have the same decision block
            const loaded = try fixture.reload(state, &fixture.pubkeys);
            defer destroy(loaded);
            try expectSameDuties(state, loaded);
            try process(state, &requests);
            try settle(state);
        }

        // An Izar state that holds late registrants
        var izar_loaded: [2]*CachedBeaconState = undefined;
        for (&izar_loaded, [_]*PubkeyCache{ &fresh[1], &fixture.pubkeys }) |*loaded, pubkeys| loaded.* = try fixture.reload(cached, pubkeys);
        defer for (izar_loaded) |loaded| destroy(loaded);
        const expected = try branches.finish(cached);
        for (heze_loaded ++ izar_loaded) |state| {
            try std.testing.expectEqual(expected, try branches.finish(state));
            try expectSameDuties(cached, state);
        }
    }
}

test "exits in the first Izar epoch take the same churn on a state loaded after the upgrade" {
    var fixture: Fixture = undefined;
    try fixture.init(allocator);
    defer fixture.deinit();
    const chain = &fixture.config.chain;
    chain.SHARD_COMMITTEE_PERIOD = 0;
    chain.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA = 64 * eth;
    chain.CHURN_LIMIT_QUOTIENT = 16;
    chain.CHURN_LIMIT_QUOTIENT_GLOAS = 16;
    chain.MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT = 100_000 * eth;
    try fixture.upgrade();
    var pubkeys = PubkeyCache.init(allocator, io);
    defer pubkeys.deinit();
    const loaded = try fixture.reload(fixture.cached, &pubkeys);
    defer destroy(loaded);

    const churn_limit = getExitChurnLimit(fixture.cached.epoch_cache);
    try std.testing.expect(churn_limit > 64 * eth);
    try std.testing.expectEqual(getExitChurnLimit(loaded.epoch_cache), churn_limit);
    for ([_]*CachedBeaconState{ fixture.cached, loaded }) |cached| {
        for ([_]usize{ unregistered_index, upgrade_test.target_index, upgrade_test.oversized_target_index, 1 }) |index| {
            const request: ct.electra.WithdrawalRequest.Type = .{
                .source_address = @splat(0),
                .validator_pubkey = izar.padXmssPubkey(&(try getValidator(cached, index)).pubkey),
                .amount = c.FULL_EXIT_REQUEST_AMOUNT,
            };
            try processWithdrawalRequest(.izar, io, cached.config, cached.epoch_cache, cached.state.castToFork(.izar), &request, null);
        }
        try cached.state.commit();
    }
    const last = try getValidator(fixture.cached, 1);
    try std.testing.expect(last.exit_epoch != c.FAR_FUTURE_EPOCH);
    try std.testing.expect(last.exit_epoch > (try getValidator(fixture.cached, upgrade_test.target_index)).exit_epoch);
    try std.testing.expectEqual(try stateRoot(fixture.cached), try stateRoot(loaded));
}
