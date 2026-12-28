import {BitArray} from "@chainsafe/ssz";
import {ChainConfig} from "@lodestar/config";
import {IForkChoice} from "@lodestar/fork-choice";
import {
  ForkPostIzar,
  ForkSeq,
  MAX_ATTESTATIONS_IZAR,
  MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
  MAX_COMMITTEES_PER_SLOT,
  MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
  MIN_ATTESTATION_INCLUSION_DELAY,
  SLOTS_PER_EPOCH,
  TIMELY_SOURCE_WEIGHT_IZAR,
  TIMELY_TARGET_WEIGHT,
  TIMELY_HEAD_WEIGHT_IZAR,
} from "@lodestar/params";
import {
  IBeaconStateView,
  RootCache,
  computeEpochAtSlot,
  getAttestationParticipationStatus,
  getBeaconCommittee,
  isStatePostGloas,
} from "@lodestar/state-transition";
import {Attestation, AttesterSlashing, RootHex, SingleAttestation, Slot, ValidatorIndex, phase0} from "@lodestar/types";
import {getValidateAttestationDataFn} from "./aggregatedAttestationPool.js";
import {InsertOutcome} from "./types.js";

/** Slots of single attestations kept: those of the current and previous epoch can still be included */
const SLOTS_RETAINED = 2 * SLOTS_PER_EPOCH;
/** Bound on the attesters kept for one data, far above any committee of the attesting set */
const MAX_ATTESTERS_PER_DATA = 2 ** 14;
const weights = Array.from(
  {length: 8},
  (_, mask) =>
    (mask & 1 ? TIMELY_SOURCE_WEIGHT_IZAR : 0) +
    (mask & 2 ? TIMELY_TARGET_WEIGHT : 0) +
    (mask & 4 ? TIMELY_HEAD_WEIGHT_IZAR : 0)
);

/**
 * What a packing attempt reports for the `orbit` measurement profile. `eligibleCore` and `eligibleOrbit` count the
 * examined attesters that pass every check but the signature and orbit limits, before those limits exclude them.
 * `stoppedEarly` when the signature or attestation limit left candidates of the pool unexamined.
 */
export type IzarPackingBudget = {
  slashingSignatures: number;
  signatureBudget: number;
  orbitBudget: number;
  eligibleCore: number;
  eligibleOrbit: number;
  stoppedEarly: boolean;
};

type Attester = {committeeIndex: number; signature: Uint8Array};
type DataGroup = {data: phase0.AttestationData; attesters: Map<ValidatorIndex, Attester>};

/**
 * Izar attestations are not aggregated on the network: a proposer packs the `SingleAttestation`s
 * it received into the block's attestations, one per data, each with the signature of every attester in it.
 *
 * Only attestations whose signature was verified are added.
 */
export class IzarAttestationPool {
  private readonly bySlot = new Map<Slot, Map<RootHex, DataGroup>>();
  private lowestPermissibleSlot = 0;

  add(attestation: SingleAttestation<ForkPostIzar>, attDataRootHex: RootHex): InsertOutcome {
    const {data, attesterIndex, committeeIndex, signature} = attestation;
    if (data.slot < this.lowestPermissibleSlot) {
      return InsertOutcome.Old;
    }

    let byRoot = this.bySlot.get(data.slot);
    if (byRoot === undefined) {
      byRoot = new Map();
      this.bySlot.set(data.slot, byRoot);
    }
    let group = byRoot.get(attDataRootHex);
    if (group === undefined) {
      group = {data, attesters: new Map()};
      byRoot.set(attDataRootHex, group);
    }
    if (group.attesters.has(attesterIndex)) {
      return InsertOutcome.AlreadyKnown;
    }
    if (group.attesters.size >= MAX_ATTESTERS_PER_DATA) {
      return InsertOutcome.ReachLimit;
    }
    group.attesters.set(attesterIndex, {committeeIndex, signature});
    return InsertOutcome.NewData;
  }

  prune(clockSlot: Slot): void {
    this.lowestPermissibleSlot = Math.max(clockSlot - SLOTS_RETAINED, 0);
    for (const slot of this.bySlot.keys()) {
      if (slot < this.lowestPermissibleSlot) {
        this.bySlot.delete(slot);
      }
    }
  }

  getAttestationCount(): number {
    let count = 0;
    for (const byRoot of this.bySlot.values()) {
      for (const group of byRoot.values()) {
        count += group.attesters.size;
      }
    }
    return count;
  }

  /**
   * `compute_block_attestations` over the pool: the attestations of the block at `state.slot`, at most
   * `MAX_ATTESTATIONS_IZAR` of them with the signatures `attesterSlashings` leave of
   * `MAX_ATTESTATION_SIGNATURES_PER_BLOCK`, at most `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` of the orbit.
   *
   * Choose the group with the greatest additional reward within the remaining budgets.
   *
   * Gossip validation does not check `data.source`, so data whose source is not the state's justified checkpoint
   * for its target epoch (or whose shuffling differs from the state's) are skipped: `process_attestation` would
   * reject the block.
   */
  getAttestationsForBlock(
    config: Pick<ChainConfig, "IZAR_FORK_EPOCH">,
    forkChoice: IForkChoice,
    state: IBeaconStateView,
    attesterSlashings: AttesterSlashing<ForkPostIzar>[],
    packing?: IzarPackingBudget
  ): Attestation<ForkPostIzar>[] {
    let slashingSignatures = 0;
    for (const slashing of attesterSlashings) {
      slashingSignatures +=
        slashing.attestation1.attestingIndices.length + slashing.attestation2.attestingIndices.length;
    }
    if (packing) packing.slashingSignatures = slashingSignatures;
    let signatureBudget = Math.max(0, MAX_ATTESTATION_SIGNATURES_PER_BLOCK - slashingSignatures);
    let orbitBudget = MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK;

    const stateSlot = state.slot;
    const stateEpoch = computeEpochAtSlot(stateSlot);
    const groups = this.getCandidateGroups(stateSlot, stateEpoch);
    const validateAttestationDataFn = getValidateAttestationDataFn(config, forkChoice, state);
    if (!isStatePostGloas(state)) return [];
    const roots = new RootCache(state);
    const increments = state.effectiveBalanceIncrements;
    const orbitByEpoch = new Map<
      number,
      {orbit: Set<ValidatorIndex>; count: number; increment: number; earned: Map<number, number>}
    >();
    type Vote = {index: number; attester: Attester; orbit: boolean; flags: number; base: number; value: number};
    const candidates: {data: phase0.AttestationData; votes: Vote[]; earned: Map<number, number>}[] = [];
    const attestations: Attestation<ForkPostIzar>[] = [];

    for (const group of groups) {
      const {data} = group;
      if (validateAttestationDataFn(data) !== null) continue;
      const epoch = data.target.epoch;
      let flags: number;
      try {
        flags = getAttestationParticipationStatus(
          ForkSeq.izar,
          data,
          stateSlot - data.slot,
          stateEpoch,
          roots,
          state.executionPayloadAvailability,
          state.latestBlockHeader.slot
        ).flags;
      } catch {
        // A payload index can be invalid on the proposal branch.
        continue;
      }
      if (!flags) continue;
      let info = orbitByEpoch.get(epoch);
      if (info === undefined) {
        const set = state.getAttestingSet(epoch);
        info = {
          orbit: new Set(set.orbit),
          count: set.orbitCandidateCount,
          increment: set.baseRewardPerIncrement,
          earned: new Map(),
        };
        orbitByEpoch.set(epoch, info);
      }
      const shuffling = state.getShufflingAtEpoch(epoch);
      const committeesPerSlot = shuffling.committeesPerSlot;

      const votes: Vote[] = [];
      for (const [attesterIndex, attester] of group.attesters) {
        if (attester.committeeIndex >= committeesPerSlot) continue;
        if (!getBeaconCommittee(shuffling, data.slot, attester.committeeIndex).includes(attesterIndex)) continue;
        const missing =
          flags &
          ~(epoch === stateEpoch
            ? state.getCurrentEpochParticipation(attesterIndex)
            : state.getPreviousEpochParticipation(attesterIndex));
        if (!missing) continue;
        const isOrbit = info.orbit.has(attesterIndex);
        if (packing) {
          if (isOrbit) packing.eligibleOrbit++;
          else packing.eligibleCore++;
        }
        const reward = increments[attesterIndex] * info.increment;
        const base = isOrbit ? Math.floor((reward * info.count) / info.orbit.size) : reward;
        votes.push({index: attesterIndex, attester, orbit: isOrbit, flags: missing, base, value: 0});
      }
      if (votes.length) candidates.push({data, votes, earned: info.earned});
    }
    while (signatureBudget && attestations.length < MAX_ATTESTATIONS_IZAR) {
      let best = -1;
      let highest = 0;
      let bestCost = 1;
      // When data are scarce, charge each group at least one place's share of the signatures.
      const places = MAX_ATTESTATIONS_IZAR - attestations.length;
      const minCost =
        candidates.reduce((n, group) => n + group.votes.length, 0) <= signatureBudget
          ? signatureBudget
          : candidates.length > places
            ? Math.ceil(signatureBudget / places)
            : 1;
      for (const [i, {votes, earned}] of candidates.entries()) {
        for (const v of votes) v.value = v.base * weights[v.flags & ~(earned.get(v.index) ?? 0)];
        votes.sort((a, b) => b.value - a.value);
        let score = 0,
          left = signatureBudget,
          orbitLeft = orbitBudget;
        for (const v of votes) {
          if (!left || !v.value) break;
          if (v.orbit && !orbitLeft) continue;
          score += v.value;
          left--;
          if (v.orbit) orbitLeft--;
        }
        const cost = Math.max(minCost, signatureBudget - left);
        if (score / cost > highest / bestCost || (score / cost === highest / bestCost && score > highest)) {
          best = i;
          highest = score;
          bestCost = cost;
        }
      }
      if (best < 0) break;
      const [{data, votes, earned}] = candidates.splice(best, 1);
      const included = new Map<ValidatorIndex, Attester>();
      for (const v of votes) {
        if (!signatureBudget || !v.value) break;
        if (v.orbit && !orbitBudget) continue;
        included.set(v.index, v.attester);
        earned.set(v.index, (earned.get(v.index) ?? 0) | v.flags);
        signatureBudget--;
        if (v.orbit) orbitBudget--;
      }
      attestations.push(computeAttestationFromGroup(state.getShufflingAtEpoch(data.target.epoch), data, included));
    }

    if (packing) {
      packing.signatureBudget = signatureBudget;
      packing.orbitBudget = orbitBudget;
    }
    return attestations;
  }

  private getCandidateGroups(stateSlot: Slot, stateEpoch: number): DataGroup[] {
    const slots: Slot[] = [];
    for (const slot of this.bySlot.keys()) {
      if (slot + MIN_ATTESTATION_INCLUSION_DELAY <= stateSlot && computeEpochAtSlot(slot) + 1 >= stateEpoch) {
        slots.push(slot);
      }
    }

    const groups: DataGroup[] = [];
    for (const slot of slots) {
      const byRoot = this.bySlot.get(slot);
      if (byRoot === undefined) continue;
      groups.push(...byRoot.values());
    }
    return groups;
  }
}

/** `compute_attestation_from_group`: signatures in attester order, bits in the order of the committees */
function computeAttestationFromGroup(
  shuffling: ReturnType<IBeaconStateView["getShufflingAtEpoch"]>,
  data: phase0.AttestationData,
  attesters: Map<ValidatorIndex, Attester>
): Attestation<ForkPostIzar> {
  const committeeIndices = Array.from(new Set(Array.from(attesters.values(), (a) => a.committeeIndex))).sort(
    (a, b) => a - b
  );
  const bits: boolean[] = [];
  for (const committeeIndex of committeeIndices) {
    for (const validatorIndex of getBeaconCommittee(shuffling, data.slot, committeeIndex)) {
      bits.push(attesters.has(validatorIndex));
    }
  }
  const committeeBits = BitArray.fromBitLen(MAX_COMMITTEES_PER_SLOT);
  for (const committeeIndex of committeeIndices) {
    committeeBits.set(committeeIndex, true);
  }
  const signature = Array.from(attesters.keys())
    .sort((a, b) => a - b)
    .map((index) => (attesters.get(index) as Attester).signature);

  return {aggregationBits: BitArray.fromBoolArray(bits), data, signature, committeeBits};
}
