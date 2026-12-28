export type {
  ProcessSlotsOpts,
  SignedVoluntaryExit,
  TransitionOpts,
  VoluntaryExit,
  VoluntaryExitValidity,
} from "./index.js";
export {BeaconConfig, BeaconStateView} from "./index.js";

/** Callers must exclude STF operations in this thread until teardown returns. */
export declare function deinitReusedEpochTransitionCache(): void;

/**
 * Whether Izar upgrades in this thread keep their validators, about as much memory as those of a state, so that the next
 * upgrade only does what differs. Off by default. Turning it off releases them.
 */
export declare function keepLastIzarUpgrade(keep: boolean): void;
