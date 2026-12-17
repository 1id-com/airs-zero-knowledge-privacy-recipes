// Rule 2 of the draft: "a challenge is made for one session and one requested action and is accepted once, recorded in the same step as the decision".
// Mirror of the Python module of the same name. A verifier calls `try_to_record_this_challenge_as_accepted_exactly_once` at the moment it decides to accept a presentation.
// Of any number of simultaneous callers with the same challenge, exactly one gets true. The in-memory registry below is the reference implementation (one process; its
// method is synchronous, so no two callers can interleave inside it). A deployment with several processes supplies its own object with the same method, backed by a database
// table with a unique key on the challenge; that method may return a Promise (the verifier awaits it).
import { decode_field_element_from_wire_text } from "./protocol_conventions_and_encodings.mjs";

export class SingleUseChallengeRegistryHeldInProcessMemory {
  constructor({ remember_each_accepted_challenge_for_seconds = 7 * 86400, maximum_remembered_challenges = 1000000, clock_returning_unix_seconds = () => Date.now() / 1000 } = {}) {
    if (!(Number.isSafeInteger(remember_each_accepted_challenge_for_seconds) && remember_each_accepted_challenge_for_seconds > 0)) {
      throw new RangeError("remember_each_accepted_challenge_for_seconds must be a positive integer");
    }
    if (!(Number.isSafeInteger(maximum_remembered_challenges) && maximum_remembered_challenges > 0)) { throw new RangeError("maximum_remembered_challenges must be a positive integer"); }
    this._remember_seconds = remember_each_accepted_challenge_for_seconds;
    this._maximum_remembered = maximum_remembered_challenges;
    this._clock = clock_returning_unix_seconds;
    this._forget_at_unix_seconds_by_accepted_challenge = new Map(); // insertion order = oldest first
  }

  try_to_record_this_challenge_as_accepted_exactly_once(challenge_wire_text) {
    const challenge_value = decode_field_element_from_wire_text(challenge_wire_text, "challenge"); // malformed here is a programming error, not a replay
    const now = this._clock();
    this._forget_expired_and_excess_entries(now);
    if (this._forget_at_unix_seconds_by_accepted_challenge.has(challenge_value)) { return false; }
    this._forget_at_unix_seconds_by_accepted_challenge.set(challenge_value, now + this._remember_seconds);
    return true;
  }

  _forget_expired_and_excess_entries(now) {
    for (const [oldest_challenge, forget_at] of this._forget_at_unix_seconds_by_accepted_challenge) {
      if (forget_at <= now || this._forget_at_unix_seconds_by_accepted_challenge.size >= this._maximum_remembered) {
        this._forget_at_unix_seconds_by_accepted_challenge.delete(oldest_challenge);
      } else {
        break;
      }
    }
  }

  number_of_challenges_currently_remembered() {
    return this._forget_at_unix_seconds_by_accepted_challenge.size;
  }
}

// One registry per process, used when a verifier is not given one: a safety net, so that the default behaviour already refuses a replayed challenge.
export const DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS = new SingleUseChallengeRegistryHeldInProcessMemory();
