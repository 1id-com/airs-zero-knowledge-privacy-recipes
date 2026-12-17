// The recipes' uses of H, each with its own fixed label as the first input (draft Appendix B; spec/hash_domain_separation_labels.json).
import { BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";
import { poseidon_hash_of_field_elements, raise_unless_canonical_field_element } from "./poseidon_hash_over_bn254_scalar_field.mjs";
import { load_specification_json_file } from "./specification_files_locator.mjs";

export function convert_label_text_to_field_element(label_text) {
  if (!/^[\x00-\x7f]+$/.test(label_text)) { throw new RangeError(`label text must be ASCII: ${JSON.stringify(label_text)}`); }
  if (!(label_text.length >= 1 && label_text.length <= 31)) { throw new RangeError(`label text must be 1..31 ASCII octets: ${JSON.stringify(label_text)}`); }
  let value = 0n;
  for (const character of label_text) { value = value * 256n + BigInt(character.charCodeAt(0)); }
  return value;
}

function load_label_field_elements_by_name() {
  const specification = load_specification_json_file("hash_domain_separation_labels.json");
  const label_field_elements_by_name = {};
  for (const label of specification.labels) {
    if (Object.prototype.hasOwnProperty.call(label_field_elements_by_name, label.name)) { throw new Error(`specification error: duplicate label name ${label.name}`); }
    label_field_elements_by_name[label.name] = convert_label_text_to_field_element(label.label_text);
  }
  if (new Set(Object.values(label_field_elements_by_name)).size !== Object.keys(label_field_elements_by_name).length) {
    throw new Error("specification error: two labels have the same value");
  }
  return label_field_elements_by_name;
}

export const LABEL_FIELD_ELEMENTS_BY_NAME = load_label_field_elements_by_name();
export const LABEL_FOR_LIST_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME.list_entry;
export const LABEL_FOR_TREE_NODE = LABEL_FIELD_ELEMENTS_BY_NAME.tree_node;
export const LABEL_FOR_SCOPED_NICKNAME = LABEL_FIELD_ELEMENTS_BY_NAME.scoped_nickname;
export const LABEL_FOR_INTERACTION_TICKET = LABEL_FIELD_ELEMENTS_BY_NAME.interaction_ticket;
export const LABEL_FOR_MARK_LEAF = LABEL_FIELD_ELEMENTS_BY_NAME.mark_leaf;
export const LABEL_FOR_RATE_EPOCH = LABEL_FIELD_ELEMENTS_BY_NAME.rate_epoch;
export const LABEL_FOR_RATE_X = LABEL_FIELD_ELEMENTS_BY_NAME.rate_x;
export const LABEL_FOR_RATE_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME.rate_entry;
export const LABEL_FOR_RATE_KEY = LABEL_FIELD_ELEMENTS_BY_NAME.rate_key;
export const LABEL_FOR_RATE_SLOPE = LABEL_FIELD_ELEMENTS_BY_NAME.rate_slope;
export const LABEL_FOR_RATE_TICKET = LABEL_FIELD_ELEMENTS_BY_NAME.rate_ticket;
export const LABEL_FOR_SEALED_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME.sealed_entry;
export const LABEL_FOR_SEAL_KEY = LABEL_FIELD_ELEMENTS_BY_NAME.seal_key;
export const LABEL_FOR_SEAL_STREAM = LABEL_FIELD_ELEMENTS_BY_NAME.seal_stream;

export function compute_list_entry_from_public_key_point(public_key_point) {
  // entry = H(label, Ax, Ay) where (Ax, Ay) = P(secret).
  return poseidon_hash_of_field_elements([LABEL_FOR_LIST_ENTRY, public_key_point[0], public_key_point[1]]);
}

export function compute_merkle_tree_node_from_children(left_child, right_child) {
  // node = H(label, left, right) for every internal node of every tree.
  return poseidon_hash_of_field_elements([LABEL_FOR_TREE_NODE, left_child, right_child]);
}

export function compute_scoped_nickname(scope_field_element, secret_scalar) {
  // nickname = H(label, scope, secret) (R1, R2, R3).
  raise_unless_canonical_field_element(scope_field_element, "scope");
  raise_unless_canonical_field_element(secret_scalar, "secret");
  return poseidon_hash_of_field_elements([LABEL_FOR_SCOPED_NICKNAME, scope_field_element, secret_scalar]);
}

export function compute_interaction_ticket(scope_field_element, secret_scalar, challenge_field_element) {
  // ticket = H(label, scope, secret, challenge) (R8); the same function gives the ticket each mark must match.
  raise_unless_canonical_field_element(scope_field_element, "scope");
  raise_unless_canonical_field_element(secret_scalar, "secret");
  raise_unless_canonical_field_element(challenge_field_element, "challenge");
  return poseidon_hash_of_field_elements([LABEL_FOR_INTERACTION_TICKET, scope_field_element, secret_scalar, challenge_field_element]);
}

export function compute_reputation_mark_leaf(mark_scope, mark_challenge, mark_ticket, mark_issuer, mark_weight) {
  // leaf = H(label, scope_m, challenge_m, ticket_m, issuer_m, weight_m); a padding mark has all five fields 0.
  const fields = [mark_scope, mark_challenge, mark_ticket, mark_issuer, mark_weight];
  fields.forEach((value, position) => { raise_unless_canonical_field_element(value, `mark field ${position}`); });
  return poseidon_hash_of_field_elements([LABEL_FOR_MARK_LEAF, ...fields]);
}

// ----------------------------------------------------------------------------------------------------------------- R4 "Speed Limit" (spec/protocol_conventions.json, speed_limit)

export function compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(enrollment_commitment, limit) {
  // entry = H(label rate_entry, commitment, limit): the leaf of a speed limit list (one list for each limit). The commitment is the R1 list entry H(label list_entry, Ax, Ay).
  raise_unless_canonical_field_element(enrollment_commitment, "commitment");
  raise_unless_canonical_field_element(limit, "limit");
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_ENTRY, enrollment_commitment, limit]);
}

export function compute_speed_limit_epoch_from_scope_and_period(scope_field_element, period_field_element) {
  // e = H(label rate_epoch, scope, period): the public number that names one scope and one period (made outside the circuit).
  raise_unless_canonical_field_element(scope_field_element, "scope");
  raise_unless_canonical_field_element(period_field_element, "period");
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_EPOCH, scope_field_element, period_field_element]);
}

export function compute_speed_limit_line_point_from_challenge_and_request(challenge_field_element, request_field_element) {
  // x = H(label rate_x, challenge, request). The result can be 0 only with the chance of about 1 in 2^253; the caller (the verifier or the agent) must refuse such a value.
  raise_unless_canonical_field_element(challenge_field_element, "challenge");
  raise_unless_canonical_field_element(request_field_element, "request");
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_X, challenge_field_element, request_field_element]);
}

export function compute_speed_limit_agent_key_for_one_epoch(secret_scalar, epoch_field_element) {
  // k = H(label rate_key, secret, e): the key of one agent for one scope and one period.
  raise_unless_canonical_field_element(secret_scalar, "secret");
  raise_unless_canonical_field_element(epoch_field_element, "epoch");
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_KEY, secret_scalar, epoch_field_element]);
}

export function compute_speed_limit_slope_of_one_ticket(agent_key, ticket_place) {
  // a1 = H(label rate_slope, k, n): a separate slope for each ticket.
  raise_unless_canonical_field_element(agent_key, "agent key");
  raise_unless_canonical_field_element(ticket_place, "ticket place");
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_SLOPE, agent_key, ticket_place]);
}

export function compute_speed_limit_ticket_from_slope(slope) {
  // ticket = H(label rate_ticket, a1).
  raise_unless_canonical_field_element(slope, "slope");
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_TICKET, slope]);
}

export function compute_speed_limit_line_value(agent_key, slope, line_point) {
  // y = k + a1 * x modulo the field prime (the tripwire line through the key).
  raise_unless_canonical_field_element(agent_key, "agent key");
  raise_unless_canonical_field_element(slope, "slope");
  raise_unless_canonical_field_element(line_point, "line point");
  return (agent_key + slope * line_point) % BN254_SCALAR_FIELD_PRIME;
}

// ----------------------------------------------------------------------------------------------------------------- R5 "Break-Glass Seal" (spec/protocol_conventions.json, sealed_identifier)

export function compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(enrollment_commitment, identifier_number) {
  // entry = H(label sealed_entry, commitment, v): the leaf of a sealed-identifier list. The commitment is the R1 list entry H(label list_entry, Ax, Ay); v is the canonical identifier as a
  // number (core/sealed_identifiers_and_boxes_for_the_disclosure_agent.mjs). The list publisher makes it from the commitment the agent enrolled and the identifier of the validated access token.
  raise_unless_canonical_field_element(enrollment_commitment, "commitment");
  raise_unless_canonical_field_element(identifier_number, "identifier number");
  return poseidon_hash_of_field_elements([LABEL_FOR_SEALED_ENTRY, enrollment_commitment, identifier_number]);
}
