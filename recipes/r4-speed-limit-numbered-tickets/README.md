# R4 Speed Limit

Draft: Section 5.4 and Appendix B ("Speed Limit (R4), after RLN") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** A service gives each agent on a list a fixed number of uses for each period (for example 100 requests a day) without learning which agent is using them. The agent proves, with one ticket of its book of numbered tickets (numbers 0 to limit - 1), that it is on the list and that the ticket belongs to its book. The ticket value is the same every time the same numbered ticket is used, and unrelated for another service or another period, so the service refuses a ticket it has seen.

**The tripwire.** Using a ticket twice is worse than useless: each use also gives the service one point of a line that only the agent knows the key of, and a second point of the same ticket reveals the agent's key *for this service and this period*. From then on every ticket of that agent for that period is refused (`speed_limit_agent_banned_for_this_period`) by every service that has the key. Nobody else is affected, and the key does not reveal the agent's secret.

**Relation (Appendix B).** Public inputs: e = H(scope, period), x and limit. The verifier works out x itself, as H(its own fresh challenge, the request), read as a number that is not zero, so the agent cannot choose it. Public outputs: list_root, ticket, y. The proof shows that entry = H(H(P(secret)), limit) is on the path to list_root, that 0 <= n < limit, and that k = H(secret, e), a1 = H(k, n), y = k + a1 * x and ticket = H(a1). An identical repeat of one request gives the same x and y, which is no second point.

## Use it

Python (the service, for each request, then the agent):

```python
from airs_zero_knowledge_privacy_recipes import (
    create_speed_limit_presentation, verify_speed_limit_presentation, generate_fresh_challenge_wire_text,
    SeenTicketRegistryHeldInProcessMemory, SpeedLimitTicketBookHeldInProcessMemory)

registry = SeenTicketRegistryHeldInProcessMemory()                     # the service: one registry for every server that enforces this limit
book = SpeedLimitTicketBookHeldInProcessMemory()                       # the agent: use the SQLite book (below) for anything that outlives the process

challenge = generate_fresh_challenge_wire_text()                       # sent to the agent
result = verify_speed_limit_presentation(
    presentation=body, relying_party_origin="https://api.example", period_text="2026-12-15", request_text="GET /search",
    expected_challenge=challenge, ticket_limit_per_period=100, trusted_signed_list_roots=roots, seen_ticket_registry=registry)
if not result.is_valid:
    reject(result.reason_for_rejection)

body = create_speed_limit_presentation(
    secret_scalar=secret, published_list_text=list_text, signed_root_record=record, trusted_publisher_public_keys_hexadecimal=keys,
    relying_party_origin="https://api.example", period_text="2026-12-15", request_text="GET /search", challenge=challenge,
    ticket_limit_per_period=100, ticket_book=book)
```

The agent keeps a durable ticket book (`SpeedLimitTicketBookStoredInSqliteDatabase` in Python): a place is reserved before the proof is made and used for one request only. A failed attempt has used its place up; only an exact repeat of the same request may take the same place again. JavaScript has the same function names (`create_speed_limit_presentation`, `verify_speed_limit_presentation`) and in-memory registries.

## What it does NOT do

- The limit is only as strong as the service's record of seen tickets. Servers that enforce one limit together should share one registry. Servers that keep their own registries can compare them later (`export_every_record_for_comparison_with_another_registry`, `import_the_records_of_another_registry_and_return_the_newly_recovered_keys`), and that recovers the key of an agent that used one ticket at two servers; but each of the two accepted the ticket when it first saw it, so the comparison catches the reuse after the fact, not at the time.
- It limits uses for each *list entry*; one party with several entries has several books.
- The tripwire reveals the agent's key for one scope and one period to a service that sees two points; that is the point of it, and the draft says so.

## Files

- [`python/speed_limit_numbered_tickets.py`](python/speed_limit_numbered_tickets.py) and [`javascript/speed_limit_numbered_tickets.mjs`](javascript/speed_limit_numbered_tickets.mjs): the prover and the verifier.
- [`circuit/r4_speed_limit_numbered_tickets_tree_depth_20.circom`](circuit/r4_speed_limit_numbered_tickets_tree_depth_20.circom): the circuit.
- [`../../parameters/r4-speed-limit-numbered-tickets/`](../../parameters/r4-speed-limit-numbered-tickets/): verification key, circuit build files and provenance page.
- [`../../vectors/r4-speed-limit-numbered-tickets.json`](../../vectors/r4-speed-limit-numbered-tickets.json): test vectors for both libraries.

## Run it

- `make build`, then `make test`.
- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c3_`: the relation test, the four named tests of the repository contract (two shares reveal the key; the key makes no valid proof; x = 0 is refused; an identical repeat gives no second point), the race between two servers, and the agreement of the two libraries.

## Status

Alpha. Development parameters, no independent review: the relation is the draft author's own variation on the RLN relation (the line passes through a key made for one scope and one period), so it should be reviewed before anything depends on it.
