# R6 Rotating Tags

Draft: Section 5.6 and Appendix B ("Rotating Tags (R6)") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** A robot broadcasts a short tag that changes every period. An observer that holds the tag key recognises the robot; an observer without the key sees a value that changes every period and is unrelated to the one before. There is no proof in this recipe: only HMAC-SHA-256.

**Relation (Appendix B).** tag(t) is the first 16 octets of HMAC-SHA-256(tag_key, t), where t is the period number as an 8-octet big-endian integer.

## Use it

Python:

```python
from airs_zero_knowledge_privacy_recipes import (
    derive_rotating_presence_tag_hexadecimal, recognize_rotating_presence_tag_and_return_matching_period)

tag = derive_rotating_presence_tag_hexadecimal(tag_key_octets, period_number)          # the robot broadcasts this
period = recognize_rotating_presence_tag_and_return_matching_period(                   # an observer that holds the key
    observed_tag_hexadecimal, tag_key_octets, current_period_number)
if period is not None:
    handle_the_known_robot()
```

JavaScript: the same three functions with the same names (`derive_rotating_presence_tag_octets`, `derive_rotating_presence_tag_hexadecimal`, `recognize_rotating_presence_tag_and_return_matching_period`).

The recogniser accepts the current period and, by default, one period on each side (the window is 0 to 16 periods on each side), to allow for clock differences between the robot and the observer. Every candidate is compared in constant time. A tag key must be at least 16 octets, and a period number is from 0 to 2^64 - 1.

## What it does NOT do

- It is not a proof of anything: a tag shows that its sender holds the key (or copied a tag that the key made for this period), not that the robot is on any list. A party that needs to know whether the robot is a registered agent asks for an R1 or R2 presentation instead of relying on the tag.
- Everybody who holds the tag key can recognise the robot in every period, and can also make its tags. The robot shares the tag key only with the parties its owner chooses, and replaces it when one of them is no longer trusted.
- Within one period the tag is the same on every broadcast, so an observer, with or without the key, can see that two broadcasts of one period come from one sender.
- Other signals on the same robot, such as a radio address, a model name or a fleet livery, can still identify it; changing the tag does not hide them.

## Files

- [`python/rotating_presence_tags.py`](python/rotating_presence_tags.py) and [`javascript/rotating_presence_tags.mjs`](javascript/rotating_presence_tags.mjs): the tag and the recogniser.
- [`../../vectors/r6-rotating-presence-tags.json`](../../vectors/r6-rotating-presence-tags.json): test vectors for both libraries (they include the known answers of RFC 4231 for the HMAC primitive).

## Run it

- `make build`, then `make test` (the gate for R6 is not slow).
- `.venv312/bin/python tools/run_all_gates.py --only gate_c1_5_`: the tag in both languages.

## Status

Alpha. This recipe has no proof and no parameters. Python and JavaScript give the same verdict on every test vector.
