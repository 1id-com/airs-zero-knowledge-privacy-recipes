# AIRS Zero-Knowledge Privacy Recipes

[![Continuous integration](https://github.com/1id-com/airs-zero-knowledge-privacy-recipes/actions/workflows/continuous_integration.yml/badge.svg)](https://github.com/1id-com/airs-zero-knowledge-privacy-recipes/actions/workflows/continuous_integration.yml)

**A permanent identity does not have to be a visible one.**

A mail server wants to act on abuse reports from other servers. A shop wants to recognise a returning agent. A building wants to recognise a delivery robot as it crosses the lobby. Which of them needs to know everywhere else that agent or robot has been?

The Agent Identity Registry System (AIRS) gives an agent or robot an enduring identity. These recipes show how a service that relies on AIRS (a *Relying Party*) can check just the facts it needs to make a decision. A zero-knowledge proof lets the agent demonstrate that it meets a rule while keeping the underlying evidence private.

For the people who use those agents, that means fewer places where their activities can be linked. For a service, a document that stays with its owner is one less document an intruder can steal.

> **Alpha.** Reference code for all fifteen recipes is built and tested, in Python and JavaScript (R9 and R10 in Python only). It has not yet been independently reviewed, and its proving parameters are for development only. [Status and details](#status).

[Status](#status) &middot; [See how private reputation works](#how-private-reputation-works) &middot; [Try it](#try-it) &middot; [Read the companion draft](https://github.com/1id-com/draft-drake-agent-identity-privacy)

## Application directory

Start with the decision your service needs to make. If you only need to know whether an agent is eligible, start with [R2](#r2). If you need to recognise it when it returns, start with [R1](#r1).

<!-- BEGIN application directory (written by tools/write_the_application_directory_of_the_readme_from_the_snapshot.py from Appendix C of the draft; edit the draft, not this table) -->

| Application | The question it asks | Recipes to start from |
|---|---|---|
| **Reputation** (private reputation, hidden scores, delayed feedback) | Does the participant meet a reputation threshold? | [R8](recipes/r8-invisible-reputation-presentation/), [R9](recipes/r9-hidden-qualification/) (with feedback from authorized parties) |
| **Anti-abuse** (blocklisting, spam prevention, sanctions, Sybil resistance) | Can a service refuse abuse, spam, or excessive use without identifying the senders? | [R2](recipes/r2-list-membership-property-proof/), [R3](recipes/r3-one-participation-per-hardware-unit/), [R4](recipes/r4-speed-limit-numbered-tickets/), [R8](recipes/r8-invisible-reputation-presentation/) (with bounded shared or local policies) |
| **Insurance** (proof of coverage, insured activities, policy limits) | Is the activity adequately insured? | [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R9](recipes/r9-hidden-qualification/), [R10](recipes/r10-same-subject/) (with the insurer's signed evidence) |
| **Certification** (qualifications, professional credentials, accreditation) | Has a competent authority certified the agent's qualifications? | [R2](recipes/r2-list-membership-property-proof/), [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R9](recipes/r9-hidden-qualification/) |
| **Accountability** (conditional attribution, evidence of actions) | Can an action be evidenced, and appropriate consequences applied? | [R8](recipes/r8-invisible-reputation-presentation/), [R14](recipes/r14-sealed-evidence/), and optionally [R5](recipes/r5-sealed-identifier-for-disclosure-agent/) |
| **Authorization** (permissions, access control, role-based access) | Is this particular action permitted? | [R2](recipes/r2-list-membership-property-proof/), [R9](recipes/r9-hidden-qualification/), [R12](recipes/r12-collective-approval/), [R15](recipes/r15-private-delegation/) |
| **Continuity** (persistent relationships, credential recovery, migration) | Is this the same participant as in an established relationship? | [R1](recipes/r1-scoped-nickname-presentation/), [R10](recipes/r10-same-subject/) (with privacy-preserving lifecycle management) |
| **Interoperability** (portable credentials, cross-domain trust) | Can independent systems recognize the necessary qualifications or relationships? | [R2](recipes/r2-list-membership-property-proof/), [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R10](recipes/r10-same-subject/) (with agreed credential meanings and trust sources) |
| **Privacy** (selective disclosure, unlinkability, pseudonymity, data minimization) | What is the least evidence that this decision needs? | any that fit; see Appendix D of the [companion draft](https://github.com/1id-com/draft-drake-agent-identity-privacy) |
| **Licensing** (proof of a valid professional or operational license) | Is the activity permitted by a current license where it takes place? | [R2](recipes/r2-list-membership-property-proof/), [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R9](recipes/r9-hidden-qualification/) |
| **Delegation** (chains of authority, restricted delegation) | Has a principal granted sufficient authority? | [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R10](recipes/r10-same-subject/), [R15](recipes/r15-private-delegation/) |
| **Liability** (proof of financial responsibility, enforceable obligations) | Is there an enforceable arrangement that covers the consequences of the action? | [R9](recipes/r9-hidden-qualification/), [R14](recipes/r14-sealed-evidence/), [R15](recipes/r15-private-delegation/), and [R5](recipes/r5-sealed-identifier-for-disclosure-agent/) where necessary |
| **Compliance** (regulatory and policy compliance) | Does the participant satisfy the applicable rule? | [R2](recipes/r2-list-membership-property-proof/), [R9](recipes/r9-hidden-qualification/), [R14](recipes/r14-sealed-evidence/) (with accepted evidence) |
| **Auditability** (selective audit evidence, confidential logs) | Can a historical event or audit condition be verified? | [R10](recipes/r10-same-subject/), [R14](recipes/r14-sealed-evidence/) |
| **Contracts** (contractual commitments, proof of contractual conditions) | Does an authenticated agreement exist, and are its conditions met? | [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R10](recipes/r10-same-subject/), [R14](recipes/r14-sealed-evidence/), [R15](recipes/r15-private-delegation/) |
| **Enforcement** (exclusion, sanctions, conditional disclosure) | Can an applicable restriction or remedy be applied? | [R3](recipes/r3-one-participation-per-hardware-unit/), [R8](recipes/r8-invisible-reputation-presentation/), [R14](recipes/r14-sealed-evidence/), and optionally [R5](recipes/r5-sealed-identifier-for-disclosure-agent/) |
| **Governance** (institutional decision-making, verifiable governance) | Was a decision made under the applicable institutional rules? | [R11](recipes/r11-secret-ballot/), [R12](recipes/r12-collective-approval/), [R14](recipes/r14-sealed-evidence/), [R15](recipes/r15-private-delegation/) |
| **Safety** (proof of safety qualifications, safety interlocks) | Does the activity satisfy specified safety conditions? | [R2](recipes/r2-list-membership-property-proof/), [R9](recipes/r9-hidden-qualification/), [R12](recipes/r12-collective-approval/) (with trusted safety evidence) |
| **Commerce** (proof of funds, payments, credit and reputation) | Can this purchase be settled or guaranteed? | [R8](recipes/r8-invisible-reputation-presentation/), [R9](recipes/r9-hidden-qualification/), [R13](recipes/r13-private-allowance/) |
| **Registration** (proof of official registration, unique enrollment) | Is the participant currently registered in the relevant capacity? | [R2](recipes/r2-list-membership-property-proof/), [R3](recipes/r3-one-participation-per-hardware-unit/) |
| **Voting** (secret ballots, voter eligibility, duplicate prevention) | Is the voting right valid, unspent, and correctly counted in the tally? | [R3](recipes/r3-one-participation-per-hardware-unit/), [R11](recipes/r11-secret-ballot/) |
| **Consent** (purpose-bound consent, consent receipts, consent withdrawal) | Was consent given for this purpose, and is it still in effect? | [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R14](recipes/r14-sealed-evidence/), [R15](recipes/r15-private-delegation/) (with evidence from the consenting principal) |
| **Entitlement** (eligibility for benefits, discounts and services) | Does the participant qualify for this benefit or service? | [R2](recipes/r2-list-membership-property-proof/), [R3](recipes/r3-one-participation-per-hardware-unit/), [R9](recipes/r9-hidden-qualification/), [R13](recipes/r13-private-allowance/) |
| **Ownership** (proof of asset ownership, control and title) | Does the participant hold the required title or control rights? | [R7](recipes/r7-person-fact-bound-to-agent-nickname/), [R10](recipes/r10-same-subject/), [R14](recipes/r14-sealed-evidence/) (with accepted title evidence) |
| **Membership** (association membership and access rights) | Is the participant a member of this group, and entitled to its benefits? | [R2](recipes/r2-list-membership-property-proof/), [R3](recipes/r3-one-participation-per-hardware-unit/), and [R1](recipes/r1-scoped-nickname-presentation/) where recognition is wanted |
| **Adjudication** (confidential evidence, appeals, dispute resolution) | Is the participant entitled to challenge a decision or obtain a remedy? | [R10](recipes/r10-same-subject/), [R14](recipes/r14-sealed-evidence/), and [R5](recipes/r5-sealed-identifier-for-disclosure-agent/) where attribution is necessary |
| **Allocation** (quotas, rationing, resource consumption) | Has the participant used up its allotted resources? | [R3](recipes/r3-one-participation-per-hardware-unit/), [R4](recipes/r4-speed-limit-numbered-tickets/), [R13](recipes/r13-private-allowance/) |
| **Provenance** (chain of custody, selective origin disclosure) | Can the origin, integrity, or chain of custody of an asset be established? | [R10](recipes/r10-same-subject/), [R14](recipes/r14-sealed-evidence/), [R15](recipes/r15-private-delegation/) |
| **Succession** (transfer of authority and obligations) | Have rights or responsibilities validly passed to a successor? | [R10](recipes/r10-same-subject/), [R12](recipes/r12-collective-approval/), [R14](recipes/r14-sealed-evidence/), [R15](recipes/r15-private-delegation/) |
| **Protected Reporting** (whistleblowing and reporting) | Is a report from an eligible or authorized source? | [R2](recipes/r2-list-membership-property-proof/), [R14](recipes/r14-sealed-evidence/) (with a suitable anonymous transport, and identifying metadata removed) |
| **Collective Approval** (N-of-M approval, separation of duties, multisignature policies) | Have N of M eligible principals, or the required combination of roles, approved this action? | [R10](recipes/r10-same-subject/), [R12](recipes/r12-collective-approval/), [R15](recipes/r15-private-delegation/) |

<!-- END application directory -->

## Recipe guide

Each recipe can start from one of two levels of proof. **Level A** shows that the agent knows a secret registered on a list that the service trusts. **Level B** also shows that the identity's hardware key signed the challenge, so a copied secret is useless without the device; it costs much more to prove. Level B is built for R1 and is experimental: see [the Level B directory](recipes/r1-level-b-hardware-key-for-the-scoped-nickname/).

### R1

**Nickname.** Recognise the same agent at your service for an agreed period. A different service gets a different nickname. [Recipe page](recipes/r1-scoped-nickname-presentation/).

### R2

**Club Card.** Check that an agent belongs to an eligible group without asking for a nickname or a membership number. [Recipe page](recipes/r2-list-membership-property-proof/).

### R3

**One Per Unit.** Limit an offer to one claim per qualifying unit in a campaign. Record the spent ticket and grant the benefit in one atomic operation. [Recipe page](recipes/r3-one-participation-per-hardware-unit/).

### R4

**Speed Limit.** Give each eligible agent a limited number of tickets per period. Detect reuse without attaching a common account number to every request. [Recipe page](recipes/r4-speed-limit-numbered-tickets/).

### R5

**Break-Glass Seal (experimental).** Where disclosure is required under defined conditions, verify that a sealed identifier belongs to the agent making the request. The designated Disclosure Agent can open the seal under the published policy. [Recipe page](recipes/r5-sealed-identifier-for-disclosure-agent/).

### R6

**Rotating Tags.** Let authorised observers recognise a robot while its broadcast tag changes periodically. [Recipe page](recipes/r6-rotating-presence-tags/).

### R7

**Bound Fact.** Bind a fact verified by a wallet to this purchase and this agent's local nickname. [Recipe page](recipes/r7-person-fact-bound-to-agent-nickname/).

### R8

**Invisible Reputation.** Check a penalty threshold or a separate reward threshold while keeping the matching reports and total private. [Follow the two-shop example](#how-private-reputation-works). [Recipe page](recipes/r8-invisible-reputation-presentation/).

### R9

**Hidden Qualification.** Check that a current credential from an accepted issuer satisfies a requirement, such as sufficient insurance for a delivery. Python only, using the AnonCreds library. [Recipe page](recipes/r9-hidden-qualification/).

### R10

**Same Subject.** Check that credentials from different issuers belong to the same holder, and were issued to a listed agent, without disclosing a common subject identifier. Python only, using the AnonCreds library. [Recipe page](recipes/r10-same-subject/).

### R11

**Secret Ballot.** Check voting eligibility, enforce one use and verify the tally while keeping individual choices secret. [Recipe page](recipes/r11-secret-ballot/).

### R12

**Collective Approval.** Check that the required number of distinct authorised parties approved the same action. [Recipe page](recipes/r12-collective-approval/).

### R13

**Private Allowance.** Enforce a spending allowance and prevent repeated use of a token while keeping unrelated spending private. [Recipe page](recipes/r13-private-allowance/).

### R14

**Sealed Evidence.** Record a dated commitment to evidence so a reviewer can later check that the disclosed record matches the original. [Recipe page](recipes/r14-sealed-evidence/).

### R15

**Private Delegation.** Check that each link in a delegation chain permits the requested action while keeping unrelated grants private. [Recipe page](recipes/r15-private-delegation/).

## How private reputation works

R8 shows the whole idea in one story: two shops, a robot that misbehaves at the first, and no identity shared anywhere. The demonstration program of the reference code runs this story for real on one computer, with real proofs (Groth16 over BN254; about 30 seconds and 3 proofs in all), and prints what every party received.

1. A Registrar's *List Publisher* keeps a public list of eligible agents. Only an agent that the Registrar has verified can be added, so a robot cannot make up a secret of its own to get in.
2. The list holds no names and no identifiers. Each entry is only a *commitment*: a scrambled value made from a secret that stays on the robot's own machine. (With Level B, the proof is also tied to the identity's hardware key, so a copied secret is useless without the device.)
3. A *Mark Publisher* keeps a second public list, of marks, which comes into play in step 5.
4. Robot 1 visits shop A. It sends a fresh *ticket* and a proof that some entry on the list stands behind the ticket and that the marks of that entry add up to less than 3. Shop A lets it in and keeps the ticket. It does not learn who the robot is.
5. Robot 1 later commits payment fraud at shop A. Shop A signs a *mark* against the ticket it holds (weight 3, reason "payment-fraud") and gives it to the Mark Publisher, which adds it to the public marks list. The Mark Publisher knows a ticket number, not a robot.
6. Robot 1 visits shop B. It reads the public marks list and sees which marks are its own: they add up to 3, the weight at which shop B refuses. So it cannot make the proof. Shop B receives nothing and refuses, and never hears of robot 1, shop A or the mark.
7. Robot 2 has no marks. It visits both shops and is let in at both. The two shops compare everything they received: the scope, challenge, ticket and proof all differ, and they share only public values.

At the end shop A holds one ticket for each visit, shop B holds one ticket (from robot 2), the List Publisher has seen no visit, no shop and no mark, and the Mark Publisher has seen one signed mark against a ticket number and no agent identifier. Appendix A of the [companion draft](https://github.com/1id-com/draft-drake-agent-identity-privacy) follows the same exchange.

## Try it

You need Python 3.12 and Python 3.9 (the two versions that are tested), Node.js 20 with npm, and a network connection for the first build. Everything below runs on one computer and sends nothing to anyone.

```bash
# makes both Python environments, installs the Node modules and compiles the circuits (the first build takes several minutes)
make build
# runs the automated gates: one PASS, FAIL or SKIP line for each and a tally; a skipped gate says why
make test
# fetches the large proving files of R8 and Level B, checking every byte against the record that this repository carries
make parameters
# the private reputation story above, with real proofs (it uses the proving key of R8 that the previous step fetched)
make demo
```

The proving keys of R1, R2, R4 and R5 are in this repository, so those recipes can prove as soon as `make build` has finished. The keys of R8 and Level B are too large to carry (over a gigabyte in all), and `make parameters` fetches them from the assets of release v0.1.0. The verification keys of all eight circuits are always here, so a verifier needs nothing more. A file that does not equal its record is never installed, and `make parameters-check` says which files are missing without using the network. `make help` lists every target.

## Status

- **What exists.** Libraries for R1 to R8 and R11 to R15 in Python and in JavaScript, and for R9 and R10 in Python. A List Publisher and a Mark Publisher, in Python. Level B (R1 with a hardware key) for ECDSA P-256 and RSA-2048 keys. A Python package and an npm package, both named `airs-zero-knowledge-privacy-recipes`, built here and not yet uploaded; the large proving files that `make parameters` fetches are not yet uploaded either.
- **How it is tested.** More than seventy automated gates. Both languages run the same JSON test vectors, 690 cases for R1 to R8 and 326 for Level B, including presentations that must be refused, and give the same verdict on every case. The JavaScript verifiers also run in a headless Chromium (two names that only Node has are defined for the page, and the Node modules that the library imports are replaced by small stand-ins), where they give the same verdict as in Node on the presentation cases of the vector files. More than 40 of the gates are themselves tested: a separate tool plants defects in a copy of the code, and a gate is accepted only if it fails on every planted defect (more than 5,000 so far, every one caught). A real laptop TPM key and a real YubiKey key (one that a certificate chain up to Yubico's root says was generated inside the device) have each signed a Level B challenge, and the proofs that both libraries made from those signatures were accepted by both verifiers.
- **Cost.** A Level A proof takes a few seconds. A Level B proof takes about 12 seconds for an RSA-2048 key, and about 4 minutes and several gigabytes of memory for a P-256 key.
- **Before you rely on it.** The proving parameters come from a single local setup contribution, not a public ceremony, so they are for development only. The cryptography has not been independently reviewed. R5 and Level B are marked experimental. For now, use it to study and trial the recipes, not to protect anything real.
- **Not yet done.** Packages on npm and PyPI, the proving files as assets of the release, testing in browsers other than Chromium, a public parameter ceremony and an independent review.

## Building a Relying Party

Choose the publishers and issuers you trust. Publish your scope, the oldest signed list root you accept and the minimum number of entries you require on a membership list. Give the agent a fresh, single-use challenge bound to the session and operation.

Decide what to keep **before** you implement logging. For a one-time offer, the service needs to remember that a ticket was spent. For a returning customer, it may need a local nickname. Check what your access logs, error reports and analytics retain as well.

The Python and JavaScript libraries are tested against each other and give the same verdict on every case; R9 and R10 are Python only. Each recipe has its own module and entry point, and a service embeds only the verifier for the decisions it makes. Agents generate proofs locally. The List Publisher and Mark Publisher run independently and publish signed snapshots for local verification. The verifier call shown in Section 6.2 of the companion draft runs as printed, and the tests check that a replayed request, another audience, an expired root and a changed root are each refused.

## Companion document

[Privacy Recipes for the Agent Identity Registry System: Zero-Knowledge Techniques for Relying Parties](https://github.com/1id-com/draft-drake-agent-identity-privacy)

Section 5 walks through the recipes. Section 6 describes the reference implementations. Appendix A follows a complete exchange, Appendix B states what each proof shows, Appendix C is the application directory above and Appendix D points to starting recipes by the attribute that needs protecting.

## License

GPL-3.0-only: the full text is in the [LICENSE](LICENSE) file. Third-party components keep their own licences; the [dependency licence report](docs/DEPENDENCY_LICENCE_REPORT.md) lists the licence that each dependency declares and how this repository uses it.
