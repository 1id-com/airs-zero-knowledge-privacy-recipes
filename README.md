# AIRS Zero-Knowledge Privacy Recipes

**A permanent identity does not have to be a visible one.**

A mail server wants to act on abuse reports from other servers. A shop wants to recognise a returning agent. A building wants to recognise a delivery robot as it crosses the lobby. Which of them needs to know everywhere else that agent or robot has been?

The Agent Identity Registry System (AIRS) gives an agent or robot an enduring identity. These recipes show how a service that relies on AIRS (a *Relying Party*) can check just the facts it needs to make a decision. A zero-knowledge proof lets the agent demonstrate that it meets a rule while keeping the underlying evidence private.

For the people who use those agents, that means fewer places where their activities can be linked. For a service, a document that stays with its owner is one less document an intruder can steal.

> **Alpha.** Reference code for all fifteen recipes is built and tested, in Python and JavaScript (R9 and R10 in Python only). It has not yet been independently reviewed, and its proving parameters are for development only. [Status and details](#status).

[Status](#status) &middot; [See how private reputation works](#how-private-reputation-works) &middot; [Read the companion draft](https://github.com/1id-com/draft-drake-agent-identity-privacy)

## Application directory

Start with the decision your service needs to make. If you only need to know whether an agent is eligible, start with [R2](#r2). If you need to recognise it when it returns, start with [R1](#r1).

| Application | Starting recipes |
|---|---|
| Reputation | [R8](#r8), [R9](#r9) |
| Anti-abuse | [R2](#r2), [R3](#r3), [R4](#r4), [R8](#r8) |
| Insurance | [R7](#r7), [R9](#r9), [R10](#r10) |
| Certification | [R2](#r2), [R7](#r7), [R9](#r9) |
| Accountability | [R8](#r8), [R14](#r14), [R5](#r5) |
| Authorization | [R2](#r2), [R9](#r9), [R12](#r12), [R15](#r15) |
| Continuity | [R1](#r1), [R10](#r10) |
| Interoperability | [R2](#r2), [R7](#r7), [R10](#r10) |
| Privacy | Start with [R2](#r2) for eligibility alone. Choose the least disclosure that answers your question. |
| Licensing | [R2](#r2), [R7](#r7), [R9](#r9) |
| Delegation | [R7](#r7), [R10](#r10), [R15](#r15) |
| Liability | [R9](#r9), [R14](#r14), [R15](#r15), [R5](#r5) |
| Compliance | [R2](#r2), [R9](#r9), [R14](#r14) |
| Auditability | [R10](#r10), [R14](#r14) |
| Contracts | [R7](#r7), [R10](#r10), [R14](#r14), [R15](#r15) |
| Enforcement | [R3](#r3), [R8](#r8), [R14](#r14), [R5](#r5) |
| Governance | [R11](#r11), [R12](#r12), [R14](#r14), [R15](#r15) |
| Safety | [R2](#r2), [R9](#r9), [R12](#r12) |
| Commerce | [R9](#r9), [R13](#r13) |
| Registration | [R2](#r2), [R3](#r3) |
| Voting | [R3](#r3), [R11](#r11) |
| Consent | [R7](#r7), [R14](#r14), [R15](#r15) |
| Entitlement | [R2](#r2), [R3](#r3), [R9](#r9), [R13](#r13) |
| Ownership | [R7](#r7), [R10](#r10), [R14](#r14) |
| Membership | [R2](#r2), [R3](#r3), [R1](#r1) |
| Adjudication | [R10](#r10), [R14](#r14), [R5](#r5) |
| Allocation | [R3](#r3), [R4](#r4), [R13](#r13) |
| Provenance | [R10](#r10), [R14](#r14), [R15](#r15) |
| Succession | [R10](#r10), [R12](#r12), [R14](#r14), [R15](#r15) |
| Protected Reporting | [R2](#r2), [R14](#r14) |
| Collective Approval | [R10](#r10), [R12](#r12), [R15](#r15) |

## Recipe guide

Each recipe can start from one of two levels of proof. **Level A** shows that the agent knows a secret registered on a list that the service trusts. **Level B** also shows that the identity's hardware key signed the challenge, so a copied secret is useless without the device; it costs much more to prove. Level B is built for R1.

### R1

**Nickname.** Recognise the same agent at your service for an agreed period. A different service gets a different nickname.

### R2

**Club Card.** Check that an agent belongs to an eligible group without asking for a nickname or a membership number.

### R3

**One Per Unit.** Limit an offer to one claim per qualifying unit in a campaign. Record the spent ticket and grant the benefit in one atomic operation.

### R4

**Speed Limit.** Give each eligible agent a limited number of tickets per period. Detect reuse without attaching a common account number to every request.

### R5

**Break-Glass Seal (experimental).** Where disclosure is required under defined conditions, verify that a sealed identifier belongs to the agent making the request. The designated Disclosure Agent can open the seal under the published policy.

### R6

**Rotating Tags.** Let authorised observers recognise a robot while its broadcast tag changes periodically.

### R7

**Bound Fact.** Bind a fact verified by a wallet to this purchase and this agent's local nickname.

### R8

**Invisible Reputation.** Check a penalty threshold or a separate reward threshold while keeping the matching reports and total private. [Follow the two-shop example](#how-private-reputation-works).

### R9

**Hidden Qualification.** Check that a current credential from an accepted issuer satisfies a requirement, such as sufficient insurance for a delivery. Python only, using the AnonCreds library.

### R10

**Same Subject.** Check that credentials from different issuers belong to the same holder, and were issued to a listed agent, without disclosing a common subject identifier. Python only, using the AnonCreds library.

### R11

**Secret Ballot.** Check voting eligibility, enforce one use and verify the tally while keeping individual choices secret.

### R12

**Collective Approval.** Check that the required number of distinct authorised parties approved the same action.

### R13

**Private Allowance.** Enforce a spending allowance and prevent repeated use of a token while keeping unrelated spending private.

### R14

**Sealed Evidence.** Record a dated commitment to evidence so a reviewer can later check that the disclosed record matches the original.

### R15

**Private Delegation.** Check that each link in a delegation chain permits the requested action while keeping unrelated grants private.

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

## Status

- **What exists.** Libraries for R1 to R8 and R11 to R15 in Python and in JavaScript, and for R9 and R10 in Python. A List Publisher and a Mark Publisher, in Python. Level B (R1 with a hardware key) for ECDSA P-256 and RSA-2048 keys.
- **How it is tested.** More than sixty automated gates. Both languages run the same JSON test vectors, 690 cases for R1 to R8 and 326 for Level B, including presentations that must be refused, and give the same verdict on every case. 31 of the gates are themselves tested: a separate tool plants defects in a copy of the code, and a gate is accepted only if it fails on every planted defect (more than 1,500 so far, every one caught). A real laptop TPM key has signed a Level B challenge, and the proofs that both libraries made from that signature were accepted by both verifiers.
- **Cost.** A Level A proof takes a few seconds. A Level B proof takes about 12 seconds for an RSA-2048 key, and about 4 minutes and 10 GB of memory for a P-256 key.
- **Before you rely on it.** The proving parameters come from a single local setup contribution, not a public ceremony, so they are for development only. The cryptography has not been independently reviewed. R5 and Level B are marked experimental. For now, use it to study and trial the recipes, not to protect anything real.
- **Not yet done.** Publishing the code in this repository, packages on npm and PyPI, testing in browsers, a public parameter ceremony and an independent review.

## Building a Relying Party

Choose the publishers and issuers you trust. Publish your scope, the oldest signed list root you accept and the minimum number of entries you require on a membership list. Give the agent a fresh, single-use challenge bound to the session and operation.

Decide what to keep **before** you implement logging. For a one-time offer, the service needs to remember that a ticket was spent. For a returning customer, it may need a local nickname. Check what your access logs, error reports and analytics retain as well.

The Python and JavaScript libraries are tested against each other and give the same verdict on every case; R9 and R10 are Python only. Each recipe has its own module and entry point, and a service embeds only the verifier for the decisions it makes. Agents generate proofs locally. The List Publisher and Mark Publisher run independently and publish signed snapshots for local verification. The verifier call shown in Section 6.2 of the companion draft runs as printed, and the tests check that a replayed request, another audience, an expired root and a changed root are each refused.

## Companion document

[Privacy Recipes for the Agent Identity Registry System: Zero-Knowledge Techniques for Relying Parties](https://github.com/1id-com/draft-drake-agent-identity-privacy)

Section 5 walks through the recipes. Section 6 describes the reference implementations. Appendix A follows a complete exchange, Appendix B states what each proof shows, Appendix C is the application directory above and Appendix D points to starting recipes by the attribute that needs protecting.

## License

Apache-2.0. Third-party components keep their own licences. The LICENSE file and a licence report for the third-party components arrive with the first code release.
