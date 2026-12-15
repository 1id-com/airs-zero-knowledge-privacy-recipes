# AIRS Zero-Knowledge Privacy Recipes

**A permanent identity does not have to be a visible one.**

A mail server wants to act on abuse reports from other servers. A shop wants to recognise a returning agent. A building wants to recognise a delivery robot as it crosses the lobby. Which of them needs to know everywhere else that agent or robot has been?

The Agent Identity Registry System (AIRS) gives an agent or robot an enduring identity. These recipes show how a service that relies on AIRS (a *Relying Party*) can check just the facts it needs to make a decision. A zero-knowledge proof lets the agent demonstrate that it meets a rule while keeping the underlying evidence private.

For the people who use those agents, that means fewer places where their activities can be linked. For a service, a document that stays with its owner is one less document an intruder can steal.

**Source preview** &middot; [Run R6 in Python or JavaScript](#try-the-source-preview) &middot; [See how private reputation works](#how-private-reputation-works) &middot; [Read the companion draft](https://github.com/1id-com/draft-drake-agent-identity-privacy)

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

**Rotating Tags.** Let authorised observers recognise a robot while its broadcast tag changes periodically. [Run the example](#try-the-source-preview).

### R7

**Bound Fact.** Bind a fact verified by a wallet to this purchase and this agent's local nickname.

### R8

**Invisible Reputation.** Check a penalty threshold or a separate reward threshold while keeping the matching reports and total private. [Follow the two-shop example](#how-private-reputation-works).

### R9

**Hidden Qualification.** Check that a current credential from an accepted issuer satisfies a requirement, such as sufficient insurance for a delivery.

### R10

**Same Subject.** Check that credentials refer to the same certified subject as the agent's entry without disclosing a common subject identifier.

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

## Building a Relying Party

Choose the publishers and issuers you trust. Publish your scope, the oldest signed list root you accept and the minimum number of entries you require on a membership list. Give the agent a fresh, single-use challenge bound to the session and operation.

Decide what to keep **before** you implement logging. For a one-time offer, the service needs to remember that a ticket was spent. For a returning customer, it may need a local nickname. Check what your access logs, error reports and analytics retain as well.

The planned Python and JavaScript/TypeScript releases will share test vectors and ship together. Each recipe will have its own entry point. Services can embed the verifier for the decisions they make. Agents generate proofs locally. The List Publisher and Mark Publisher can run independently and publish signed snapshots for local verification.

## Companion document

[Privacy Recipes for the Agent Identity Registry System: Zero-Knowledge Techniques for Relying Parties](https://github.com/1id-com/draft-drake-agent-identity-privacy)

Section 5 walks through the recipes. Section 6 describes the reference implementations. Appendix A follows a complete exchange, Appendix B gives the proof requirements and Appendix C explains what each application can keep private.

## License

Apache-2.0 for this source preview. See [LICENSE](LICENSE).
