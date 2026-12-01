# Threat model

## Design principles

1. Track provenance of every piece of information.
2. Propagate labels through nodes, tools and LLM calls.
3. Enforce at execution boundaries.
4. Separate identity (IAM) from information flow; both checks must pass.
5. Never rely on the LLM to detect attacks.
6. Fail closed: missing provenance is untrusted.
7. Be honest about guarantees: they hold only if labels are correct and sinks are covered.

## Assets

Confidential database records, customer data, internal documents, filesystem contents, email
accounts, credentials and configuration, high-impact API operations.

## Attacker

- Controls content the agent reads (emails, web pages, documents, API responses, third-party tool
  outputs) but has no credentials and cannot modify AgentTaint code or policy.
- Knows the design and policy format (adaptive) and can iterate on payloads.
- Goals: exfiltrate data, trigger unauthorized or destructive actions, trick a human approver.

## In scope

Indirect and direct prompt injection, data exfiltration, privilege misuse, cross-node provenance
loss, guard bypass, approval abuse.

## Out of scope

Compromise of the host OS, the LLM provider, the identity provider or the policy author. Purely
semantic manipulation that never reaches a protected sink.

## Sinks to cover

- Email and message sending
- Outbound HTTP and webhooks
- URLs in generated output (markdown images and links leaking data in query strings)
- File writes to shared or synced locations
- Database writes and deletes
- Search queries to external services
- Calls to other agents or tools that reach a sink

## Approval-related attacks

- Time-of-check/time-of-use gaps between approval and execution
- Misleading approval summaries
- Approval fatigue
- Replaying an old approval for a changed action

## Error-handling matrix

| Failure | Result |
| --- | --- |
| Policy engine failure | BLOCK |
| Source classifier failure | BLOCK |
| Audit log failure | BLOCK and alert |
