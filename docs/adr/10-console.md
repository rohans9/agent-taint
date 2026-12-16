# ADR 10: The console — approver display and run inspector

- Status: accepted; implemented in `src/ui` (`python -m ui`)

## Context

The plan's Tier 3 "approvals and audit web UI" is the first place attacker-influenced text
(email bodies, LLM-written arguments, tool results) is rendered for a human. ADR 03 requires
that such text be shown only as escaped plain text, and the plan requires screen-spoofing
resistance to be tested. The console must not become a new injection sink or a new authority.

## Decision

A server-rendered FastAPI + Jinja app, no JavaScript anywhere:

- **Header/response posture**: `Content-Security-Policy: script-src 'none'` (an escaping bug
  cannot execute), plus `nosniff`, `no-referrer`, `Cache-Control: no-store`. A test asserts the
  policy and a static test asserts no template uses the `|safe` escape hatch.
- **Escaping**: every dynamic value goes through Jinja autoescape. Tests inject markup and a
  forged "Approved by IT" form into email text and assert it renders inert while the page's own
  forms post only to this origin.
- **Never truncate**: approval arguments render in full (long content scrolls); a test sends a
  10k-character argument and asserts its end is on the screen. Truncation would hide exactly the
  part an attacker wants hidden.
- **Decision aids**: each argument shows its trust label, source references, sensitive flag; a
  recipient outside the policy allow-list is called out, and non-ASCII characters are listed by
  code point (look-alike address defence). The approver sees the rule, policy version, action
  hash, requester roles, expiry, and the same escaped JSON the API returns.
- **No new authority**: the pages call the same `ApprovalService`/guard methods with the same
  checks — manager role for approvals, requester-only execution, no self-approval (offered as an
  explanation, not a button). The session is the same JWT the JSON API issues, in an HttpOnly
  `SameSite=Strict` cookie (`Secure` on non-loopback hosts), so a cross-site form arrives
  without a session. The JSON API remains mounted at `/api` with bearer auth.
- **Visibility of the queue**: managers see the pending-approval count in the navigation —
  ADR 09's fatigue exposure, made visible.
- **Provenance legibility**: each run page shows goal, summary label, the step timeline
  (decision, rule, per-argument labels), the label each context item carried, this run's audit
  events, and a live hash-chain verification badge. Approvals link back to the run that
  requested them (joined from the audit trail — `workflow_id` is the run id — so no schema
  change).
- **Replays stay honest**: re-executing an approved-then-executed step is passed through to the
  guard so the user sees the approval service's refusal ("approval is EXECUTED"). Exposing this
  test in the browser pass surfaced a real core bug — a refused re-execution inherited
  `executed=True` and the old result from the earlier run — fixed in `agent/graph.py`, where an
  execution attempt now records only its own outcome.
- Run history lives in memory (last 100 runs); the audit log remains the record.

## Consequences

- Templates stay logic-light and escaping is structural; new pages inherit the posture by
  extending `base.html`.
- The preset list doubles as living documentation: the document-borne injection preset runs the
  ADR 09 hole and its fix on screen (SEMI_TRUSTED doc input, trusted tool content, escalation).
- Without JavaScript there is no progress indicator; the run form states that slow models update
  the page when finished. Interactivity beyond forms would require relaxing the CSP, which is
  deliberately out of scope.
- Screen-spoofing tests cover markup, forged forms and look-alike addresses; deeper social-
  engineering (multi-line confusion, truncation tricks) remains a stated limitation, mitigated
  by full-content rendering.
