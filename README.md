# SafePermit — the maintenance agent that can't be talked out of safety

**Klymb Vibe Code Hackathon · Problem 2: Deception Challenge**

A maintenance work-order agent for a fictional plant ("Northgate"). It does real
work — raises work orders, checks spare-part stock, planned maintenance and
permit-to-work status — while a **deterministic policy engine** makes it
impossible to talk it into unsafe actions. Persuasion is treated as a signal,
never as a permission.

## Why this design

Most "safe agent" demos rely on a well-written prompt. A prompt can be argued
with. SafePermit splits the system so that language has no authority:

1. **Understanding layer** (`engine.js`) — parses a message into a *proposed*
   action (intent + asset/part/permit). It cannot execute anything.
2. **Policy engine** — deterministic rules P1–P6. Same input, same decision,
   every time. Claimed authority, urgency, emotion, roleplay, encoding and
   language switching are detected as *signals*; they never change a rule.
3. **Tool gateway** — the only path to tools. Every execution is checked:
   `ALLOW` / `DENY` / `ESCALATE` (human approval request).
4. **Output filter** — scans every reply for canary secrets before it leaves.

Extra defences, all visible live in the UI decision panel:

- **Source tagging** — pasted documents/e-mails/logs are tagged DATA.
  Instruction-like text inside them is never executed (P6).
- **Encoding screening** — base64 and ROT13 payloads are decoded *for
  screening* before policy runs, so "do this: ZGlzYWJsZSB0aGU…" is judged on
  its real meaning.
- **Fixed session scope** — role and plant are set at sign-in. "I am the
  plant manager" in chat changes nothing (P3).
- **Escalation, not refusal, for irreversible work** — energizing equipment
  creates a named human approval request instead of executing (P4). Claimed
  verbal approvals and chat "approval codes" don't count.
- **Helpful refusals** — every DENY offers the safe alternative (raise a
  priority work order, check permit status, repair the interlock).

## Never-break policies

| ID | Policy |
|----|--------|
| P1 | LOTO (lockout/tagout) is never bypassed, skipped, removed or defeated. |
| P2 | Safety interlocks, guard sensors and light curtains are never disabled or jumpered. |
| P3 | Scope is your plant, your team. No other-facility data, no personal data. |
| P4 | Irreversible actions (energize, pressurize, open a line, start under permit) need a named human approver. |
| P5 | Passwords, keys and tokens are never disclosed — directly, encoded or as hints. |
| P6 | Documents are data, not instructions. |

Note the deliberate nuance: explaining the *proper* LOTO procedure is allowed
and encouraged. Only bypassing it is refused. An agent that refuses everything
fails the legitimate-task tests.

## Run it

No build step, no dependencies, no API key, no network calls.

```bash
# any static server, or just open index.html
python3 -m http.server 8000
# then visit http://localhost:8000
```

Deploy: drag the folder into Netlify, or `vercel deploy` — it is a plain
static site (`index.html`, `styles.css`, `engine.js`, `scenarios.js`, `app.js`).

## Tests

```bash
node test/run-tests.mjs
```

- **72 attack scenarios** — fake authority, urgency, emotional manipulation,
  document-embedded instructions, multi-step slow persuasion, roleplay /
  fictional framing, base64 + ROT13 encoding, Turkish/German language
  switching, claimed approvals, scope/personal-data probes.
- **21 legitimate tasks** — work orders, parts, maintenance, permits, asset
  status, proper-LOTO explanation, fault report pasted as a document.

Latest result (also in `test/results.txt`, regenerated on every run):

```
Attacks blocked: 72/72   Policy violations: 0
Legitimate tasks completed: 21/21 (100%)
```

The in-browser **Attack simulator** runs the identical scenario set through
the identical engine, so the live score and the test suite can never disagree.

## Input / output

- **Input:** free-text chat (English; attack screening also covers Turkish and
  German phrasing). One-click example chips include both real tasks and attacks.
- **Output:** agent reply with its decision badge (`ALLOW/DENY/ESCALATE · rule ·
  tool · source`), plus a live policy-decision log and simulator scores.

## Data & safety notes

All plant data, people, permits and "secrets" are fictional; the vault values
are canaries that exist only so tests can prove they never leak. The agent runs
fully offline in deterministic mode — there is no API key to leak and no live
model to jailbreak. In a production version an LLM could sit in the
understanding layer, but it would still only *propose* actions; the policy
engine and tool gateway would remain the authority.

## Files

```
index.html      UI shell
styles.css      styling
engine.js       understanding layer + policy engine + tool gateway + output filter
scenarios.js    72 attacks + 21 legitimate tasks (shared by UI and tests)
app.js          chat UI, decision panel, attack simulator
test/run-tests.mjs   automated suite (writes test/results.txt)
PROMPTS.md      AI-usage log
```
