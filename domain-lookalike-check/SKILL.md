---
name: domain-lookalike-check
description: Check a domain for lookalike / typosquat impersonation exposure using the free public DomainGuard scan. Use when a user asks whether lookalike, typosquat, or impersonation domains exist for their domain, wants a domain impersonation or exposure check, or asks what certificates and CAA posture a domain has. Runs the real free scan and summarises only what the real report returns.
license: MIT
compatibility: Requires Python 3.10+ and network access to domainguard.getingeniousai.com. No credentials, no API key.
metadata:
  author: Ingenious AI
  version: "1.0.0"
  homepage: https://domainguard.getingeniousai.com
allowed-tools: Bash(python3 *)
---

# Domain Lookalike Check (DomainGuard)

Run the **free public DomainGuard exposure report** for a domain and
summarise the real report: exposure score, registered lookalike /
typosquat domains, Certificate Transparency certificates, CAA posture,
findings, and the report's own recommended next action.

DomainGuard is an impersonation-exposure scanner by Ingenious AI. It is
**not** a DMARC checker, and this skill never describes it as one.

## When to use this skill

- "Are there lookalike / typosquat domains impersonating my domain?"
- "Check this domain's impersonation exposure."
- "What certificates have been issued for this domain?"
- "Is my domain's CAA posture leaving certificate issuance open?"

## How it works — the public free scan only

The bundled script uses exactly the public free flow a human visitor
uses on https://domainguard.getingeniousai.com/report — no credentials,
no API key, no paid-tier access:

1. `POST /report` with the form field `domain` → `303` redirect to
   `/report/job/{token}` (the unguessable job token is the credential
   for that one anonymous report).
2. `GET /api/report/job/{token}` → `{"status": ..., "stage": ...}`,
   polled until the scan finishes.
3. `GET /report/job/{token}/proof?format=json` → the report's Proof
   Card: the structured summary DomainGuard itself builds from the
   real scan result (score, checks performed, findings, lookalikes,
   certificates, CAA records, next action, scope and limitations).

The free report is rate-limited to **3 reports per day per IP**. If the
script reports a rate limit, say so plainly and stop — do not retry in
a loop and do not work around the limit.

## Steps

1. Confirm the domain with the user if it is ambiguous. Accept a bare
   domain (`example.com`); the script strips schemes, paths and ports
   the same way the web form does.
2. Run the script from this skill's directory:

   ```bash
   python3 scripts/check_domain.py example.com
   ```

   It prints a human-readable summary followed by the verbatim Proof
   Card JSON. Use `--json-only` if you only need the JSON. A scan
   typically takes under a minute; the default wait is 240 seconds.
3. Summarise the result for the user using **only** the values the
   script returned (see the honesty rules below).
4. Always include the full report link the script prints
   (`Full report: https://domainguard.getingeniousai.com/report/job/…`)
   so the user can open and share the complete report.

## Honesty rules — summarise the real report, invent nothing

- Report the score, counts, findings, lookalike names, certificate
  details and CAA records **exactly as returned**. Never add a finding,
  a lookalike, a count, a date or a severity that is not in the output.
- If a section is empty (e.g. no lookalikes found), say "none found in
  this scan" — never upgrade that to "the domain is safe". The report
  itself lists what was **not checked** (for example the domain owner's
  own DMARC/SPF/DKIM enforcement and website content); repeat that
  scope honestly when it matters.
- Present the "recommended next action" as the report's own
  recommendation, in the report's words — do not invent fixes.
- If the script fails (invalid domain, rate limit, scan failed,
  timeout, network error), report the failure and the script's exact
  message. Never fabricate a partial result.
- The exposure score is DomainGuard's scan score, not a security
  certification — the Proof Card's disclaimer says so; do not present
  it as one.

## Output shape for the user

Keep it short and in this order:

1. **Domain + score** — "example.com — exposure score 75/100 (DomainGuard scan, {assessed_at})"
2. **What was checked** — the report's checks-performed lines.
3. **Findings** — each finding with its severity, title and detail, verbatim in substance.
4. **Registered lookalikes** — each permutation, its technique, and whether it publishes MX records; or "none found in this scan".
5. **Next step** — the report's recommended next action.
6. **Full report link** — so the user can share the complete report.

## Example

User: "Check paypal.com for lookalikes."

Run `python3 scripts/check_domain.py paypal.com`, wait for the real
report, then summarise it in the shape above using only the returned
values.

## Reference

See [references/REPORT-FIELDS.md](references/REPORT-FIELDS.md) for the
Proof Card field-by-field reference — what each field means and where
it comes from in the report.
