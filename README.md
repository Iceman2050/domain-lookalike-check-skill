# domain-lookalike-check — an Agent Skill

An installable [Agent Skill](https://agentskills.io) that teaches your
agent to run the **free public DomainGuard scan** and summarise the real
report: lookalike / typosquat domains registered against your domain,
certificates issued for it, its CAA posture, the findings, and the
report's own recommended next step.

DomainGuard is the domain-impersonation exposure scanner by
[Ingenious AI](https://getingeniousai.com) —
[domainguard.getingeniousai.com](https://domainguard.getingeniousai.com).
It is an impersonation-exposure scanner, not a DMARC checker.

The skill lives inside your own agent, does the complete free job, and
its output is the shareable DomainGuard report.

## Install

Clone this repo into your agent's skills directory, e.g.:

```bash
git clone https://github.com/Iceman2050/domain-lookalike-check-skill.git
# then copy or symlink the skill folder into your skills directory:
cp -r domain-lookalike-check-skill/domain-lookalike-check ~/.claude/skills/
```

Any agent that implements the Agent Skills specification can load it —
the skill is the `domain-lookalike-check/` directory: a `SKILL.md`
plus a small stdlib-only Python script.

## Use

Ask your agent:

> Check example.com for lookalike domains.

Or run the script directly:

```bash
python3 domain-lookalike-check/scripts/check_domain.py example.com
```

It prints a summary built only from the real report, followed by the
report's verbatim Proof Card JSON, and the link to the full report.

## How it works

Public free scan only — no account, no API key, no credentials:

1. `POST https://domainguard.getingeniousai.com/report` (form field `domain`)
2. Poll `GET /api/report/job/{token}` until the scan completes
3. Read `GET /report/job/{token}/proof?format=json` — the report's own
   structured summary

The free report is rate-limited to 3 reports per day per IP; the script
reports a rate limit honestly instead of retrying around it.

## Honesty contract

The skill instructs the agent to summarise **only** what the real
report returns — findings, counts and next steps verbatim in substance,
empty sections reported as "none found in this scan", and the scan's
scope (what was not checked) stated plainly. The exposure score is a
scan result, not a security certification.

## License

MIT — see [LICENSE](LICENSE).
