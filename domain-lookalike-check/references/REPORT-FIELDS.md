# DomainGuard Proof Card — field reference

The script's final data source is the completed report's Proof Card,
fetched as JSON from the public report page:

```
GET https://domainguard.getingeniousai.com/report/job/{token}/proof?format=json
```

DomainGuard builds this card server-side from the one real scan
result. Every field below comes from that card; a field the report
lacks is omitted by the card itself, never defaulted.

| Field | Meaning |
|---|---|
| `kind` | Always `DomainGuard Proof Card`. |
| `domain` | The domain that was scanned (normalised). |
| `assessed_at` | The scan's own generation timestamp (`generated_at` in the underlying report). |
| `scan_id` | DomainGuard's identifier for this scan. |
| `exposure_score` | The report's score, 0–100; higher = less exposure found in the checks performed. A scan result, **not** a certification. |
| `verdict` | DomainGuard's verdict word for that score. |
| `score_label` | The card's own wording for what the score is and is not. |
| `checks_performed[]` | Only the checks the report carries data for: Certificate Transparency log review, lookalike/typosquat sweep (with checked/total counts and whether the sweep was cut short), CAA DNS posture check. Each entry has `id`, `name`, `detail`. |
| `not_tested[]` | Checks with no data in this report — named, never silently dropped. |
| `evidence.findings[]` | The report's findings: `severity`, `title`, `detail` — verbatim. |
| `evidence.lookalikes_registered[]` | Registered lookalikes found (top 20): `perm` (the lookalike domain), `fuzzer` (permutation technique), `mx` (its MX records, empty list = none published). |
| `evidence.lookalikes_with_mx` | How many of the listed lookalikes publish MX records (can send/receive mail as that name). |
| `evidence.ct_certs[]` | Recent certificates from CT logs (top 10): `issuer`, `names`, `not_before`. |
| `evidence.caa_records[]` | The domain's published CAA records, verbatim; empty = none published. |
| `not_checked[]` | What this scan does **not** test — e.g. the domain owner's own DMARC/SPF/DKIM enforcement, website content, anything behind a login. Always honour this scope in summaries. |
| `limitations[]` | The card's stated limitations (one-time snapshot; rule-based detection over public data; sweep cut-short note when applicable). |
| `recommended_next_action` | The report's own #1 fix: `title`, `fix`, `why`. Present as the report's recommendation. |
| `retest` | Retest state read from real scan state (`not_recorded` unless a re-scan watch was captured for this scan). |
| `full_report_url` | The complete report page this card summarises. |
| `disclaimer` | The card's disclaimer: a scan summary, not a security certification or a grade of the owner's email authentication or overall posture. |

## Underlying report fields (for context)

The full report page renders the same underlying result the card is
built from: `score`, `ct_cert_count`, `ct_certs`, `caa`
(`records`, `has_issue`, `has_issuewild`, `has_iodef`),
`lookalikes_registered`, `lookalikes_checked`, `lookalikes_total`,
`sweep_cut_short`, and `findings` (`severity`, `title`, `detail`).
The card is the supported summary surface; summarise from the card.
