#!/usr/bin/env python3
"""DomainGuard free lookalike / impersonation check — public scan only.

Runs the free public DomainGuard exposure report for one domain and
prints the report's own structured summary (its Proof Card) as JSON,
plus a short human-readable summary built ONLY from that data.

Flow (all public, no credentials, no API key):
  1. POST {BASE}/report            form field: domain=<domain>
     -> 303 redirect to /report/job/{token}
  2. GET  {BASE}/api/report/job/{token}
     -> {"status": "queued|working|done|failed", "stage": ...}
     polled until "done" (or "failed" / timeout)
  3. GET  {BASE}/report/job/{token}/proof?format=json
     -> the report's Proof Card JSON (score, checks performed,
        findings, registered lookalikes, CT certificates, CAA
        records, recommended next action, scope/limitations)

The free report is rate-limited by DomainGuard to 3 reports per day
per IP; a 429 is reported honestly, never retried in a loop.

Usage:
  python3 check_domain.py example.com [--timeout 240] [--json-only]

Exit codes: 0 = report retrieved · 2 = bad input · 3 = rate limited ·
4 = scan failed · 5 = timed out · 6 = network / unexpected error.

Stdlib only — Python 3.10+, no dependencies.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = "https://domainguard.getingeniousai.com"
# Fleet UTM standard for share artifacts: the scan is attributed to
# this skill so its usage is countable, exactly like every other
# share artifact. UTM rides only on the scan request, never on data.
UTM = "utm_source=agent-skill&utm_medium=skill&utm_campaign=dg-verdict"
USER_AGENT = "domain-lookalike-check-skill/1.0 (+https://domainguard.getingeniousai.com)"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$"
)


def normalize_domain(raw: str) -> str | None:
    """Same normalisation the DomainGuard web form applies: strip
    scheme, credentials, path, query, port; lowercase; IDNA-encode."""
    if not raw or len(raw) > 253:
        return None
    s = raw.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = s.split("@")[-1]
    s = s.split("/")[0].split("?")[0].split("#")[0]
    if ":" in s and not s.startswith("["):
        s = s.split(":")[0]
    s = s.strip().strip(".")
    try:
        s = s.encode("idna").decode("ascii")
    except Exception:
        return None
    if not _DOMAIN_RE.match(s):
        return None
    return s


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Capture redirects instead of following them: the POST /report
    303 Location header carries the job token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(no_redirect: bool = False):
    handlers = [_NoRedirect()] if no_redirect else []
    return urllib.request.build_opener(*handlers)


def _with_retries(fn, attempts: int = 3):
    """Retry ONLY transient transport failures (connection dropped,
    truncated read, timeout) — cases where no complete response was
    received. HTTP responses, including 429 rate limits, are never
    retried: a 429 stops the run immediately, by design."""
    import http.client
    last = None
    for i in range(attempts):
        try:
            return fn()
        except (ConnectionError, http.client.HTTPException,
                TimeoutError, urllib.error.URLError) as e:
            # HTTPError is a URLError subclass but IS a response —
            # never retry it (429 and friends must surface at once).
            if isinstance(e, urllib.error.HTTPError):
                raise
            last = e
            if i < attempts - 1:
                time.sleep(3 * (i + 1))
    raise last


def start_scan(domain: str) -> str:
    """POST the public free-report form; return the job token."""
    url = f"{BASE_URL}/report?{UTM}"
    data = urllib.parse.urlencode({"domain": domain}).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"User-Agent": USER_AGENT,
                 "Content-Type": "application/x-www-form-urlencoded"})
    def _attempt():
        with _opener(no_redirect=True).open(req, timeout=30) as resp:
            return resp.headers.get("Location", ""), resp.status
    try:
        location, status = _with_retries(_attempt)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise RateLimited(
                "DomainGuard free-report rate limit reached "
                "(3 free reports per day per IP). Try again tomorrow "
                "or create a free DomainGuard account for more.")
        if e.code in (301, 302, 303, 307, 308):
            location = e.headers.get("Location", "")
            status = e.code
        else:
            raise ScanError(f"scan request failed: HTTP {e.code}")
    if status not in (301, 302, 303, 307, 308) or "/report/job/" not in location:
        raise ScanError(
            f"unexpected response starting the scan (HTTP {status}); "
            "the domain may have been rejected as invalid.")
    return location.rstrip("/").rsplit("/", 1)[-1]


def poll_status(token: str, timeout: int) -> None:
    """Poll the public job-status endpoint until done/failed/timeout."""
    url = f"{BASE_URL}/api/report/job/{token}"
    deadline = time.time() + timeout
    while True:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

        def _poll():
            with _opener().open(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        payload = _with_retries(_poll)
        status = payload.get("status")
        if status == "done":
            return
        if status == "failed":
            raise ScanError(
                "the DomainGuard scan job failed. Re-running the free "
                "scan later usually succeeds; nothing was charged or "
                "recorded as a result.")
        if status == "not_found":
            raise ScanError("scan job not found (unknown token).")
        if time.time() > deadline:
            raise ScanTimeout(
                f"scan still '{status}' after {timeout}s. The report "
                f"keeps running server-side; open {BASE_URL}/report/job/"
                f"{token} to view it when it finishes.")
        time.sleep(5)


def fetch_proof_card(token: str) -> dict:
    """GET the completed report's Proof Card as JSON — the report's
    own structured summary, built server-side from the real result."""
    url = f"{BASE_URL}/report/job/{token}/proof?format=json"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    def _fetch():
        with _opener().open(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    return _with_retries(_fetch)


class RateLimited(Exception):
    pass


class ScanError(Exception):
    pass


class ScanTimeout(Exception):
    pass


def human_summary(card: dict, report_url: str) -> str:
    """A plain summary built ONLY from fields in the Proof Card.
    Nothing is added, inferred, or rounded into existence."""
    ev = card.get("evidence") or {}
    lines = []
    lines.append(f"DomainGuard exposure report for {card.get('domain')}")
    lines.append(f"Assessed at: {card.get('assessed_at')} · Scan: {card.get('scan_id')}")
    lines.append(f"Exposure score: {card.get('exposure_score')}/100 — {card.get('verdict')}")
    lines.append("")
    lines.append("Checks performed (as recorded by the report):")
    for chk in card.get("checks_performed") or []:
        lines.append(f"  - {chk.get('name')}: {chk.get('detail')}")
    findings = ev.get("findings") or []
    lines.append("")
    lines.append(f"Findings ({len(findings)}):")
    if findings:
        for f in findings:
            lines.append(f"  [{str(f.get('severity') or '').upper()}] {f.get('title')}")
            if f.get("detail"):
                lines.append(f"      {f.get('detail')}")
    else:
        lines.append("  None recorded by this scan.")
    looks = ev.get("lookalikes_registered") or []
    lines.append("")
    lines.append(f"Registered lookalikes ({len(looks)}, "
                 f"{ev.get('lookalikes_with_mx', 0)} publishing MX records):")
    if looks:
        for l in looks:
            mx = ", ".join(l.get("mx") or []) or "no MX"
            lines.append(f"  - {l.get('perm')} ({l.get('fuzzer')}; {mx})")
    else:
        lines.append("  None found in this scan.")
    caa = ev.get("caa_records") or []
    lines.append("")
    lines.append("CAA records: " + ("; ".join(caa) if caa else "none published"))
    certs = ev.get("ct_certs") or []
    lines.append(f"Certificates in CT logs (recent, up to 10 shown): {len(certs)}")
    for c in certs:
        lines.append(f"  - {c.get('issuer')} · {', '.join(c.get('names') or [])} · from {c.get('not_before')}")
    nxt = card.get("recommended_next_action") or {}
    lines.append("")
    lines.append(f"Recommended next action (from the report): {nxt.get('title')}")
    if nxt.get("fix"):
        lines.append(f"  Fix: {nxt.get('fix')}")
    if nxt.get("why"):
        lines.append(f"  Why: {nxt.get('why')}")
    not_checked = card.get("not_checked") or []
    if not_checked:
        lines.append("")
        lines.append("Not checked by this scan: " + "; ".join(str(x) for x in not_checked))
    lines.append("")
    lines.append(f"Full report: {report_url}")
    if card.get("disclaimer"):
        lines.append(f"Note: {card.get('disclaimer')}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Run the free public DomainGuard lookalike / "
                    "impersonation check for one domain.")
    ap.add_argument("domain", help="domain to check, e.g. example.com")
    ap.add_argument("--timeout", type=int, default=240,
                    help="max seconds to wait for the scan (default 240)")
    ap.add_argument("--json-only", action="store_true",
                    help="print only the Proof Card JSON")
    args = ap.parse_args(argv)

    domain = normalize_domain(args.domain)
    if not domain:
        print(f"error: '{args.domain}' does not look like a valid domain "
              "(try e.g. example.com)", file=sys.stderr)
        return 2
    try:
        token = start_scan(domain)
        poll_status(token, args.timeout)
        card = fetch_proof_card(token)
    except RateLimited as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except ScanTimeout as e:
        print(f"error: {e}", file=sys.stderr)
        return 5
    except ScanError as e:
        print(f"error: {e}", file=sys.stderr)
        return 4
    except urllib.error.URLError as e:
        print(f"error: network problem reaching DomainGuard: {e}",
              file=sys.stderr)
        return 6
    except Exception as e:  # honest surface, never a silent success
        print(f"error: unexpected failure: {type(e).__name__}: {e}",
              file=sys.stderr)
        return 6

    report_url = f"{BASE_URL}/report/job/{token}"
    if args.json_only:
        print(json.dumps(card, indent=2))
    else:
        print(human_summary(card, report_url))
        print()
        print("--- Proof Card JSON (verbatim from the report) ---")
        print(json.dumps(card, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
