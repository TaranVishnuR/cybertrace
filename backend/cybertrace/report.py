"""Printable HTML case report.

Every finding carries a numbered footnote: evidence file, exact location
(line / row / MIME part), the file's SHA-256 and the excerpt. All evidence
text is HTML-escaped (evidence is untrusted input: a chat message containing
<script> must not run in the officer's browser). OTP codes are masked.

The page is self-contained (no external CSS, fonts or scripts) and prints
cleanly to PDF from the browser (Ctrl+P).
"""
from __future__ import annotations

import html
from datetime import datetime, timezone
from decimal import Decimal
from zoneinfo import ZoneInfo

from .playbooks.upi_fraud import mask_code

IST = ZoneInfo("Asia/Kolkata")


def _e(x: object) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _ist(iso: str | None) -> str:
    if not iso:
        return "—"
    return datetime.fromisoformat(iso).astimezone(IST).strftime("%d %b %Y, %H:%M:%S IST")


def _rs(x: str | None) -> str:
    return f"Rs {Decimal(x):,.2f}" if x else "—"


def location_label(ref: dict) -> str:
    """Human description of where an event sits in its file."""
    if ref.get("line_start"):
        end = ref.get("line_end")
        return f"line {ref['line_start']}" + (f"–{end}" if end and end != ref["line_start"] else "")
    if ref.get("row"):
        return (f"page {ref['page']}, table row {ref['row']}" if ref.get("page")
                else f"sheet {ref.get('sheet')}, row {ref['row']}")
    if ref.get("bubble"):
        return f"chat bubble {ref['bubble']} (pixels {', '.join(str(v) for v in ref.get('bbox', []))})"
    if ref.get("record"):
        rid = f", EventRecordID {ref['event_record_id']}" if ref.get("event_record_id") else ""
        return f"record {ref['record']}{rid}"
    if ref.get("mime_part"):
        return f"MIME part {ref['mime_part']}"
    return "whole file"


class _Notes:
    def __init__(self, events: dict[str, dict], masked: set[str]):
        self.events, self.masked = events, masked
        self.order: list[str] = []

    def cite(self, event_ids: list[str] | str, limit: int = 4) -> str:
        ids = [event_ids] if isinstance(event_ids, str) else list(event_ids)
        marks = []
        for eid in ids[:limit]:
            if eid not in self.events:
                continue
            if eid not in self.order:
                self.order.append(eid)
            n = self.order.index(eid) + 1
            marks.append(f'<a href="#fn{n}" id="r{eid}">{n}</a>')
        more = f"+{len(ids) - limit}" if len(ids) > limit else ""
        return f'<sup class="cite">[{", ".join(marks)}{more}]</sup>' if marks else ""

    def render(self) -> str:
        items = []
        for n, eid in enumerate(self.order, start=1):
            ev = self.events[eid]
            ref = ev["source_ref"]
            where = location_label(ref)
            excerpt = ref.get("excerpt") or ""
            if eid in self.masked:
                excerpt = mask_code(excerpt)
            if len(excerpt) > 240:
                excerpt = excerpt[:240] + "…"
            items.append(
                f'<li id="fn{n}"><b>{_e(ref.get("source_name"))}</b> · {_e(where)} · '
                f'SHA-256 <code>{_e(ref.get("sha256", "")[:16])}…</code> · '
                f'{_e(ref.get("adapter"))} {_e(ref.get("adapter_version"))}<br>'
                f'<span class="excerpt">{_e(excerpt)}</span></li>')
        return "<ol class=\"notes\">" + "".join(items) + "</ol>"


CSS = """
body{font:11pt/1.45 "Segoe UI",Arial,sans-serif;color:#1d2330;max-width:900px;margin:24px auto;padding:0 20px}
h1{font-size:20pt;margin:0}h2{font-size:13.5pt;border-bottom:2px solid #1d3a6e;padding-bottom:3px;margin-top:26px}
.meta{color:#555;font-size:10pt}.banner{background:#fff6dd;border:1px solid #e3c56b;padding:8px 12px;margin:14px 0;font-size:10pt}
table{border-collapse:collapse;width:100%;font-size:10pt;margin:6px 0}th,td{border:1px solid #c9ced8;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#eef1f6}.ok{color:#17663a;font-weight:600}.bad{color:#a8201a;font-weight:600}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:9pt;font-weight:600}
.urgent{background:#fbe1df;color:#a8201a}.high{background:#fdebd3;color:#8a4b00}.medium{background:#e6eefc;color:#1d3a6e}
.summary{display:flex;gap:10px;flex-wrap:wrap}.card{flex:1;min-width:150px;border:1px solid #c9ced8;border-radius:6px;padding:8px 10px}
.card b{display:block;font-size:15pt}.cite{font-size:8pt}.cite a{color:#1d3a6e;text-decoration:none}
.notes{font-size:9pt}.notes li{margin-bottom:6px}.excerpt{color:#444;white-space:pre-wrap}code{font-size:9pt}
.muted{color:#666}.yes{color:#17663a}.no{color:#999}
@media print{body{margin:0;max-width:none}a{color:inherit}h2{break-after:avoid}tr,li{break-inside:avoid}}
"""


def build_report_html(*, case: dict, evidence: list[dict], integrity: dict[str, dict], events: list[dict],
                      analysis: dict, playbooks: list[dict], audit: list[dict], generated_by: str,
                      generated_at: str | None = None) -> str:
    generated_at = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    by_id = {e["event_id"]: e for e in events}
    masked = {eid for pb in playbooks for s in pb["stages"] if s["stage"] == "otp_shared" for eid in s["event_ids"]}
    notes = _Notes(by_id, masked)
    tl = analysis["timeline"]
    out: list[str] = []
    w = out.append

    w(f"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>CyberTrace report – "
      f"{_e(case['ncrp_complaint_no'])}</title><style>{CSS}</style></head><body>")
    w(f"<h1>CyberTrace case report</h1><div class=\"meta\">Complaint <b>{_e(case['ncrp_complaint_no'])}</b> · "
      f"{_e(case['category'])} · Case ID <code>{_e(case['case_id'])}</code><br>"
      f"Generated {_e(_ist(generated_at))} by {_e(generated_by)}</div>")
    w("<div class=\"banner\"><b>Investigative aid.</b> Links, clusters, playbook matches and inferred time windows "
      "are leads for the investigating officer to verify, not proof. Every finding cites its source below. "
      "Prototype output.</div>")

    # ---- summary
    shown = [pb for pb in playbooks if pb["matched"]] or playbooks  # matched scenarios, or all if none matched
    w("<h2>1. Summary</h2>")
    for pb in shown:
        s = pb["summary"]
        verdict = f"Pattern matched ({pb['confidence']} confidence)" if pb["matched"] else "Pattern not matched"
        w(f"<p><b>{_e(pb['title'])}:</b> {_e(verdict)}; {_e(s['stages_matched'])} stages found.</p>")
        if s.get("cards"):
            cards = s["cards"] + [{"label": "Evidence files / events", "value": f"{len(evidence)} / {len(events)}"}]
            w("<div class=\"summary\">" + "".join(
                f"<div class=\"card\">{_e(c['label'])}<b>{_e(c['value'])}</b></div>" for c in cards) + "</div>")
            continue
        w("<div class=\"summary\">"
          f"<div class=\"card\">Amount lost<b>{_e(_rs(s['total_loss']))}</b></div>"
          f"<div class=\"card\">Debits / payee UPI IDs<b>{s['debits']} / {len(s['payees'])}</b></div>"
          f"<div class=\"card\">Evidence files / events<b>{len(evidence)} / {len(events)}</b></div>"
          f"<div class=\"card\">First lure<b style=\"font-size:11pt\">{_e(_ist(s['first_lure_utc']))}</b></div>"
          "</div>")

    # ---- actions
    alerts = [a for pb in shown for a in pb["alerts"]]
    w("<h2>2. Recommended actions</h2>")
    if not alerts:
        w("<p class=\"muted\">None.</p>")
    freeze = [a for a in alerts if a["type"] == "freeze_request"]
    if freeze:
        w("<table><tr><th>Priority</th><th>Payee UPI ID</th><th>Likely app / bank</th><th>Amount</th>"
          "<th>UPI reference(s)</th><th>When</th><th>Evidence</th></tr>")
        for a in freeze:
            w(f"<tr><td><span class=\"pill urgent\">{_e(a['priority'])}</span></td><td><b>{_e(a['payee'])}</b></td>"
              f"<td>{_e(a['payee_app_bank'])}</td><td>{_e(_rs(a['total_amount']))}</td>"
              f"<td>{'<br>'.join(_e(r) for r in a['upi_refs']) or '—'}</td>"
              f"<td>{'<br>'.join(_e(x) for x in a['when'])}</td><td>{notes.cite(a['event_ids'])}</td></tr>")
        w("</table><p class=\"muted\">Send lien/freeze requests to the payee banks with the UPI references above.</p>")
    others = [a for a in alerts if a["type"] != "freeze_request"]
    if others:
        w("<table><tr><th>Priority</th><th>Item</th><th>Action</th><th>Seen in</th><th>Evidence</th></tr>")
        for a in others:
            if a.get("title"):
                item = f"<b>{_e(a['title'])}</b><br>" + "<br>".join(_e(x) for x in a.get("lines", []))
            else:
                extra = f" (imitates {a['imitates']})" if a.get("imitates") else ""
                item = f"<code>{_e(a.get('url') or a.get('phone'))}</code>{_e(extra)}"
            w(f"<tr><td><span class=\"pill {_e(a['priority'])}\">{_e(a['priority'])}</span></td>"
              f"<td>{item}</td><td>{_e(a['action'])}</td>"
              f"<td>{'<br>'.join(_e(f) for f in a.get('files', []))}</td><td>{notes.cite(a['event_ids'])}</td></tr>")
        w("</table>")

    # ---- attack chain
    for pb in shown:
        w(f"<h2>3. How it happened ({_e(pb['title'])})</h2><table>"
          "<tr><th>#</th><th>Step</th><th>Found</th><th>Details</th><th>Evidence</th></tr>")
        for i, st in enumerate(pb["stages"], start=1):
            found = "<span class=\"yes\">✔ yes</span>" if st["matched"] else "<span class=\"no\">— no</span>"
            w(f"<tr><td>{i}</td><td>{_e(st['label'])}</td><td>{found}</td>"
              f"<td>{'<br>'.join(_e(n) for n in st['notes'])}</td><td>{notes.cite(st['event_ids'])}</td></tr>")
        w(f"</table><p class=\"muted\">{_e(pb['note'])}</p>")

    # ---- timeline
    multi_file = [c for c in analysis.get("clusters", []) if len(c["sources"]) >= 2]
    if any(pb["matched"] for pb in shown):
        key_ids = {eid for pb in shown for eid in pb["event_ids"]}  # the matched scenario's own steps
    else:
        key_ids = set(multi_file[0]["event_ids"]) if multi_file else set()
    rows = [r for r in tl["timeline"] if r["event_id"] in key_ids]
    MAX_ROWS = 80
    more = len(rows) - MAX_ROWS
    rows = rows[:MAX_ROWS]
    w("<h2>4. Reconstructed timeline (key events)</h2><table><tr><th>When</th><th>File</th><th>Who</th>"
      "<th>What</th><th>Evidence</th></tr>")
    grouped: list[tuple[dict, int]] = []  # (first row of a run, how many more rows in the run)
    for r in rows:
        if grouped and r["action"] == grouped[-1][0]["action"] and r["source"] == grouped[-1][0]["source"] \
                and r["action"] not in ("message", "debit", "credit"):
            grouped[-1] = (grouped[-1][0], grouped[-1][1] + 1)
        else:
            grouped.append((r, 0))
    run_ids = {}
    for first, extra in grouped:
        i = rows.index(first)
        run_ids[first["event_id"]] = [x["event_id"] for x in rows[i:i + extra + 1]]
    for r, extra in grouped:
        ev = by_id[r["event_id"]]
        a = ev.get("attributes", {})
        what = r["action"]
        if a.get("amount"):
            what += f" {_rs(a['amount'])}"
        if a.get("subject"):
            what += f": {a['subject']}"
        if a.get("platform") in ("cert_logs", "windows_events"):
            what = " ".join((ev["source_ref"].get("excerpt") or r["action"]).split())[:110]
        if r["action"] == "message":
            snippet = " ".join((ev["source_ref"].get("excerpt") or "").split())
            if r["event_id"] in masked:
                snippet = mask_code(snippet)
            what = f"“{snippet[:90]}{'…' if len(snippet) > 90 else ''}”"
        flags = " †" if r["tz_assumed"] else ""
        if extra:
            what += f" (+{extra} more like this until {rows[rows.index(r) + extra]['timestamp_display']})"
        w(f"<tr><td>{_e(r['timestamp_display'])}{flags}</td><td>{_e(r['source'])}</td><td>{_e(r['actor'])}</td>"
          f"<td>{_e(what)}</td><td>{notes.cite(run_ids[r['event_id']])}</td></tr>")
    if more > 0:
        w(f"<tr><td colspan=\"5\" class=\"muted\">… {more} more key event(s) not listed</td></tr>")
    w("</table><p class=\"muted\">† time zone not stated in the source; shown in IST, except organisation logs, "
      "which are shown in their own local time. "
      "Rows marked “inferred” have a date only; the window is narrowed from the cited evidence.</p>")

    # ---- links
    w("<h2>5. Connections between evidence files</h2>")
    clusters = multi_file
    if clusters:
        w("<table><tr><th>Cluster</th><th>Events</th><th>Files</th><th>Connected by</th></tr>")
        for c in clusters:
            w(f"<tr><td>{_e(c['cluster_id'])}</td><td>{c['event_count']}</td><td>{'<br>'.join(_e(s) for s in c['sources'])}</td>"
              f"<td>{'<br>'.join(_e(b['reason']) for b in c['bridging_entities'])}</td></tr>")
        w("</table>")
    else:
        w("<p class=\"muted\">No identifier (phone, UPI ID, link, e-mail, IP) appears in more than one evidence file.</p>")
    hubs = analysis.get("graph", {}).get("hub_entities", [])
    if hubs:
        w("<p class=\"muted\">Common values not used for linking: " + "; ".join(_e(h["reason"]) for h in hubs) + "</p>")

    # ---- conflicts and gaps
    w("<h2>6. Inconsistencies and gaps</h2>")
    if not tl["conflicts"] and not tl["gaps"] and not tl["unparsed"]:
        w("<p>No conflicting timestamps, unusual gaps or unreadable times were found.</p>")
    LIMIT = 20
    for c in tl["conflicts"][:LIMIT]:
        w(f"<p><span class=\"pill high\">{_e(c['type'])}</span> {_e(c['reason'])} {notes.cite(c['event_ids'])}</p>")
    for g in tl["gaps"][:LIMIT]:
        w(f"<p><span class=\"pill medium\">gap</span> {_e(g['reason'])} "
          f"{notes.cite([g['after_event_id'], g['before_event_id']])}</p>")
    for u in tl["unparsed"][:LIMIT]:
        w(f"<p><span class=\"pill medium\">no time</span> {_e(u['reason'])} {notes.cite(u['event_id'])}</p>")
    extra = sum(max(0, len(tl[k]) - LIMIT) for k in ("conflicts", "gaps", "unparsed"))
    if extra:
        w(f"<p class=\"muted\">… and {extra} more (see the analysis data).</p>")

    # ---- evidence register
    w("<h2>7. Evidence register and integrity</h2><table><tr><th>File</th><th>Size</th><th>SHA-256</th>"
      "<th>Received</th><th>Integrity now</th></tr>")
    for ev in evidence:
        chk = integrity.get(ev["evidence_id"], {})
        status = ("<span class=\"ok\">✔ matches</span>" if chk.get("ok")
                  else "<span class=\"bad\">✘ CHANGED</span>" if chk else "not checked")
        w(f"<tr><td>{_e(ev['original_name'])}</td><td>{ev['size_bytes']:,} B</td><td><code>{_e(ev['sha256'])}</code></td>"
          f"<td>{_e(_ist(ev['received_at']))}<br>by {_e(ev['received_by'])}</td><td>{status}</td></tr>")
    w("</table>")

    # ---- sources
    w("<h2>8. Sources cited</h2>")
    w(notes.render())

    # ---- audit
    w("<h2>9. Audit log</h2><table><tr><th>When</th><th>Who</th><th>Action</th><th>Evidence</th></tr>")
    names = {ev["evidence_id"]: ev["original_name"] for ev in evidence}
    for a in audit:
        w(f"<tr><td>{_e(_ist(a['at']))}</td><td>{_e(a['actor'])}</td><td>{_e(a['action'])}</td>"
          f"<td>{_e(names.get(a['evidence_id'], ''))}</td></tr>")
    w("</table></body></html>")
    return "".join(out)
