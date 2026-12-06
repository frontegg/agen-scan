"""Forensic pages: each finding in its conversation, and each tool call with its target.

These pages are an opt-in output (`scan --forensic`). They hold prompt text and
clear secrets, so they go to their own folder with private file modes. The
default report never links to prompt text.

All text on a page is untrusted. Every value goes through html.escape. The
pages have no script, and a Content-Security-Policy that allows inline style only.
"""
from __future__ import annotations

import os
import re
from collections import Counter, defaultdict
from html import escape
from typing import Iterable

from .analyze import BUILT_IN, RANK, connector_of, file_id, host_of, short_tool, urls_in
from .records import MCP_SERVER, OUTBOUND_ROLES, TOOL_CALL, USER, Record
from .remediation import CATEGORY_TITLES, rule_title
from .rules import LOW, MEDIUM, PERSONAL_DATA, SOURCE_CODE, Scanner

FULL_TEXT = 6000        # a block up to this size is shown in full
HEAD = 1500             # the start of a long block that is always shown
AROUND = 700            # text shown on each side of a match in a long block
MAX_CALL_ROWS = 3000    # rows of one connector or one host on the connectors page
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

CSS = """
:root{--bg:#0d0f12;--card:#16191e;--ink:#eceae4;--mute:#9aa1ac;--line:#2a2f38;--crit:#ff8a80;--high:#ffb074;
--med:#e6c96a;--low:#aab2bf;--acc:#4ed0ff;--mark:#5a3d00;--hit:#12303a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 80px}h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:36px 0 10px}a{color:var(--acc)}.mute{color:var(--mute)}
nav{display:flex;gap:18px;padding:12px 16px;border-bottom:1px solid var(--line);position:sticky;top:0;
background:var(--bg);z-index:2;font-size:14px}
.warn{background:#2a1513;border:1px solid #6b2a25;border-radius:8px;padding:10px 14px;margin:14px 0;font-size:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:16px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.tile b{display:block;font-size:26px;line-height:1.1}.tile span{color:var(--mute);font-size:13px}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0}
table{border-collapse:collapse;width:100%;font-size:13.5px}th,td{text-align:left;padding:7px 10px;
border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mute);font-weight:600;white-space:nowrap}
tr:last-child td{border-bottom:none}.url{word-break:break-all;display:block;max-width:520px}
.sev{font-weight:700;text-transform:uppercase;font-size:11px}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}
code,pre{font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0;padding:0 12px}
details>summary{cursor:pointer;padding:10px 0;font-weight:600}details .wrap{border:none;border-radius:0}
.msg{border:1px solid var(--line);border-radius:10px;margin:10px 0;background:var(--card);scroll-margin-top:60px}
.msg:target{border-color:var(--acc);box-shadow:0 0 0 2px var(--acc);background:var(--hit)}
.msg.hasfinding{border-left:4px solid var(--high)}
.head{display:flex;gap:10px;flex-wrap:wrap;align-items:baseline;padding:8px 12px;border-bottom:1px solid var(--line);
font-size:12.5px;color:var(--mute)}.role{font-weight:700;color:var(--ink);text-transform:uppercase;font-size:11px}
.role.user{color:var(--acc)}.role.tool_call,.role.tool_result{color:var(--med)}
pre{margin:0;padding:10px 12px;white-space:pre-wrap;word-break:break-word;max-height:520px;overflow:auto}
mark{background:var(--mark);color:#ffd27a;border-radius:3px;padding:0 2px;outline:1px solid #a86f00}
.gap{color:var(--mute);font-style:italic}.tag{border:1px solid var(--line);border-radius:999px;padding:1px 8px;
font-size:12px;white-space:nowrap}
"""


def _e(value) -> str:
    return escape(str(value), quote=True)


def _when(stamp: str) -> str:
    return _e(stamp[:19].replace("T", " "))


def _sev(s: str) -> str:
    return f'<span class="sev {_e(s)}">{_e(s)}</span>'


def _table(headers: list[str], rows: list[list[str]]) -> str:
    """`rows` hold HTML that is already escaped."""
    if not rows:
        return '<p class="mute">None found.</p>'
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _page(title: str, body: str, up: str = "") -> str:
    nav = (f'<nav><a href="{up}index.html">Findings</a><a href="{up}connectors.html">Connectors and URLs</a>'
           f'<span class="mute">agen-scan forensic lab. Local files. Prompt text and secrets inside.</span></nav>')
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{_e(CSP)}">'
            f'<meta name="referrer" content="no-referrer">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_e(title)}</title>'
            f"<style>{CSS}</style></head><body>{nav}<main>{body}</main></body></html>")


def _windows(length: int, spans: list) -> list[tuple[int, int]]:
    """The parts of a long text to show: the start, and the text around each match."""
    if length <= FULL_TEXT:
        return [(0, length)]
    wanted = [(0, HEAD)] + [(max(0, a - AROUND), min(length, b + AROUND)) for a, b, _ in spans]
    merged: list[list[int]] = []
    for a, b in sorted(wanted):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return [(a, b) for a, b in merged]


def render_text(text: str, spans: list) -> str:
    """Escaped text with each match in a <mark>. A long text shows only the start and the matches."""
    clean: list = []
    for a, b, rule in spans:                     # drop a match that overlaps the one before it
        if not clean or a >= clean[-1][1]:
            clean.append((a, b, rule))
    out, pos = [], 0
    for start, end in _windows(len(text), clean):
        if start > pos:
            out.append(f'<span class="gap">\n[ {start - pos:,} characters not shown ]\n</span>')
        cursor = start
        for a, b, rule in clean:
            if b <= start or a >= end:
                continue
            a, b = max(a, start), min(b, end)
            out.append(_e(text[cursor:a]))
            out.append(f'<mark title="{_e(rule.title)}">{_e(text[a:b])}</mark>')
            cursor = b
        out.append(_e(text[cursor:end]))
        pos = end
    if pos < len(text):
        out.append(f'<span class="gap">\n[ {len(text) - pos:,} characters not shown ]</span>')
    return "".join(out)


def _file(path: str, content: str) -> tuple[str, bytes]:
    return path, content.encode("utf-8", errors="replace")


def build(records: Iterable[Record], model_findings: list, out_dir: str, counts: dict, classifier=None):
    """Yield the forensic pages as (path, bytes) pairs. Nothing is written but the folders (mode 0700).

    `counts` is filled in as the pages are made; it is complete when the iterator ends.
    `classifier` (the loaded model, if any) gives the threshold of a label and the chunk count of a message."""
    scanner = Scanner(os.urandom(32))
    conv_dir = os.path.join(out_dir, "c")
    os.makedirs(conv_dir, mode=0o700, exist_ok=True)
    os.chmod(out_dir, 0o700)
    groups: dict[tuple, list[Record]] = defaultdict(list)
    for rec in records:
        if rec.role != MCP_SERVER:
            groups[(rec.source, rec.conversation_id)].append(rec)
    labels: dict[tuple, list] = defaultdict(list)
    for f in model_findings:
        if f.detector == "model":
            labels[(f.source, f.conversation_id)].append(f)

    findings: list[dict] = []     # one row for each match, with a link to the record
    calls: list[dict] = []        # one row for each tool call
    pages = 0
    for key, recs in groups.items():
        page_id = file_id(*key)
        link = f"c/{page_id}.html"
        first = recs[0]
        title = first.title or "(no title)"
        blocks, local = [], []
        for i, rec in enumerate(recs):
            spans = scanner.spans(rec.text) if rec.role in OUTBOUND_ROLES else []
            rows = Counter((rule.id, rec.text[a:b]) for a, b, rule in spans)
            by_id = {rule.id: rule for _, _, rule in spans}
            hits = [{"rule_id": rid, "category": by_id[rid].category, "severity": by_id[rid].severity,
                     "mask": scanner.mask(value), "count": n} for (rid, value), n in rows.items()]
            if rec.role in OUTBOUND_ROLES:
                emails = scanner.bulk_emails(rec.text)
                if emails:
                    hits.append({"rule_id": "bulk_email_addresses", "category": PERSONAL_DATA, "severity": MEDIUM,
                                 "mask": f"{emails} distinct email addresses", "count": 1})
            if rec.role == USER and scanner.looks_like_code(rec.text):
                hits.append({"rule_id": "source_code_block", "category": SOURCE_CODE, "severity": LOW,
                             "mask": "", "count": 1})
            for h in hits:
                h.update(user=rec.user, when=rec.timestamp, role=rec.role, tool=rec.tool_name,
                         title=title, link=f"{link}#r{i}", anchor=f"r{i}")
                local.append(h)
            if rec.role == TOOL_CALL and rec.tool_name:
                calls.append({"connector": connector_of(rec), "server": host_of(rec.server_url),
                              "tool": short_tool(rec), "user": rec.user, "when": rec.timestamp,
                              "urls": urls_in(rec.text), "title": title, "link": f"{link}#r{i}"})
            what = " ".join(x for x in (rec.tool_name, rec.inner_tool and f"> {rec.inner_tool}", rec.file_name) if x)
            tags = "".join(f'<span class="tag {_e(h["severity"])}">{_e(rule_title(h["rule_id"]))}</span>'
                           for h in hits)
            blocks.append(
                f'<div class="msg{" hasfinding" if hits else ""}" id="r{i}"><div class="head">'
                f'<span class="role {_e(rec.role)}">{_e(rec.role.replace("_", " "))}</span>'
                f"<span>{_when(rec.timestamp)}</span><code>{_e(what)}</code>{tags}"
                f'<a href="#r{i}">#{i}</a></div><pre>{render_text(rec.text, spans)}</pre></div>')
        findings.extend(local)
        local.sort(key=lambda h: RANK[h["severity"]])
        rows = [[_sev(h["severity"]), _e(rule_title(h["rule_id"])), _e(h["role"].replace("_", " ")),
                 f'<code>{_e(h["tool"])}</code>', _when(h["when"]), f'<code>{_e(h["mask"])}</code>', _e(h["count"]),
                 f'<a href="#{_e(h["anchor"])}">show</a>'] for h in local]
        model = "".join(f'<span class="tag {_e(f.severity)}">local model: {_e(CATEGORY_TITLES.get(f.category, f.category))}'
                        f"</span> " for f in labels.get(key, []))
        top = _top_chunks(labels.get(key, []), recs, classifier)
        body = (f"<h1>{_e(title)}</h1>"
                f'<p class="mute">User <b>{_e(first.user)}</b> · source {_e(first.source)} · '
                f"{_when(recs[0].timestamp)} to {_when(max(r.timestamp for r in recs))} · "
                f"{len(recs)} records · ID <code>{_e(key[1])}</code>"
                + (f" · project {_e(first.project)}" if first.project else "") + f"</p><p>{model}</p>"
                f"{top}<h2>Findings in this conversation</h2>"
                + _table(["Severity", "Detector", "Where", "Tool", "Time", "Mask", "Count", ""], rows)
                + '<h2>Conversation</h2><p class="mute">A match has a yellow mark. A long block shows its start '
                  "and the text around each match. Assistant thinking is not in the export pages.</p>"
                + "".join(blocks))
        pages += 1
        yield _file(os.path.join(conv_dir, f"{page_id}.html"), _page(title, body, up="../"))

    yield _file(os.path.join(out_dir, "index.html"), _index(findings, len(groups), labels, groups))
    yield _file(os.path.join(out_dir, "connectors.html"), _connectors(calls))
    counts.update(pages=pages, findings=len(findings), calls=len(calls))


class _ChunkMark:
    title = "Top-scoring chunk"


_CHUNK_MARK = _ChunkMark()


def _top_chunks(items: list, recs: list, classifier) -> str:
    """Per model label: the score line and the user message that holds the top-scoring chunk.

    `Classifier.chunk_span` gives the span of the chunk from the same tokens as chunks(); it is marked.
    A long message shows the chunk with the usual text around it; without a span, the start of the message."""
    from .report import model_text
    out = ""
    for f in items:
        threshold = classifier.thresholds.get(f.category) if classifier is not None else None
        out += (f'<p><b>{_e(CATEGORY_TITLES.get(f.category, f.category))}</b>: '
                f'{_e(model_text(f.score, threshold))}.</p>')
        if not f.top or not (0 <= f.top[0] < len(recs)):
            continue
        index, chunk = f.top
        text = recs[index].text
        total, spans = "", []
        if classifier is not None:
            try:
                total = f" of {len(classifier.chunks(text)[0])}"
                span = classifier.chunk_span(text, chunk)
                if span is not None:
                    spans = [(span[0], min(span[1], span[0] + FULL_TEXT), _CHUNK_MARK)]
            except MemoryError:  # as Scorer.add: never caught
                raise
            except Exception:  # a text that cannot be tokenized: no count, the start of the message
                total, spans = "", []
        out += (f'<div class="msg"><div class="head"><span class="role user">user</span>'
                f'<span>Top-scoring chunk: chunk {chunk + 1}{total} of record '
                f'<a href="#r{index}">#{index}</a></span></div><pre>{render_text(text, spans)}</pre></div>')
    return f"<h2>Local model labels</h2>{out}" if out else ""


def _finding_rows(items: list[dict], show_rule: bool) -> list[list[str]]:
    items = sorted(items, key=lambda h: (RANK[h["severity"]], h["when"]), reverse=False)
    return [[_sev(h["severity"])] + ([_e(rule_title(h["rule_id"]))] if show_rule else [_e(h["user"])])
            + [_when(h["when"]), _e(h["role"].replace("_", " ")), f'<code>{_e(h["tool"])}</code>',
               f'<code>{_e(h["mask"])}</code>', _e(h["count"]),
               f'<a href="{_e(h["link"])}">{_e(h["title"][:70])}</a>'] for h in items]


def _index(findings: list[dict], conversations: int, labels: dict, groups: dict) -> str:
    by_rule: dict = defaultdict(list)
    by_user: dict = defaultdict(list)
    for h in findings:
        by_rule[h["rule_id"]].append(h)
        by_user[h["user"]].append(h)
    sev = Counter(h["severity"] for h in findings)
    tiles = [(len(findings), "matches"), (sev["critical"], "critical"), (sev["high"], "high"),
             (len(by_user), "users with a match"), (len({h["link"].split("#")[0] for h in findings}),
                                                     "conversations with a match"), (conversations, "conversations")]
    grid = "".join(f'<div class="tile"><b>{_e(f"{n:,}")}</b><span>{_e(label)}</span></div>' for n, label in tiles)
    rules = ""
    for rid, items in sorted(by_rule.items(), key=lambda kv: (min(RANK[h["severity"]] for h in kv[1]), -len(kv[1]))):
        users = len({h["user"] for h in items})
        rules += (f"<details><summary>{_sev(items[0]['severity'])} {_e(rule_title(rid))} · {len(items):,} matches · "
                  f"{users} users</summary>"
                  + _table(["Severity", "User", "Time", "Where", "Tool", "Mask", "Count", "Conversation"],
                           _finding_rows(items, False)) + "</details>")
    users = ""
    order = sorted(by_user.items(), key=lambda kv: (-sum(h["severity"] == "critical" for h in kv[1]),
                                                    -sum(h["severity"] == "high" for h in kv[1]), -len(kv[1])))
    for user, items in order:
        c = Counter(h["severity"] for h in items)
        users += (f"<details><summary>{_e(user)} · {c['critical']} critical · {c['high']} high · "
                  f"{len(items):,} matches</summary>"
                  + _table(["Severity", "Detector", "Time", "Where", "Tool", "Mask", "Count", "Conversation"],
                           _finding_rows(items, True)) + "</details>")
    model_rows = []
    for key, items in labels.items():
        recs = groups.get(key)
        if recs:
            model_rows.append([_e(recs[0].user), ", ".join(_e(CATEGORY_TITLES.get(f.category, f.category)) for f in items),
                               f'<a href="c/{_e(file_id(*key))}.html">{_e((recs[0].title or "(no title)")[:80])}</a>'])
    model = ("<h2>Local model labels</h2><p class=\"mute\">Labels from the local model. Treat each one as a lead "
             "to review.</p>" + _table(["User", "Labels", "Conversation"], model_rows)) if model_rows else ""
    body = ("<h1>Forensic lab</h1>"
            '<div class="warn"><b>These pages hold prompt text and clear secrets.</b> Keep the folder on this '
            "machine. Do not share it. The report beside it (report.html) is the file to share.</div>"
            f'<div class="grid">{grid}</div>'
            '<p class="mute">Each row opens the conversation at the record that holds the match. Open a group to see '
            "its rows.</p>"
            f"<h2>By detector</h2>{rules or '<p class=mute>None found.</p>'}"
            f"<h2>By user</h2>{users or '<p class=mute>None found.</p>'}{model}")
    return _page("Forensic lab: findings", body)


def _call_rows(items: list[dict], first_col: str) -> str:
    items = sorted(items, key=lambda c: c["when"], reverse=True)
    rows = [[_when(c["when"]), _e(c["user"]), _e(c[first_col]), f'<code>{_e(c["tool"])}</code>',
             "<br>".join(_e(u) for u in c["urls"][:5]) + (f"<br>and {len(c['urls']) - 5} more" if len(c["urls"]) > 5 else ""),
             f'<a href="{_e(c["link"])}">{_e(c["title"][:60])}</a>'] for c in items[:MAX_CALL_ROWS]]
    for r in rows:
        r[4] = f'<span class="url">{r[4]}</span>'
    more = (f'<p class="mute">{len(items) - MAX_CALL_ROWS:,} older calls are not shown.</p>'
            if len(items) > MAX_CALL_ROWS else "")
    head = "Connector" if first_col == "connector" else "Server"
    return _table(["Time", "User", head, "Tool", "URLs in the call", "Conversation"], rows) + more


def _span(items: list[dict]) -> str:
    stamps = [c["when"] for c in items if c["when"]]
    return f"{_when(min(stamps))[:10]} to {_when(max(stamps))[:10]}" if stamps else ""


def _connectors(calls: list[dict]) -> str:
    by_conn: dict = defaultdict(list)
    by_host: dict = defaultdict(list)
    for c in calls:
        by_conn[c["connector"]].append(c)
        for host in {host_of(u) for u in c["urls"]} - {""}:
            by_host[host].append(c)
    summary = [[f'<a href="#k{n}">{_e(name)}</a>', f'<code>{_e(next((c["server"] for c in items if c["server"]), ""))}</code>',
                _e(f"{len(items):,}"), _e(len({c["user"] for c in items})), _e(_span(items))]
               for n, (name, items) in enumerate(sorted(by_conn.items(), key=lambda kv: -len(kv[1])))]
    conn = ""
    for n, (name, items) in enumerate(sorted(by_conn.items(), key=lambda kv: -len(kv[1]))):
        users = Counter(c["user"] for c in items)
        who = ", ".join(f"{_e(u)} ({k})" for u, k in users.most_common(8))
        conn += (f'<details id="k{n}"><summary>{_e(name)} · {len(items):,} calls · {len(users)} users · '
                 f"{_e(_span(items))}</summary><p class=\"mute\">Users: {who}</p>"
                 + _call_rows(items, "server") + "</details>")
    hosts = ""
    for host, items in sorted(by_host.items(), key=lambda kv: -len(kv[1])):
        users = {c["user"] for c in items}
        hosts += (f"<details><summary><code>{_e(host)}</code> · {len(items):,} calls · {len(users)} users · "
                  f"{_e(_span(items))}</summary>" + _call_rows(items, "connector") + "</details>")
    body = ("<h1>Connectors and URLs</h1>"
            '<div class="warn"><b>These pages hold prompt text and clear secrets.</b> Keep the folder on this '
            "machine.</div>"
            f'<p class="mute">{len(calls):,} tool calls. A connector is the integration that owns the tool. '
            f'"{_e(BUILT_IN)}" (and the same for ChatGPT and Codex) are the tools of the product, for example web '
            "search and file tools.</p>"
            "<h2>Connectors</h2>" + _table(["Connector", "Server", "Calls", "Users", "Period"], summary)
            + "<h2>Calls of each connector</h2><p class=\"mute\">Who called which tool, when, and with which URL. "
              "Newest first.</p>" + conn
            + "<h2>Internet hosts in the tool calls</h2><p class=\"mute\">Each host from a URL that the assistant "
              "put in a tool call. Open a host to see the full URLs, the user and the time.</p>"
            + (hosts or '<p class="mute">None found.</p>'))
    return _page("Forensic lab: connectors and URLs", body)
