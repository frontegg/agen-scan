"""Write the assessment: findings.json, report.md and one self-contained report.html.

The report holds counts, IDs, masks, keyed hashes, connector names and host names.
It never holds prompt text.
Every value goes through html.escape before it enters the HTML.
"""
from __future__ import annotations

import datetime
import itertools
import json
import os
import shlex
import sys
import tempfile
from dataclasses import asdict
from html import escape

from . import classifier as model_lib
from .analyze import Result, file_id, risk_score, summarize
from .branding import SITE
from .remediation import CATEGORY_TITLES, build_plan, rule_title


# "Paper terminal": scanner output typeset on paper. Light by default, dark only when the system asks for it,
# light again in print. Every colour is a :root token. System fonts only: the page makes no request.
CSS = """
:root{
--desk:#ebe8e0;--paper:#f8f6f1;--ink:#1b1a17;--ink2:#46433c;--rule:#cfcabd;--rule2:#e2ded3;
--accent:#1d4f91;--focus:#1d4f91;--mark:#efe9da;--shadow:rgba(0,0,0,.25);
--crit:#a1161b;--high:#8a4500;--med:#6a5600;--low:#1d4f91;--info:#1d4f91;--warn:#8a4500;--done:#256b3a;
--mono:ui-monospace,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
@media screen and (prefers-color-scheme: dark){:root{
--desk:#101113;--paper:#17181b;--ink:#e7e4dc;--ink2:#bdb8ad;--rule:#3d3f44;--rule2:#2a2c30;
--accent:#9cc2ff;--focus:#9cc2ff;--mark:#22242a;
--crit:#ff9b95;--high:#f2b46b;--med:#dccb6e;--low:#9cc2ff;--info:#9cc2ff;--warn:#f2b46b;--done:#8fd6a5}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--desk);color:var(--ink);font:15px/1.65 var(--mono);font-variant-ligatures:none}
a{color:var(--accent);text-underline-offset:3px}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:2px}
.skip{position:absolute;left:-999px;top:0;background:var(--paper);color:var(--ink);padding:6px 10px;border:2px solid var(--focus)}
.skip:focus{left:8px;top:8px}
.sheet{max-width:1040px;margin:32px auto;background:var(--paper);border:1px solid var(--rule);
box-shadow:0 1px 0 var(--rule2),0 8px 24px -16px var(--shadow)}
.pad{padding:0 40px}
header{border-bottom:1px solid var(--rule)}
.meta{display:flex;justify-content:space-between;flex-wrap:wrap;gap:4px 16px;padding:18px 0 10px;font-size:13px;color:var(--ink2)}
.meta strong{color:var(--ink)}
.cmd{margin:0 0 18px;padding:12px 14px;background:var(--mark);border-left:3px solid var(--ink);font:inherit;font-size:14px;
white-space:pre-wrap;word-break:break-word}
.cmdnote{margin:-12px 0 18px;font-size:13px;color:var(--ink2)}
.ps{color:var(--ink2);user-select:none}
.flag{color:var(--accent)}
nav{border-top:1px dashed var(--rule)}
nav ul{list-style:none;margin:0;padding:10px 0 12px;display:flex;flex-wrap:wrap;gap:2px 18px;font-size:13px}
nav a{color:var(--ink2);text-decoration:none;padding:2px 0}
nav a:hover{color:var(--ink);text-decoration:underline}
main{padding-top:24px;padding-bottom:40px}
h1,h2,h3{margin:0;font-weight:700}
h1{font-size:19px;line-height:1.45;margin:18px 0 14px}
h2{font-size:15px;margin:44px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--rule);letter-spacing:.01em;scroll-margin-top:12px}
h2::before{content:"## ";content:"## " / "";color:var(--ink2);font-weight:400}
h3{font-size:15px;margin:26px 0 8px}
p{margin:6px 0}
.note{color:var(--ink);font-family:var(--sans);font-size:14px}
.log{list-style:none;margin:0;padding:0;font-size:14px}
.log li{padding-left:8ch;text-indent:-8ch}
.k-info{color:var(--info);font-weight:700}.k-warn{color:var(--warn);font-weight:700}.k-done{color:var(--done);font-weight:700}
.tag{font-weight:700;white-space:nowrap}
.c{color:var(--crit)}.h{color:var(--high)}.m{color:var(--med)}.l{color:var(--low)}
.counts{display:grid;grid-template-columns:repeat(4,1fr);margin:14px 0;border-top:1px solid var(--rule);border-bottom:1px solid var(--rule)}
.counts div{padding:10px 0 10px 14px;border-left:1px dashed var(--rule)}
.counts div:first-child{border-left:0;padding-left:0}
.counts .v{display:block;font-size:24px;font-weight:700;font-variant-numeric:tabular-nums;color:var(--ink)}
.score{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px 28px;margin:8px 0 4px}
.big{font-size:40px;font-weight:700;line-height:1.1}
.big small{font-size:17px;font-weight:400;color:var(--ink2)}
.meter{margin:2px 0;font-size:14px;color:var(--ink2);white-space:nowrap;overflow:hidden}
.meter b{color:var(--crit);font-weight:400}
.tw{overflow-x:auto;margin:14px 0;border-top:2px solid var(--ink);border-bottom:2px solid var(--ink)}
table{border-collapse:collapse;width:100%;font-size:14px}
caption{caption-side:top;text-align:left;padding:8px 0 6px;font-size:13px;color:var(--ink2)}
th,td{padding:7px 14px 7px 0;text-align:left;vertical-align:top}
th:last-child,td:last-child{padding-right:0}
thead th{font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--ink2);
border-bottom:1px solid var(--ink);white-space:nowrap}
tbody tr+tr>*{border-top:1px solid var(--rule2)}
tbody th{font-weight:400}
.n{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.nw{white-space:nowrap}
code{font:inherit;word-break:break-all}
.act{list-style:none;margin:0;padding:0}
.act>li{margin:0;padding:14px 0;border-top:1px dashed var(--rule)}
.act>li:first-child{border-top:0}
.act h3{display:flex;flex-wrap:wrap;gap:0 1ch;line-height:1.5;margin:0}
.no{color:var(--ink2)}
dl.kv{margin:6px 0 0;display:grid;grid-template-columns:12ch 1fr;gap:2px 1ch}
dl.kv dt{color:var(--ink2)}
dl.kv dt::before{content:"└ ";content:"└ " / "";color:var(--ink2)}
dl.kv dd{margin:0}
dl.kv dd.fix{font-weight:700}
details{border-top:1px dashed var(--rule);padding:4px 0}
details:last-of-type{border-bottom:1px dashed var(--rule)}
details>summary{cursor:pointer;padding:6px 0;font-size:14px}
details[open]>summary{font-weight:700}
ul.limits{margin:6px 0;padding-left:3ch}
.tile{display:block;color:inherit;text-decoration:none}
.tile:hover .v{text-decoration:underline}
details.dd{border-top:1px dashed var(--rule);padding:4px 0 8px}
details.dd>summary{font-weight:700}
h4{font-size:14px;margin:16px 0 6px}
.up{margin:4px 0 0;font-size:13px}
footer{border-top:1px solid var(--rule);padding-top:14px;padding-bottom:22px;font-size:13px;color:var(--ink2)}
footer p{margin:3px 0}
@media (max-width:640px){
body{font-size:14px}
.sheet{margin:0;border:0;box-shadow:none}
.pad{padding:0 16px}
.counts{grid-template-columns:repeat(2,1fr)}
.counts div:nth-child(3){border-left:0;padding-left:0}
.counts div:nth-child(n+3){border-top:1px dashed var(--rule)}
dl.kv{grid-template-columns:1fr}
dl.kv dd{padding-left:2ch;margin-bottom:4px}
.big{font-size:34px}}
@media print{
:root{--desk:#fff;--paper:#fff;--ink:#000;--ink2:#333;--rule:#999;--rule2:#ccc;--mark:#f2f2f2;
--accent:#0b3d7a;--crit:#a1161b;--high:#7a3d00;--med:#5c4a00;--low:#0b3d7a;--info:#0b3d7a;--warn:#7a3d00;--done:#1d5a30}
body{font-size:11pt;background:var(--paper)}
.sheet{margin:0;border:0;box-shadow:none;max-width:none}
.pad{padding:0}
nav,.skip{display:none}
.tw{overflow:visible}
.tw,.act>li,.counts,.score-block{break-inside:avoid}
h2,h3{break-after:avoid}
a[href^="http"]::after{content:" (" attr(href) ")"}}
"""

LEVEL_CLASS = {"critical": "c", "high": "h", "medium": "m", "low": "l"}
NUM = ' class="n"'




def _e(value) -> str:
    return escape(str(value), quote=True)



NOT_SCANNED = {
    "not_installed": "Not scanned. Install agenscan[model] for the local model.",
    "off": "Not scanned. The local model was off (--model off).",
    "no_model_in_release": "Not scanned. This release has no local model.",
}
NOT_COVERED = "Not covered in this version (the local model did not pass the quality check)."
DISABLED = "Not checked in this version (turned off after release)."
PARTIAL_MODEL = {"not_scanned": "not scanned", "not_covered": "not covered", "disabled": "not checked"}


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}" + ("" if n == 1 else "s")


RULE_NAMES = {
    "personal_data": "SSN, Israeli ID, email lists",
    "financial_data": "payment card number, IBAN",
    "source_code": "code blocks",
}
MODEL_MEDIUM = ('Local model findings are medium, so they do not feed the "Sensitive data" or '
                '"Spread across users" drivers.')
UNCHECKED = ("not_scanned", "not_covered", "disabled")
SCOPE_LINE = "Score from rules and connectors. Local model findings are listed, not scored."


def _unchecked(doc: dict) -> int:
    """Rows that no detector checked: the model's value is not_scanned, not_covered or disabled."""
    return sum(1 for v in doc["summary"]["by_category"].values() if v["state"] in UNCHECKED)


def _scope_line(doc: dict) -> str:
    n = _unchecked(doc)
    total = len(doc["summary"]["by_category"])
    return SCOPE_LINE + (f" {n} of {total} categories not checked." if n else "")


def _errors_note(model: dict) -> str:
    n = model["errors"]
    return f" ({n:,} message{'' if n == 1 else 's'} could not be scored)" if n else ""


def _state_copy(row: dict, model: dict, category: str = "") -> str:
    """The sentence for a category row (design §4.8). It never says plain "None found" for a row that the model
    checked with errors, and never for a row that no detector checked."""
    state, detectors = row["state"], row["detectors"]
    checked = detectors.get("model") in ("found", "none_found")
    errors = _errors_note(model) if checked else ""
    if state == "found":
        which = [name for key, name in (("rule", "rules"), ("model", "local model")) if detectors.get(key) == "found"]
        text = f"{_plural(row['conversations'], 'conversation')} ({'both' if len(which) == 2 else which[0]})"
        if detectors.get("model") in PARTIAL_MODEL:  # a model label that did not scan
            text += f". Local model: {PARTIAL_MODEL[detectors['model']]}."
        return text + errors
    if state == "none_found":
        if not checked:
            return "None found."
        gate = model["labels"].get(category) or {}
        text = "None found in user messages."
        if gate.get("recall") is not None and gate.get("n_pos") is not None:
            text += (f" The local model finds about {round(gate['recall'] * 10)} in 10 such conversations "
                     f"(checked on {gate['n_pos']:,}).")
        return text + errors
    if state == "partial":
        rules = RULE_NAMES.get(category)
        return (f"None found by the rules{f' ({rules})' if rules else ''}. "
                f"Local model: {PARTIAL_MODEL[detectors['model']]}.")
    if state == "not_covered":
        return NOT_COVERED
    if state == "disabled":
        return DISABLED
    return NOT_SCANNED.get(row["reason"], NOT_SCANNED["off"])


def _coverage_model(model: dict) -> str:
    """The coverage line of the local model (design §4.8), or the not-scanned sentence."""
    if not model["enabled"]:
        return NOT_SCANNED.get(model["reason"], NOT_SCANNED["off"])
    head = f"Local model {model_lib.MODEL_NAME}, agenscan-model {model['agenscan_model']} ({model['gate_set']} check): "
    tail = "The local model does not read files, project documents or tool results."
    if model["skipped"]:  # loaded, but no category is covered: scoring was skipped
        return (f"{head}{_plural(model['user_records'], 'user message')} not scored, because no category is "
                f"covered in this version. {tail}")
    return (f"{head}{_plural(model['user_records'], 'user message')}: "
            f"{model['scored']:,} scored, {model['empty']:,} with no readable text, "
            f"{_plural(model['errors'], 'error')}; {model['cut']:,} cut (over {model_lib.MAX_CHUNKS} chunks or "
            f"{model_lib.MAX_CHARS:,} characters). {tail}")


def model_finding_text(finding: dict, model: dict) -> str:
    """How a model finding reads (design §4.8): the score, the threshold, and that it has no evidence."""
    label = (model.get("labels") or {}).get(finding["category"]) or {}
    return model_text(finding.get("score"), label.get("threshold"))


def model_text(score, threshold) -> str:
    text = "local model label"
    if score is not None:
        text += f", score {score:.2f}"
    if threshold is not None:
        text += f" (threshold {round(threshold, 2):g}; a score, not a probability)"
    else:
        text += " (a score, not a probability)"
    return text + ", no evidence or mask"



def build(result: Result, read_stats: dict, inputs: list[str], max_findings: int = 10000, max_hosts: int = 200,
          forensic: bool = False, options: dict | None = None) -> dict:
    summary = summarize(result)
    plan = build_plan(summary, bool(result.mcp_servers))
    from . import __version__  # read at run time
    model = result.model
    coverage = {
        "rules": f"{result.records} of {result.records} records that the readers returned (100%)",
        "model": _coverage_model(model),
    }
    return {
        "schema_version": 2, "tool": "agen-scan", "version": __version__,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "inputs": inputs,
        "totals": {"records": result.records, "conversations": result.conversations, "users": result.users,
                   "findings": len(result.findings), "by_source": dict(result.by_source),
                   "truncated_records": result.truncated_records},
        "risk": risk_score(summary, result), "placeholders_ignored": result.placeholders,
        "coverage": coverage, "model": model, "read_stats": read_stats, "summary": summary, "plan": plan,
        "mcp_servers": result.mcp_servers, "tools": dict(result.tools.most_common(50)),
        "connectors": result.connectors, "hosts": dict(list(result.hosts.items())[:max_hosts]),
        "hosts_omitted": max(0, len(result.hosts) - max_hosts), "forensic": forensic,
        # The scan options that change the result, for the command line in the report (no paths).
        "scan_options": _scan_options(options or {}),
        # `top` is for the forensic page only: findings.json does not hold it.
        "findings": [{k: v for k, v in asdict(f).items() if k != "top"} for f in result.findings],
        "html_findings_omitted": max(0, len(result.findings) - max_findings),
    }


def _num(n) -> str:
    return _e(f"{n:,}") if isinstance(n, int) else _e(n)


def _who(names: list) -> str:
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    return f"{len(names)}: {_e(', '.join(names[:5]))}{_e(more)}"


def _tag(severity) -> str:
    """A severity as a bracketed text tag. The colour only repeats what the text says."""
    if not severity:
        return "—"
    return f'<span class="tag {LEVEL_CLASS.get(severity, "")}">[{_e(str(severity).upper())}]</span>'


# The scan flag of each input label (`label: name` in doc["inputs"]), and the words for the run log.
INPUT_FLAGS = {"claude_export": "--claude-export", "chatgpt_export": "--chatgpt-export",
               "claude_api": "--claude-api-dump", "device_bundles": "--device-bundles"}
INPUT_KINDS = {"claude_export": "Claude organization data export", "chatgpt_export": "ChatGPT data export",
               "claude_api": "Claude Compliance API dump", "device_bundles": "device bundles from the collector script"}


def _split_input(name: str) -> tuple[str, str]:
    label, sep, rest = str(name).partition(": ")
    return (label, rest) if sep and label in INPUT_FLAGS else ("", str(name))


SCAN_OPTIONS = ("model_off", "model_on", "isolate", "model_dir", "pseudonymize_users", "fetch_claude", "no_sessions")
FETCH_LIMITS = ("since_days", "max_chats")  # whole numbers or None


def _scan_options(options: dict) -> dict:
    out = {k: bool(options.get(k)) for k in SCAN_OPTIONS}
    for k in FETCH_LIMITS:
        v = options.get(k)
        out[k] = v if isinstance(v, int) and not isinstance(v, bool) else None
    fetched = options.get("fetched_input")
    out["fetched_input"] = fetched if isinstance(fetched, str) else None
    return out


def _command(doc: dict) -> tuple[str, str]:
    """The scan command, as (HTML, plain text), with every option that changes the result. Each input shows as
    the report already names it: the file or folder name only, never a full local path. With
    --pseudonymize-users an input has no name, only a label: it shows as `<input N>`, and the --model-dir
    folder as `<dir>`. The --out path does not change the result and is not shown."""
    opts = doc.get("scan_options") or {}
    parts = [("", "agen-scan"), ("", "scan")]
    for name in doc.get("inputs") or []:
        label, value = _split_input(name)
        if label:
            # Only the folder this run fetched was --fetch-claude; another dump stays --claude-api-dump.
            flag = "--fetch-claude" if name == opts.get("fetched_input") else INPUT_FLAGS[label]
            if opts.get("pseudonymize_users"):
                parts += [("flag", flag), ("", f"<{value}>")]
            elif value.startswith("-"):  # `--flag -x` would read -x as an option: one argument, --flag=-x
                parts.append(("flag", f"{flag}={shlex.quote(value)}"))
            else:
                parts += [("flag", flag), ("", shlex.quote(value))]
    if opts.get("fetch_claude"):  # the fetch filters change which chats are in the scan
        for key, flag in (("since_days", "--since-days"), ("max_chats", "--max-chats")):
            if isinstance(opts.get(key), int):
                parts += [("flag", flag), ("", str(opts[key]))]
        if opts.get("no_sessions"):
            parts.append(("flag", "--no-sessions"))
    if opts.get("model_off") or opts.get("model_on"):  # on is the default: shown only when it was typed
        parts += [("flag", "--model"), ("", "off" if opts.get("model_off") else "on")]
    if opts.get("model_dir"):
        parts += [("flag", "--model-dir"), ("", "<dir>")]
    if opts.get("pseudonymize_users"):
        parts.append(("flag", "--pseudonymize-users"))
    if opts.get("isolate"):
        parts.append(("flag", "--isolate"))
    if doc.get("forensic"):
        parts.append(("flag", "--forensic"))
    text = " ".join(p for _, p in parts)
    html = " ".join(f'<span class="flag">{_e(p)}</span>' if kind else _e(p) for kind, p in parts)
    return html, text


# What prevents each finding type from happening again: a type of control, never a product name.
PREVENT = {
    "secrets": "Secret detection in the browser and on devices, before the prompt leaves.",
    "users": "A DLP control in the browser.",
    "personal": "A DLP control in the browser that masks personal data in prompts.",
    "financial": "A DLP control in the browser that blocks card numbers and bank identifiers.",
    "connectors": "One gateway for connectors, with a user identity, a policy and a record for each call.",
    "hosts": "A policy on the internet hosts and models that assistants call.",
}
ROWS = 1000  # rows of one drill-down table; findings.json holds all
VIEW_TITLES = {"findings": "Findings", "users": "Users", "connectors": "Connectors and internet hosts"}


def _actions(doc: dict) -> list[dict]:
    """The first things to do, from the data. Each one names the fix now and the type of control that prevents it."""
    s = doc["summary"]
    rules = s["by_rule"]
    out = []

    def add(severity, what, why, now, prevent, view):
        out.append({"severity": severity, "what": what, "why": why, "now": now, "prevent": PREVENT[prevent],
                    "view": view})

    secrets = [(k, v) for k, v in rules.items() if v["category"] == "credentials" and v["severity"] == "critical"]
    if secrets:
        n = sum(v["distinct_values"] for _, v in secrets)
        kinds = ", ".join(rule_title(k) for k, _ in sorted(secrets, key=lambda kv: -kv[1]["distinct_values"])[:3])
        add("critical", f"Rotate {n} exposed secrets", f"Most frequent: {kinds}. Treat each one as compromised.",
            "Rotate each secret. Delete the conversations that hold them.", "secrets", "findings")
    crit_users = sum(1 for u in s["by_user"].values() if u["critical"])
    if crit_users:
        add("critical", f"Talk to the {crit_users} users with a critical finding",
            "The same people will paste the next secret unless a control stops it.",
            "Tell each user what was found. Give them a secrets manager path.", "users", "users")
    for cat, verb, why, now, prevent in (
            ("personal_data", "Stop personal data in prompts: {n} findings",
             "National IDs and bulk contact lists reached an assistant.",
             "Review the findings with the privacy officer.", "personal"),
            ("financial_data", "Stop payment and bank data in prompts: {n} findings",
             "Card numbers and bank identifiers reached an assistant.",
             "Check each finding with the data owner. Report it if your policy requires.", "financial")):
        c = s["by_category"].get(cat)
        if c and c["worst"] in ("critical", "high"):
            add("high", verb.format(n=c["findings"]), why, now, prevent, "findings")
    third = [k for k, v in doc.get("connectors", {}).items() if v.get("external")]
    if third:
        users = {u for k in third for u in doc["connectors"][k]["users"]}
        add("high", f"Put the {len(third)} connectors behind one gateway",
            f"{len(users)} users gave an assistant access to other systems. No one approved each connector.",
            "Approve or remove each connector. Give each one an owner.", "connectors", "connectors")
    hosts = len(doc.get("hosts", {})) + doc.get("hosts_omitted", 0)
    if hosts:
        add("medium", f"Set a policy for the {hosts} internet hosts that assistants call",
            "Assistants fetch pages and call services on the internet for your users.",
            "Review the host list. Decide which hosts an assistant may call.", "hosts", "connectors")
    return out[:6]


def to_html(doc: dict) -> str:
    t, s, risk = doc["totals"], doc["summary"], doc["risk"]
    lab = bool(doc.get("forensic"))
    sev = s["by_severity"]
    ids = itertools.count(1)
    nav = [("score", "Risk score"), ("actions", "Do this first"), ("categories", "Risk by category"),
           ("months", "Findings by month"), ("key-findings", "Key findings"), ("top-users", "Users with most risk"),
           ("top-connectors", "Most used connectors"), ("findings", "Findings"), ("users", "Users"),
           ("conversations", "Conversations"), ("connectors", "Connectors and internet hosts"),
           ("plan", "Remediation plan"), ("coverage", "Coverage and method")]

    def table(caption: str, headers: list[str], rows: list[list[str]], num=(), head_col: bool = True) -> str:
        """One table construction: a scrollable region with a caption. `rows` hold HTML that is already
        escaped. Columns in `num` are numbers (right-aligned, no wrap). The first cell is the row header."""
        if not rows:
            return "<p>None found.</p>"
        cap = f"cap-{next(ids)}"
        head = "".join(f'<th scope="col"{NUM if i in num else ""}>{_e(h)}</th>' for i, h in enumerate(headers))
        body = ""
        for r in rows:
            cells = ""
            for i, c in enumerate(r):
                cls = NUM if i in num else ""
                cells += f'<th scope="row"{cls}>{c}</th>' if i == 0 and head_col else f"<td{cls}>{c}</td>"
            body += f"<tr>{cells}</tr>"
        return (f'<div class="tw" role="region" tabindex="0" aria-labelledby="{cap}"><table>'
                f'<caption id="{cap}">{_e(caption)}</caption><thead><tr>{head}</tr></thead>'
                f"<tbody>{body}</tbody></table></div>")

    def log(kind: str, text: str) -> str:
        return f'<li><span class="k-{kind}">[{kind}]</span> {text}</li>'

    # Drill-down anchors. Ids are numbers or fixed keys, never user text, so every link is a safe fragment.
    shown = len(doc["findings"]) - doc["html_findings_omitted"]  # the HTML shows the first ones; the JSON holds all
    shown_findings = doc["findings"][:shown]
    user_ids = {k: f"u-{i}" for i, k in enumerate(s["by_user"], 1)}
    conv_ids: dict = {}
    for f in shown_findings:
        conv_ids.setdefault((f["source"], f["conversation_id"]), f"cv-{len(conv_ids) + 1}")
    conn_ids = {k: f"conn-{i}" for i, k in enumerate(doc.get("connectors", {}), 1)}

    def a(anchor: str, html: str) -> str:
        return f'<a href="#{anchor}">{html}</a>' if anchor else html

    def user_link(name: str) -> str:
        return a(user_ids.get(name, ""), f'<span class="nw">{_e(name)}</span>')

    def rule_link(rule_id: str) -> str:
        return a(f"rule-{_e(rule_id)}", _e(rule_title(rule_id)))

    def conv_link(f: dict) -> str:
        return a(conv_ids.get((f["source"], f["conversation_id"]), ""), f'<code>{_e(f["conversation_id"][:13])}</code>')

    def back(anchor: str) -> str:
        return f'<p class="up"><a href="#{anchor}">&uarr; {_e(dict(nav)[anchor])}</a></p>'

    # Run log
    cmd_html, cmd_text = _command(doc)
    third = [k for k, v in doc.get("connectors", {}).items() if v.get("external")]
    hosts_total = len(doc.get("hosts", {})) + doc.get("hosts_omitted", 0)
    run = []
    for name in doc.get("inputs") or []:
        label, value = _split_input(name)
        run.append(log("info", f"input: {_e(INPUT_KINDS[label])} ({_e(value)})" if label else f"input: {_e(name)}"))
    if not doc.get("inputs"):
        run.append(log("info", "input: none"))
    run.append(log("info", "ran on this machine · sent no data to the vendor or to any model provider"))
    run.append(log("info", f"scope: {_num(t['users'])} users · {_num(t['conversations'])} conversations · "
                           f"{_num(t['records'])} records scanned"))
    unrecognized = sum(sum(st["unrecognized"].values()) for st in doc["read_stats"].values())
    if unrecognized:
        run.append(log("warn", f"{_e(unrecognized)} items had a shape that the reader does not know. "
                               'They were not scanned. See <a href="#coverage">Coverage and method</a>.'))
    run.append(log("done", f"{_num(t['findings'])} findings: {_num(sev['critical'])} critical · "
                           f"{_num(sev['high'])} high · {_num(sev['medium'])} medium · {_num(sev['low'])} low"))
    lab_note = ('<p class="note"><b>Forensic lab.</b> Each finding opens in its conversation: '
                '<a href="forensic/index.html">forensic/index.html</a>. Tool calls with user, time and URL: '
                '<a href="forensic/connectors.html">forensic/connectors.html</a>. Those pages hold prompt text '
                "and secrets. Keep them on this machine.</p>") if lab else ""

    # Summary
    shown_sev = {f["severity"] for f in shown_findings}
    counts = "".join(f'<div><a class="tile" href="#sev-{name}">{_tag(name)}<span class="v">{_num(sev[name])}</span></a></div>'
                     if name in shown_sev else f'<div>{_tag(name)}<span class="v">{_num(sev[name])}</span></div>'
                     for name in ("critical", "high", "medium", "low"))
    critical_secrets = sum(v["distinct_values"] for v in s["by_rule"].values()
                           if v["category"] == "credentials" and v["severity"] == "critical")
    totals = table("Totals", ["Item", "Count"], [
        [a("findings", "Findings, all severities"), _num(t["findings"])],
        [a("secrets-critical", "Critical secrets to rotate") if critical_secrets else "Critical secrets to rotate",
         _num(critical_secrets)],
        [a("users", "Users at risk"), f'{_num(s["users_at_risk"])} of {_num(t["users"])}'],
        [a("connectors", "Connectors"), _num(len(third))],
        [a("hosts", "Internet hosts called"), _num(hosts_total)]], num={1})

    # Risk score: the only place that shows the score.
    level = risk["level"]
    filled = round(40 * risk["score"] / 100)
    meter = f'[<b>{"#" * filled}</b>{"." * (40 - filled)}]'
    driver_view = {"Exposed secrets": "secrets", "Sensitive data": "findings", "Spread across users": "users",
                   "Connector surface": "connectors"}
    score_rows = [[a(driver_view.get(d["name"], ""), _e(d["name"])), f'{_e(d["points"])}/{_e(d["max"])}',
                   _e(d["detail"])] for d in risk["drivers"]]

    # Do this first
    actions = "".join(
        f'<li><h3><span class="no">{i}.</span>{_tag(a["severity"])}<span>{_e(a["what"])}</span></h3>'
        f'<dl class="kv"><dt>why</dt><dd>{_e(a["why"])}</dd>'
        f'<dt>fix now</dt><dd class="fix">{_e(a["now"])}</dd>'
        f'<dt>prevent</dt><dd>{_e(a["prevent"])}</dd>'
        f'<dt>see</dt><dd><a href="#{_e(a["view"])}">{_e(VIEW_TITLES[a["view"]])}</a></dd></dl></li>'
        for i, a in enumerate(_actions(doc), 1))
    actions = f'<ol class="act">{actions}</ol>' if actions else "<p>No action found.</p>"

    # Risk by category: the state sentence of each row shows once.
    cat_rows = []
    shown_cats = {f["category"] for f in shown_findings}
    shown_months = {f["timestamp"][:7] for f in shown_findings if f["timestamp"]}
    for k, v in s["by_category"].items():
        found = v["state"] == "found"
        title = _e(CATEGORY_TITLES.get(k, k))
        cat_rows.append([a(f"cat-{_e(k)}", title) if k in shown_cats else title, _tag(v["worst"]) if found else "—",
                         _num(v["findings"]), _num(v["users"]), _e(_state_copy(v, doc["model"], k))])
    months = list(s["by_month"].items())[-18:]
    month_rows = [[a(f"mo-{_e(m)}", _e(m)) if m in shown_months else _e(m)] + [_num(c.get(name, 0)) for name in ("critical", "high", "medium", "low")]
                  + [_num(sum(c.values()))] for m, c in months]
    month_html = (table(f"Last {len(months)} months with a dated finding", ["Month", "Critical", "High", "Medium",
                                                                             "Low", "All"], month_rows,
                        num={1, 2, 3, 4, 5})
                  if months else "<p>No dated findings.</p>")
    key_rows = [[_tag(v["severity"]), rule_link(k), _num(v["findings"]), _num(v["distinct_values"]),
                 _num(v["users"]), f'<a href="#rule-{_e(k)}">Open</a>'] for k, v in list(s["by_rule"].items())[:8]]
    top_users = [[user_link(k), _num(v["critical"]), _num(v["high"]), _num(v["findings"])]
                 for k, v in list(s["by_user"].items())[:6]]
    top_conn = [[a(conn_ids[k], _e(k)), f'<code>{_e(v["server"])}</code>', _num(v["calls"]), _num(len(v["users"]))]
                for k, v in doc.get("connectors", {}).items() if v.get("external")][:6]

    # Findings, one block per detector
    by_rule_rows: dict = {}
    for f in shown_findings:
        by_rule_rows.setdefault(f["rule_id"], []).append(f)
    rules_html = ""
    for k, v in s["by_rule"].items():
        rows = []
        for f in by_rule_rows.get(k, [])[:ROWS]:
            conv = conv_link(f)
            if lab:
                conv = f'<a href="forensic/c/{_e(file_id(f["source"], f["conversation_id"]))}.html">Open conversation</a>'
            mask = f'<code>{_e(f["mask"])}</code>'
            if f["detector"] == "model":
                mask = _e(model_finding_text(f, doc["model"]))
            rows.append([user_link(f["user"]), f'<span class="nw">{_e(f["timestamp"][:10])}</span>',
                         _e(f["role"].replace("_", " ")), f'<code>{_e(f["tool_name"])}</code>', _num(f["count"]),
                         mask, conv])
        more = v["findings"] - len(rows)
        rules_html += (f'<details id="rule-{_e(k)}"><summary>{_tag(v["severity"])} {_e(rule_title(k))} · '
                       f'{_num(v["findings"])} findings · {_num(v["distinct_values"])} distinct · '
                       f'{_num(v["users"])} users</summary>'
                       + table(f"{rule_title(k)}: each finding. Values are masked.",
                               ["User", "Date", "Where", "Tool", "Count", "Mask", "Conversation"], rows, num={4})
                       + (f"<p>{_num(more)} more findings are in findings.json.</p>" if more > 0 else "")
                       + "</details>")
    omitted = (f'<p>{_num(doc["html_findings_omitted"])} more findings are in findings.json.</p>'
               if doc["html_findings_omitted"] else "")
    critical_rows = [[rule_link(k), _num(v["distinct_values"]), _num(v["findings"]), _num(v["users"])]
                     for k, v in s["by_rule"].items() if v["category"] == "credentials" and v["severity"] == "critical"]
    secrets = [[rule_link(k), _num(v["distinct_values"]), _num(v["occurrences"]), _who(v["users"])]
               for k, v in s["secrets"].items()]
    users = [[user_link(k), _num(v["critical"]), _num(v["high"]), _num(v["findings"]),
              _e(", ".join(CATEGORY_TITLES.get(c, c) for c in v["categories"]))] for k, v in s["by_user"].items()]

    # Drill-down detail: each count above opens a block with the detectors, users and conversations behind it.
    # The blocks read the findings that this file shows; findings.json holds all of them.
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    part_note = (f'<p class="note">The detail blocks use the first {_num(shown)} findings. '
                 f'{_num(doc["html_findings_omitted"])} more are in findings.json.</p>'
                 if doc["html_findings_omitted"] else "")

    def cut(total: int, what: str) -> str:
        return f"<p>{_num(total - ROWS)} more {what} are in findings.json.</p>" if total > ROWS else ""

    def only_json(n: int, whose: str) -> str:
        return f"<p>{_num(n)} findings {whose} are only in findings.json.</p>" if n > 0 else ""

    def worst(fs: list) -> str:
        return min((f["severity"] for f in fs), key=lambda x: sev_rank.get(x, 9), default="")

    def group(fs: list, key) -> dict:
        out: dict = {}
        for f in fs:
            out.setdefault(key(f), []).append(f)
        return out

    def by_detector(fs: list) -> str:
        rows = [[_tag(worst(g)), rule_link(k), _num(len(g)), _num(len({f["user"] for f in g})),
                 _num(len({(f["source"], f["conversation_id"]) for f in g}))]
                for k, g in sorted(group(fs, lambda f: f["rule_id"]).items(),
                                   key=lambda kv: (sev_rank.get(kv[1][0]["severity"], 9), -len(kv[1])))]
        return table("By detector (a detector link opens all of its findings; the conversations below are this "
                     "block's own)", ["Severity", "Detector", "Findings", "Users", "Conversations"], rows,
                     num={2, 3, 4}, head_col=False)

    def by_user(fs: list) -> str:
        groups = sorted(group(fs, lambda f: f["user"]).items(), key=lambda kv: -len(kv[1]))
        rows = [[user_link(k), _num(sum(f["severity"] == "critical" for f in g)),
                 _num(sum(f["severity"] == "high" for f in g)), _num(len(g))] for k, g in groups[:ROWS]]
        return table("By user", ["User", "Critical", "High", "All"], rows, num={1, 2, 3}) + cut(len(groups), "users")

    def by_conversation(fs: list) -> str:
        groups = sorted(group(fs, lambda f: (f["source"], f["conversation_id"])).items(),
                        key=lambda kv: (sev_rank.get(worst(kv[1]), 9), -len(kv[1])))
        rows = [[conv_link(g[0]), user_link(g[0]["user"]),
                 f'<span class="nw">{_e(min((f["timestamp"] for f in g if f["timestamp"]), default="")[:10])}</span>',
                 _tag(worst(g)), _num(len(g))] for _, g in groups[:ROWS]]
        return table("By conversation", ["Conversation", "User", "First date", "Worst", "Findings"], rows,
                     num={4}) + cut(len(groups), "conversations")

    def detail(anchor: str, title: str, body: str, up: str) -> str:
        return (f'<details open class="dd" id="{anchor}"><summary>{title}</summary>{body}{back(up)}</details>')

    sev_detail = "".join(
        detail(f"sev-{name}", f"{_tag(name)} {_num(sev[name])} findings",
               by_detector(g) + by_user(g) + by_conversation(g), "findings")
        for name in ("critical", "high", "medium", "low")
        if (g := [f for f in shown_findings if f["severity"] == name]))
    cat_groups = group(shown_findings, lambda f: f["category"])
    cat_detail = "".join(
        detail(f"cat-{_e(k)}", f'{_tag(worst(cat_groups[k]))} {_e(CATEGORY_TITLES.get(k, k))} · '
                               f'{_num(len(cat_groups[k]))} findings',
               by_detector(cat_groups[k]) + by_user(cat_groups[k]) + by_conversation(cat_groups[k]), "categories")
        for k in s["by_category"] if k in cat_groups)
    month_groups = group([f for f in shown_findings if f["timestamp"]], lambda f: f["timestamp"][:7])
    month_detail = "".join(
        detail(f"mo-{_e(m)}", f"{_e(m)} · {_num(len(month_groups[m]))} findings",
               by_detector(month_groups[m]) + by_user(month_groups[m]) + by_conversation(month_groups[m]), "months")
        for m, _ in months if m in month_groups)
    user_groups = group(shown_findings, lambda f: f["user"])
    user_detail = "".join(
        detail(user_ids[k], f'{_e(k)} · {_num(v["findings"])} findings · {_num(v["critical"])} critical · '
                            f'{_num(v["high"])} high',
               (by_detector(user_groups[k]) + by_conversation(user_groups[k]) if k in user_groups else "")
               + only_json(v["findings"] - len(user_groups.get(k, [])), "of this user"), "users")
        for k, v in s["by_user"].items())
    conv_groups = group(shown_findings, lambda f: (f["source"], f["conversation_id"]))
    conv_totals: dict = {}
    if doc["html_findings_omitted"]:
        for f in doc["findings"]:
            key = (f["source"], f["conversation_id"])
            if key in conv_ids:
                conv_totals[key] = conv_totals.get(key, 0) + 1
    conv_rows_html = []
    for key, anchor in conv_ids.items():
        g = conv_groups[key]
        rows = []
        for f in g[:ROWS]:
            mask = _e(model_finding_text(f, doc["model"])) if f["detector"] == "model" else f'<code>{_e(f["mask"])}</code>'
            rows.append([_tag(f["severity"]), rule_link(f["rule_id"]), f'<span class="nw">{_e(f["timestamp"][:10])}</span>',
                         _e(f["role"].replace("_", " ")), f'<code>{_e(f["tool_name"])}</code>', _num(f["count"]), mask])
        forensic_link = (f' · <a href="forensic/c/{_e(file_id(key[0], key[1]))}.html">Open conversation</a>'
                         if lab else "")
        body = (f'<p>User {user_link(g[0]["user"])} · source {_e(key[0])} · ID <code>{_e(key[1])}</code>'
                f'{forensic_link}</p>'
                + table("Each finding. Values are masked.",
                        ["Severity", "Detector", "Date", "Where", "Tool", "Count", "Mask"], rows, num={5},
                        head_col=False) + cut(len(g), "findings")
                + only_json(conv_totals.get(key, len(g)) - len(g), "of this conversation"))
        conv_rows_html.append(detail(anchor, f'{_tag(worst(g))} <code>{_e(key[1][:13])}</code> · {_e(g[0]["user"])} · '
                                             + (f'{_num(min(len(g), ROWS))} of {_num(conv_totals.get(key, len(g)))} '
                                                'findings shown' if conv_totals.get(key, len(g)) > min(len(g), ROWS)
                                                else f'{_num(len(g))} findings'),
                                             body, "conversations"))
    conv_detail = "".join(conv_rows_html)
    conn_detail_parts = []
    for k, v in doc.get("connectors", {}).items():
        tools_rows = [[f"<code>{_e(tn)}</code>", _num(n)] for tn, n in v["tools"].items()]
        other = v["calls"] - sum(v["tools"].values())  # the connector table keeps its 8 most used tools
        other_note = f"<p>{_num(other)} calls are to other tools.</p>" if other > 0 else ""
        users_html = ", ".join(user_link(u) for u in v["users"]) or "none"
        body = (f'<p>Server <code>{_e(v["server"])}</code> · {_num(v["calls"])} calls · '
                f'<span class="nw">{_e(v["first"][:10])}</span> to <span class="nw">{_e(v["last"][:10])}</span></p>'
                f"<p>Users: {users_html}</p>"
                + table(f"Top {len(tools_rows)} tools", ["Tool", "Calls"], tools_rows, num={1}) + other_note)
        conn_detail_parts.append(detail(conn_ids[k], f'{_e(k)} · {_num(v["calls"])} calls', body, "connectors"))
    conn_detail = "".join(conn_detail_parts)

    # Connectors and internet hosts
    connectors = [[a(conn_ids[k], _e(k)) + ("" if v.get("external") else " (product tool)"), f'<code>{_e(v["server"])}</code>',
                   _num(v["calls"]), _who(v["users"]),
                   "<br>".join(f"<code>{_e(tn)}</code>: {_e(n)}" for tn, n in list(v["tools"].items())[:5]),
                   f'<span class="nw">{_e(v["first"][:10])}</span>', f'<span class="nw">{_e(v["last"][:10])}</span>']
                  for k, v in doc.get("connectors", {}).items()]
    hosts = [[f"<code>{_e(k)}</code>", _num(v["calls"]), _who(v["users"]),
              ", ".join(f"<code>{_e(tn)}</code>" for tn in list(v["tools"])[:3]),
              f'<span class="nw">{_e(v["first"][:10])}</span>', f'<span class="nw">{_e(v["last"][:10])}</span>']
             for k, v in doc.get("hosts", {}).items()]
    hosts_more = f'<p>{_num(doc["hosts_omitted"])} more hosts are not shown.</p>' if doc.get("hosts_omitted") else ""
    mcp = [[_e(k), _num(v["calls"]), _e(v["users"]), _e(v["configured_on"]), f'<code>{_e(v["target"])}</code>']
           for k, v in sorted(doc["mcp_servers"].items(), key=lambda kv: -kv[1]["calls"])]
    tools = [[f"<code>{_e(k)}</code>", _num(v)] for k, v in list(doc["tools"].items())[:20]]

    # Remediation plan. Each action names the control itself, so the plan shows no product column.
    plan = [[_e(a["horizon"]), _e(a["category"]), _e(a["action"]), _e(a["because"])] for a in doc["plan"]]

    # Coverage and method
    stats = [[_e(name), _num(st["files_read"]), _num(st["conversations"]), _num(st["records"]),
              _num(sum(st["skipped"].values())), _num(sum(st["unrecognized"].values())),
              _e(", ".join(f"{k} ({v})" for k, v in st["unrecognized"].items()) or "none")]
             for name, st in doc["read_stats"].items()]
    limits = [w for st in doc["read_stats"].values() for w in st.get("warnings", [])]
    if t["truncated_records"]:
        limits.append(f'{t["truncated_records"]} records were longer than the scan limit. '
                      "Only their first part was scanned.")
    cut = doc["model"].get("cut", 0)
    if cut:
        limits.append(f"{_plural(cut, 'user message')} {'was' if cut == 1 else 'were'} cut for the local model "
                      f"(over {model_lib.MAX_CHUNKS} chunks or {model_lib.MAX_CHARS:,} characters). The local "
                      "model did not read the text after the cut.")
    if doc.get("placeholders_ignored"):
        limits.append(f'{doc["placeholders_ignored"]} secret matches looked like documentation placeholders. '
                      "They are not counted.")
    limits_html = ('<h3>Limits</h3><p class="note"><b>The input has limits. The counts cover only what was read.'
                   '</b></p><ul class="limits">' + "".join(f"<li>{_e(w)}</li>" for w in limits) + "</ul>"
                   ) if limits else ""
    model_note = (f'Local model: {_e(doc["coverage"]["model"])}' if not doc["model"]["enabled"]
                  else _e(doc["coverage"]["model"]))
    gate_html = ""
    if doc["model"]["enabled"]:
        def band(row: dict, key: str) -> str:
            if row.get(key) is None:
                return "—"
            lo, hi = row.get(f"{key}_low"), row.get(f"{key}_high")
            return f"{row[key]:.2f}" + (f" ({lo:.2f} to {hi:.2f})" if lo is not None and hi is not None else "")
        gate_rows = [[_e(CATEGORY_TITLES.get(k, k)), _e(band(g, "precision")), _e(band(g, "recall")),
                      _e(g["n_pos"] if g["n_pos"] is not None else "—"),
                      _e(g["n_flagged"] if g["n_flagged"] is not None else "—"), _e(g["gate"])]
                     for k, g in doc["model"]["labels"].items()]
        gate_set = ("a hand-labelled set" if doc["model"]["gate_set"] == "hand-labelled"
                    else "a synthetic set (not checked by people)")
        gate_html = ("<h3>Local model quality check</h3>"
                     f"<p>Each label was checked on {gate_set}. Precision and recall show the "
                     "95% interval where the set is large enough. A label that does not pass is not covered.</p>"
                     + table("Quality check of each local model label",
                             ["Category", "Precision", "Recall", "Positives (n_pos)", "Flagged (n_flagged)", "Gate"],
                             gate_rows, num={1, 2, 3, 4}))

    nav_html = "".join(f'<li><a href="#{i}">{_e(label)}</a></li>' for i, label in nav)

    def h2(anchor: str) -> str:
        return f'<h2 id="{anchor}">{_e(dict(nav)[anchor])}</h2>'

    version, date = doc["version"], doc["generated_at"][:10]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark">
<title>agen-scan report · {_e(date)} · AgenScan {_e(version)}</title>
<style>{CSS}</style></head><body>
<a class="skip" href="#main">Skip to report</a>
<div class="sheet">
<header class="pad">
<div class="meta"><span><strong>AgenScan</strong> {_e(version)} · by Agen.co</span><span>run {_e(date)}</span></div>
<pre class="cmd" aria-label="Command that produced this report, quoted for a POSIX shell, paths not shown: {_e(cmd_text)}"><span class="ps" aria-hidden="true">$ </span>{cmd_html}</pre>
<p class="cmdnote">Quoted for a POSIX shell (macOS, Linux, WSL).</p>
<nav aria-label="Report sections"><ul>{nav_html}</ul></nav>
</header>
<main id="main" class="pad">
<ul class="log" aria-label="Run log">{"".join(run)}</ul>
{lab_note}
<section aria-labelledby="h-summary">
<h1 id="h-summary">AI usage risk assessment</h1>
<div class="counts" role="group" aria-label="Findings by severity">{counts}</div>
{totals}
</section>

<section aria-labelledby="score">{h2("score")}
<div class="score-block"><div class="score"><p class="big">{_e(risk["score"])} <small>/ 100</small></p>
<p>Level: {_e(level.capitalize())} {_tag(level)}</p></div>
<p class="meter" aria-hidden="true">{meter}</p>
<p class="note">{_e(_scope_line(doc))}</p></div>
{table("Risk score drivers", ["Driver", "Points", "From"], score_rows, num={1})}
</section>

<section aria-labelledby="actions">{h2("actions")}{actions}</section>

<section aria-labelledby="categories">{h2("categories")}
{table(f"{len(cat_rows)} categories", ["Category", "Level", "Findings", "Users", "State"], cat_rows, num={2, 3})}
{f'<h3>Each category</h3>{part_note}{cat_detail}' if cat_detail else ""}
</section>

<section aria-labelledby="months">{h2("months")}{month_html}
{f'<h3>Each month</h3>{part_note}{month_detail}' if month_detail else ""}
</section>

<section aria-labelledby="key-findings">{h2("key-findings")}
{table(f"Top {len(key_rows)} detectors. Values are masked in this file.",
       ["Severity", "Detector", "Findings", "Distinct values", "Users", "Details"], key_rows, num={2, 3, 4},
       head_col=False)}
</section>

<section aria-labelledby="top-users">{h2("top-users")}
{table(f"Top {len(top_users)} of {t['users']:,} users", ["User", "Critical", "High", "All"], top_users,
       num={1, 2, 3})}
<p><a href="#users">All users</a></p>
</section>

<section aria-labelledby="top-connectors">{h2("top-connectors")}
<ul class="log">{log("info", f"{_num(len(third))} connectors give the assistant access to other systems.")}
{log("info", f"{_num(hosts_total)} internet hosts called.")}</ul>
{table("Connectors by calls", ["Connector", "Server", "Calls", "Users"], top_conn, num={2, 3})}
<p><a href="#connectors">All connectors and hosts</a></p>
</section>

<section aria-labelledby="findings">{h2("findings")}
<p>Open a detector to see each finding: the user, the date, the place and a mask of the value.</p>
{rules_html or "<p>None found.</p>"}{omitted}
{f'<h3>Each severity</h3>{part_note}{sev_detail}' if sev_detail else ""}
<h3 id="secrets">Exposed secrets to rotate</h3>
{table("Exposed secrets to rotate", ["Secret type", "Distinct values", "Occurrences", "Users"], secrets, num={1, 2})}
{f'<h3 id="secrets-critical">Critical secrets to rotate</h3>' + table("Critical secrets to rotate: the total at the top", ["Secret type", "Distinct values", "Findings", "Users"], critical_rows, num={1, 2, 3}) if critical_rows else ""}
</section>

<section aria-labelledby="users">{h2("users")}
<p>{_num(s["users_at_risk"])} of {_num(t["users"])} users have a critical or high finding.</p>
{table("Every user", ["User", "Critical", "High", "All", "Categories"], users, num={1, 2, 3})}
{f'<h3>Each user</h3>{part_note}{user_detail}' if user_detail else ""}
</section>

<section aria-labelledby="conversations">{h2("conversations")}
<p>Each conversation with a finding: its user, its source and every finding in it.</p>
{part_note}{conv_detail or "<p>None found.</p>"}
</section>

<section aria-labelledby="connectors">{h2("connectors")}
<p>Each row is one connector: its server, who used it, and when.</p>
{table("Connectors", ["Connector", "Server", "Calls", "Users", "Top tools", "First", "Last"], connectors, num={2})}
{f'<h3>Each connector</h3>{conn_detail}' if conn_detail else ""}
<h3 id="hosts">Internet hosts in the tool calls</h3>
<p>Hosts from the URLs that the assistant put in a tool call, for example a web fetch or a
browser step. Only the host is shown here.</p>
{table("Internet hosts", ["Host", "Calls", "Users", "Tools", "First", "Last"], hosts, num={1})}{hosts_more}
<h3>MCP servers on devices</h3>
{table("MCP servers on devices", ["Server", "Tool calls", "Users", "Configured on", "Target"], mcp, num={1})}
<h3>Most used tools</h3>
{table("Most used tools", ["Tool", "Calls"], tools, num={1})}
</section>

<section aria-labelledby="plan">{h2("plan")}
<p>The fix for each area, from now to the next 90 days.</p>
{table("Remediation plan", ["When", "Area", "Action", "Because"], plan)}
</section>

<section aria-labelledby="coverage">{h2("coverage")}
<dl class="kv"><dt>rules</dt><dd>{_e(doc["coverage"]["rules"])}.</dd>
<dt>local model</dt><dd>{model_note}</dd>
<dt>this file</dt><dd>Holds counts, IDs and masked values. No prompt text.</dd></dl>
{limits_html}{gate_html}
<h3>Input and parser coverage</h3>
{table("Input and parser coverage",
       ["Input", "Files", "Conversations", "Records", "Skipped", "Unrecognized", "Unrecognized shapes"], stats,
       num={1, 2, 3, 4, 5})}
<h3>How the risk score is built</h3>
<p>The score is the sum of the four drivers in <a href="#score">Risk score</a>. It is a model of this tool, not a
standard. A count driver grows with the logarithm of the count, so that one large number does not hide the others.
Levels: 0 to 24 low, 25 to 49 medium, 50 to 74 high, 75 to 100 critical. {_e(MODEL_MEDIUM)}</p>
</section>
</main>
<footer class="pad"><p>AgenScan {_e(version)} · open source, by Agen.co · <a href="{_e(SITE)}">agen.co</a></p></footer>
</div></body></html>"""



def to_markdown(doc: dict) -> str:
    t, s = doc["totals"], doc["summary"]
    lines = ["# AI usage risk assessment", "",
             f"Generated {doc['generated_at']} by agen-scan {doc['version']}. No prompt text is in this file.", "",
             _scope_line(doc), "",
             f"- Users: {t['users']}", f"- Conversations: {t['conversations']}", f"- Records scanned: {t['records']}",
             f"- Findings: {t['findings']} (critical {s['by_severity']['critical']}, high {s['by_severity']['high']})",
             f"- Coverage, rules: {doc['coverage']['rules']}", f"- Coverage, local model: {doc['coverage']['model']}",
             "", "## Risk by category", "", "| Category | State | Worst | Conversations | Users |", "|---|---|---|---|---|"]
    for k, v in s["by_category"].items():
        state = _state_copy(v, doc["model"], k)
        lines.append(f"| {CATEGORY_TITLES.get(k, k)} | {state} | {v['worst'] or '—'} | {v['conversations']} "
                     f"| {v['users']} |")
    lines += ["", "## How the risk score is built", "",
              f"Risk score {doc['risk']['score']} of 100 ({doc['risk']['level']}). {MODEL_MEDIUM}"]
    lines += ["", "## Remediation plan", "", "| When | Area | Action |", "|---|---|---|"]
    for a in doc["plan"]:
        lines.append(f"| {a['horizon']} | {a['category']} | {a['action']} |")
    return "\n".join(lines).replace("\r", "") + "\n"


def write_all(files, mode: int = 0o600, before_rename=None) -> list[str]:
    """Write each file to a temp file in its own folder, then rename them all into place.

    `files` is a dict, or any iterable of (full output path, bytes) pairs; pairs stream to temp files one by one.
    `before_rename` runs when every temp file is written; it may raise.
    Two outputs with one destination raise ValueError: for a dict or a list before any temp file is made,
    for a stream when the second one arrives (the temp files made so far are removed).
    On any exception (Ctrl-C included) every temp file is removed. An OSError names the file it concerns.
    Atomic per file, not per set: a failure during the rename loop can leave the files already renamed."""
    temps: dict[str, str] = {}
    seen: set[str] = set()

    def claim(path: str) -> None:
        key = os.path.normcase(os.path.abspath(path))
        if key in seen:
            raise ValueError(f"duplicate output path {path}: two outputs would write the same file")
        seen.add(key)

    if isinstance(files, (dict, list, tuple)):  # known in advance: refuse before any temp file exists
        files = list(files.items()) if isinstance(files, dict) else list(files)
        for path, _ in files:
            claim(path)
        seen.clear()
    try:
        for path, data in files:
            claim(path)
            folder = os.path.dirname(path) or "."
            try:
                fd, tmp = tempfile.mkstemp(dir=folder, prefix=".agen-scan-", suffix=".tmp")
            except OSError as exc:
                raise OSError(exc.errno, exc.strerror, path) from exc
            temps[path] = tmp
            with os.fdopen(fd, "wb") as fh:
                if os.name != "nt":
                    os.fchmod(fh.fileno(), mode)
                fh.write(data)
        if before_rename is not None:
            before_rename()
        for path, tmp in temps.items():
            try:
                os.replace(tmp, path)
            except OSError as exc:
                raise OSError(exc.errno, exc.strerror, path) from exc
            temps[path] = ""
    finally:
        for tmp in temps.values():
            if tmp:
                try:
                    os.remove(tmp)
                except OSError as exc:  # the original exception keeps going up
                    print(f"warning: could not delete {tmp}: {exc.strerror or exc}. It holds report text: "
                          "delete it by hand.", file=sys.stderr)
    return list(temps)


def files(doc: dict, out_dir: str) -> list[tuple[str, bytes]]:
    """The report files as (path, bytes) pairs. Nothing is written."""
    os.makedirs(out_dir, exist_ok=True)
    named = {"findings.json": json.dumps(doc, indent=2, ensure_ascii=False), "report.md": to_markdown(doc),
             "report.html": to_html(doc)}
    return [(os.path.join(out_dir, n), c.encode("utf-8")) for n, c in named.items()]


def write(doc: dict, out_dir: str, before_rename=None) -> list[str]:
    return write_all(files(doc, out_dir), before_rename=before_rename)
