"""Write the assessment: findings.json, report.md and one self-contained report.html.

The report holds counts, IDs, masks, keyed hashes, connector names and host names.
It never holds prompt text.
Every value goes through html.escape before it enters the HTML.
"""
from __future__ import annotations

import datetime
import json
import os
import sys
import tempfile
from dataclasses import asdict
from html import escape

from . import classifier as model_lib
from .analyze import Result, file_id, risk_score, summarize
from .branding import MODULES, SITE, font_css, logo
from .remediation import CATEGORY_TITLES, build_plan, rule_title

CSS = """
:root{--bg:#010101;--card:#0a0a10;--card2:#12121a;--ink:#ffffff;--soft:#c9c9d2;--mute:#8a8a92;--line:#26262f;
--crit:#ff6568;--high:#ff9a73;--med:#ffd236;--low:#8a8a92;--acc:#4ed0ff;--indigo:#5a5dea;--coral:#ff9a73;
--grad:linear-gradient(90deg,#4ed0ff 0%,#5a5dea 51%,#ff9a73 100%);
--display:"PP Neue Machina","PP Neue Montreal",-apple-system,"Segoe UI",Arial,sans-serif;
--body:"PP Neue Montreal",Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;
--mono:"IBM Plex Mono",ui-monospace,Menlo,Consolas,monospace}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 var(--body);-webkit-font-smoothing:antialiased}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
nav{position:sticky;top:0;z-index:5;background:rgba(1,1,1,.86);backdrop-filter:blur(14px);
border-bottom:1px solid var(--line);display:flex;gap:2px;align-items:center;padding:12px 28px;flex-wrap:wrap}
.logo{height:26px;width:auto;display:block}.brand{display:flex;align-items:center;gap:12px;margin-right:22px;color:var(--ink)}
.brand:hover{text-decoration:none}.brand span{font:500 11px var(--mono);letter-spacing:.14em;text-transform:uppercase;
color:var(--acc);border-left:1px solid var(--line);padding-left:12px}
nav a.tab{color:var(--soft);padding:7px 13px;border-radius:99px;font-size:14px}
nav a.tab:hover{background:var(--card2);color:var(--ink);text-decoration:none}
.cta{display:inline-block;background:var(--grad);color:#010101;font-weight:500;border-radius:99px;padding:9px 20px;
font-size:14px;white-space:nowrap}.cta:hover{text-decoration:none;filter:brightness(1.12)}nav .cta{margin-left:auto}
.ghost{display:inline-block;border:1px solid var(--line);color:var(--ink);border-radius:99px;padding:8px 18px;font-size:14px}
.ghost:hover{border-color:var(--acc);text-decoration:none}
main{max-width:1280px;margin:0 auto;padding:0 28px 80px}
.eyebrow{font:500 11.5px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--acc);margin:0 0 12px}
h1{font:300 54px/1.06 var(--display);letter-spacing:-.02em;margin:0 0 16px}
h1 em,.g{font-style:normal;background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}
h2{font:400 30px/1.15 var(--display);letter-spacing:-.01em;margin:0 0 6px}
h3{font:500 11.5px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mute);margin:0 0 14px}
p{margin:6px 0}.mute{color:var(--mute)}.soft{color:var(--soft)}.lead{font-size:18px;color:var(--soft);max-width:60ch}.scopenote{font-size:14px;max-width:70ch}
section.band{padding:56px 0 0}.sub{color:var(--soft);margin:0 0 22px;max-width:70ch}
.view{display:none;scroll-margin-top:64px;padding-top:36px}.view:target{display:block}
details{scroll-margin-top:72px}main:has(.view:target) #overview{display:none}
.card{background:linear-gradient(180deg,#ffffff08,#ffffff00 55%),var(--card);border:1px solid var(--line);
border-radius:18px;padding:22px}
.hero{display:grid;grid-template-columns:1.25fr 1fr;gap:40px;align-items:center;padding:64px 0 8px;position:relative}
.hero:before{content:"";position:absolute;inset:-80px -200px auto auto;width:760px;height:560px;pointer-events:none;
background:radial-gradient(closest-side,var(--glow,rgba(90,93,234,.30)),var(--glow2,rgba(78,208,255,.10)) 55%,transparent 75%);z-index:-1}
.lvl-critical{--lv:#ff4d5e;--glow:rgba(255,45,85,.34);--glow2:rgba(255,101,104,.10);--lvgrad:linear-gradient(90deg,#ff9a73,#ff4d5e 60%,#ff2d55)}
.lvl-high{--lv:#ff9a73;--glow:rgba(255,154,115,.30);--glow2:rgba(255,210,54,.08);--lvgrad:linear-gradient(90deg,#ffd236,#ff9a73 60%,#ff6568)}
.lvl-medium{--lv:#ffd236;--glow:rgba(255,210,54,.22);--glow2:rgba(255,154,115,.06);--lvgrad:linear-gradient(90deg,#4ed0ff,#ffd236)}
.lvl-low{--lv:#4ed0ff;--lvgrad:var(--grad)}
.hero h1 em{background-image:var(--lvgrad)}
.lvl-critical .dial svg{animation:pulse 2.4s ease-in-out infinite}
@keyframes pulse{50%{filter:drop-shadow(0 0 44px var(--lv))}}
@media (prefers-reduced-motion:reduce){.lvl-critical .dial svg{animation:none}}
.scope{display:flex;gap:26px;flex-wrap:wrap;margin:22px 0 26px}.scope div b{display:block;font:400 26px var(--display)}
.scope div span{font-size:13px;color:var(--mute)}
.dialbox{display:flex;flex-direction:column;align-items:center;gap:14px}
.dial{position:relative;width:340px;height:340px}.dial svg{width:340px;height:340px;transform:rotate(-90deg);
filter:drop-shadow(0 0 26px var(--lv,rgba(90,93,234,.45)))}
.dial div{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.dial b{font:300 124px/1 var(--display);letter-spacing:-.04em;color:var(--lv,inherit)}.dial span{color:var(--mute);font:500 12px var(--mono);
letter-spacing:.16em;text-transform:uppercase;margin-top:4px}
.pill{display:inline-block;border-radius:99px;padding:5px 16px;font:500 12px var(--mono);text-transform:uppercase;
letter-spacing:.14em;border:1px solid currentColor}
.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.g3{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media (max-width:980px){.hero,.g4,.g3,.g2{grid-template-columns:1fr}h1{font-size:40px}.dial,.dial svg{width:260px;height:260px}
.dial b{font-size:92px}}
.driver{display:block;color:var(--ink)}.driver:hover{border-color:var(--acc);text-decoration:none}
.driver b{font:300 44px/1 var(--display)}.driver b i{font-style:normal;font-size:18px;color:var(--mute)}
.driver p{font-size:13.5px;color:var(--soft);margin:10px 0 0}
.bar{height:6px;background:#1c1c26;border-radius:99px;overflow:hidden;margin:12px 0 0}
.bar i{display:block;height:100%;border-radius:99px;background:var(--grad)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:0;border:1px solid var(--line);
border-radius:18px;overflow:hidden;margin-top:14px;background:var(--card)}
.kpi{padding:18px 20px;border-right:1px solid var(--line);display:block;color:var(--ink)}.kpi:last-child{border-right:none}
.kpi:hover{background:var(--card2);text-decoration:none}.kpi b{display:block;font:300 34px/1.1 var(--display)}
.kpi span{color:var(--mute);font-size:13px}
.act{display:grid;grid-template-columns:56px 1fr auto;gap:18px;align-items:start;padding:20px 22px;margin-bottom:10px}
.act .n{font:300 34px/1 var(--display)}.act h4{font:500 19px/1.3 var(--body);margin:0 0 4px}
.act p{font-size:14.5px;color:var(--soft);margin:0}.fix{margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;
font-size:13.5px;color:var(--soft)}
.chip{display:inline-flex;align-items:center;gap:6px;border-radius:99px;padding:4px 12px;font-size:12.5px;
border:1px solid var(--line);color:var(--ink);background:#0f0f17;white-space:nowrap}
.chip.agen{border-color:transparent;background:linear-gradient(#0f0f17,#0f0f17) padding-box,var(--grad) border-box;
border:1px solid transparent}.chip.agen:hover{text-decoration:none;filter:brightness(1.3)}
.tag{font:500 10.5px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--mute)}
.mod{display:flex;flex-direction:column;gap:10px;position:relative;
background:linear-gradient(var(--card),var(--card)) padding-box,linear-gradient(140deg,#4ed0ff66,#5a5dea33 45%,#ff9a7366) border-box;
border:1px solid transparent;border-radius:18px;padding:22px}
.mod .num{font:300 46px/1 var(--display)}.mod .num small{display:block;font:400 14px var(--body);color:var(--soft);margin-top:6px;-webkit-text-fill-color:var(--soft)}
.mod h4{font:400 22px var(--display);margin:0}.mod p{font-size:14.5px;color:var(--soft);margin:0}
.mod .gap{color:var(--ink)}.mod a{margin-top:auto;font-size:14px}
.catrow{margin:0 0 16px}.row{display:flex;justify-content:space-between;gap:12px;align-items:baseline;font-size:14.5px}
.months{display:flex;align-items:flex-end;gap:6px;height:150px;margin-top:8px}
.months div{flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:100%;min-width:8px}
.months i{display:block}.months i:first-of-type{border-radius:4px 4px 0 0}
.months span{font:10px var(--mono);color:var(--mute);text-align:center;margin-top:6px;white-space:nowrap;overflow:hidden}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:14px;margin:8px 0;background:var(--card)}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:10px 14px;
border-bottom:1px solid var(--line);vertical-align:top}th{font:500 10.5px var(--mono);letter-spacing:.12em;
text-transform:uppercase;color:var(--mute);white-space:nowrap}tr:last-child td{border-bottom:none}
.sev{font:500 10.5px var(--mono);letter-spacing:.12em;text-transform:uppercase}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}
.bg-critical,.bar i.bg-critical{background:var(--crit)}.bg-high,.bar i.bg-high{background:var(--high)}
.bg-medium,.bar i.bg-medium{background:var(--med)}.bg-low,.bar i.bg-low{background:var(--low)}
code{font:12.5px var(--mono)}
details{background:var(--card);border:1px solid var(--line);border-radius:14px;margin:8px 0;padding:0 16px}
details>summary{cursor:pointer;padding:14px 0;font-weight:500}details .wrap{border:none;border-radius:0}
.note{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--acc);border-radius:10px;
padding:12px 16px;margin:12px 0;font-size:14px;color:var(--soft)}.note b{color:var(--ink)}.back{font-size:13px}
.final{margin-top:64px;text-align:center;padding:56px 24px;border-radius:24px;border:1px solid var(--line);
background:radial-gradient(60% 120% at 50% 0%,rgba(90,93,234,.28),transparent 70%),var(--card)}
.final h2{font-size:38px;margin-bottom:10px}.final p{color:var(--soft);max-width:62ch;margin:0 auto 22px}
footer{margin-top:40px;color:var(--mute);font-size:13px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
footer .logo{height:18px;opacity:.7}
@media print{nav,.cta,.hero:before{display:none}.view{display:block}body{-webkit-print-color-adjust:exact;
print-color-adjust:exact}}
"""

DIAL_STOPS = {"critical": ("#ff9a73", "#ff4d5e", "#ff2d55"), "high": ("#ffd236", "#ff9a73", "#ff6568"),
              "medium": ("#4ed0ff", "#ffd236", "#ffd236"), "low": ("#4ed0ff", "#5a5dea", "#ff9a73")}


def _heat(points: int, top: int) -> str:
    """Severity name for a driver: how full it is."""
    share = points / top if top else 0
    return "critical" if share >= .75 else "high" if share >= .5 else "medium" if share >= .25 else "low"


SEV_COLOR = {"critical": "var(--crit)", "high": "var(--high)", "medium": "var(--med)", "low": "var(--low)"}


def _e(value) -> str:
    return escape(str(value), quote=True)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    """`rows` hold HTML that is already escaped."""
    if not rows:
        return '<p class="mute">None found.</p>'
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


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


def _sev(s: str) -> str:
    return f'<span class="sev {_e(s)}">{_e(s)}</span>'


def build(result: Result, read_stats: dict, inputs: list[str], max_findings: int = 3000, max_hosts: int = 200,
          forensic: bool = False) -> dict:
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
        # `top` is for the forensic page only: findings.json does not hold it.
        "findings": [{k: v for k, v in asdict(f).items() if k != "top"} for f in result.findings],
        "html_findings_omitted": max(0, len(result.findings) - max_findings),
    }


def _num(n) -> str:
    return _e(f"{n:,}") if isinstance(n, int) else _e(n)


def _who(names: list) -> str:
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    return f"{len(names)}: {_e(', '.join(names[:5]))}{_e(more)}"


def _actions(doc: dict) -> list[dict]:
    """The first things to do, from the data. Each one names the fix now and the Agen.co modules that prevent it."""
    s = doc["summary"]
    rules = s["by_rule"]
    out = []

    def add(severity, what, why, now, modules, view):
        out.append({"severity": severity, "what": what, "why": why, "now": now, "modules": modules, "view": view})

    secrets = [(k, v) for k, v in rules.items() if v["category"] == "credentials" and v["severity"] == "critical"]
    if secrets:
        n = sum(v["distinct_values"] for _, v in secrets)
        kinds = ", ".join(rule_title(k) for k, _ in sorted(secrets, key=lambda kv: -kv[1]["distinct_values"])[:3])
        add("critical", f"Rotate {n} exposed secrets", f"Most frequent: {kinds}. Treat each one as compromised.",
            "Rotate each secret. Delete the conversations that hold them.", ("browser_shield", "endpoint_shield"),
            "findings")
    crit_users = sum(1 for u in s["by_user"].values() if u["critical"])
    if crit_users:
        add("critical", f"Talk to the {crit_users} users with a critical finding",
            "The same people will paste the next secret unless a control stops it.",
            "Tell each user what was found. Give them a secrets manager path.", ("browser_shield",), "users")
    for cat, verb, why, now in (
            ("personal_data", "Stop personal data in prompts: {n} findings",
             "National IDs and bulk contact lists reached an assistant.",
             "Review the findings with the privacy officer."),
            ("financial_data", "Stop payment and bank data in prompts: {n} findings",
             "Card numbers and bank identifiers reached an assistant.",
             "Check each finding with the data owner. Report it if your policy requires.")):
        c = s["by_category"].get(cat)
        if c and c["worst"] in ("critical", "high"):
            add("high", verb.format(n=c["findings"]), why, now, ("browser_shield",), "findings")
    third = [k for k, v in doc.get("connectors", {}).items() if v.get("external")]
    if third:
        users = {u for k in third for u in doc["connectors"][k]["users"]}
        add("high", f"Put the {len(third)} connectors behind one gateway",
            f"{len(users)} users gave an assistant access to other systems. No one approved each connector.",
            "Approve or remove each connector. Give each one an owner.", ("mcp_gateway", "discovery"), "connectors")
    hosts = len(doc.get("hosts", {})) + doc.get("hosts_omitted", 0)
    if hosts:
        add("medium", f"Set a policy for the {hosts} internet hosts that assistants call",
            "Assistants fetch pages and call services on the internet for your users.",
            "Review the host list. Decide which hosts an assistant may call.", ("ai_gateway", "discovery"),
            "connectors")
    return out[:6]


def _module_numbers(doc: dict) -> dict:
    """The number of this organization that each Agen.co module acts on: (number, label, view)."""
    s = doc["summary"]
    cats = s["by_category"]
    data = sum(c["findings"] for k, c in cats.items() if k not in ("source_code",))
    third = sum(1 for v in doc.get("connectors", {}).values() if v.get("external"))
    calls = sum(v["calls"] for v in doc.get("connectors", {}).values() if v.get("external"))
    code = cats.get("source_code", {}).get("findings", 0) + sum(
        v["findings"] for k, v in s["by_rule"].items() if v["category"] == "credentials" and v["severity"] == "critical")
    hosts = len(doc.get("hosts", {})) + doc.get("hosts_omitted", 0)
    return {
        "browser_shield": (data, "findings of secrets and sensitive data", "findings"),
        "mcp_gateway": (third, f"connectors, {calls:,} calls", "connectors"),
        "endpoint_shield": (code, "critical secrets and code findings", "findings"),
        "discovery": (doc["totals"]["users"], "users of AI assistants to inventory", "users"),
        "ai_gateway": (hosts, "internet hosts in tool calls", "connectors"),
        "threat_analyser": (doc["totals"]["findings"], "findings to review", "findings"),
    }


def to_html(doc: dict) -> str:
    t, s, risk = doc["totals"], doc["summary"], doc["risk"]
    lab = bool(doc.get("forensic"))
    sev = s["by_severity"]
    color = SEV_COLOR[risk["level"]]
    arc = 2 * 3.14159 * 150
    stops = DIAL_STOPS[risk["level"]]
    track = "#2a1014" if risk["level"] == "critical" else "#15151d"
    dial = (f'<div class="dial"><svg viewBox="0 0 340 340"><defs><linearGradient id="dg" x1="0" y1="0" x2="1" y2="1">'
            f'<stop offset="0" stop-color="{stops[0]}"/><stop offset=".51" stop-color="{stops[1]}"/>'
            f'<stop offset="1" stop-color="{stops[2]}"/></linearGradient></defs>'
            f'<circle cx="170" cy="170" r="150" fill="none" stroke="{track}" stroke-width="18"/>'
            f'<circle cx="170" cy="170" r="150" fill="none" stroke="url(#dg)" stroke-width="18" stroke-linecap="round" '
            f'stroke-dasharray="{arc * risk["score"] / 100:.1f} {arc:.1f}"/></svg>'
            f'<div><b>{_e(risk["score"])}</b><span>risk score of 100</span></div></div>')
    drivers = "".join(
        f'<a class="card driver" href="#{_e(d["view"])}"><h3>{_e(d["name"])}</h3>'
        f'<b class="{_heat(d["points"], d["max"])}">{_e(d["points"])}<i> / {_e(d["max"])}</i></b>'
        f'<div class="bar"><i class="bg-{_heat(d["points"], d["max"])}" style="width:{100 * d["points"] // d["max"]}%"></i></div><p>{_e(d["detail"])}</p></a>'
        for d in risk["drivers"])
    third = [k for k, v in doc.get("connectors", {}).items() if v.get("external")]
    critical_secrets = sum(v["distinct_values"] for v in s["by_rule"].values()
                           if v["category"] == "credentials" and v["severity"] == "critical")
    hosts_total = len(doc.get("hosts", {})) + doc.get("hosts_omitted", 0)
    kpis = [(sev["critical"], "critical findings", "findings", "critical"), (sev["high"], "high findings", "findings", "high"),
            (critical_secrets, "secrets to rotate", "findings", ""), (s["users_at_risk"], f'of {t["users"]} users at risk', "users", ""),
            (len(third), "connectors", "connectors", ""), (hosts_total, "internet hosts called", "connectors", "")]
    kpi = "".join(f'<a class="kpi" href="#{_e(v)}"><b class="{_e(c)}">{_num(n)}</b><span>{_e(label)}</span></a>'
                  for n, label, v, c in kpis)

    def chips(keys) -> str:
        return "".join(f'<a class="chip agen" href="#agen">Agen.co {_e(MODULES[k]["name"])}</a>' for k in keys)

    actions = "".join(
        f'<div class="card act"><div class="n g">{i:02d}</div><div><span class="sev {_e(a["severity"])}">'
        f'{_e(a["severity"])}</span><h4>{_e(a["what"])}</h4><p>{_e(a["why"])}</p>'
        f'<div class="fix"><span class="tag">Fix now</span> {_e(a["now"])}</div>'
        f'<div class="fix"><span class="tag">Prevent</span> {chips(a["modules"])}</div></div>'
        f'<a class="ghost" href="#{_e(a["view"])}">Open &rarr;</a></div>'
        for i, a in enumerate(_actions(doc), 1)) or '<p class="mute">No action found.</p>'
    numbers = _module_numbers(doc)
    modules = "".join(
        f'<div class="mod"><span class="tag">{_e(m["kind"])}</span><h4>{_e(m["name"])}</h4>'
        f'<div class="num g">{_num(numbers[k][0])}<small>{_e(numbers[k][1])}</small></div>'
        f'<p class="gap">{_e(m["gap"])}</p><p>{_e(m["does"])}</p>'
        f'<a href="#{_e(numbers[k][2])}">See the findings &rarr;</a></div>'
        for k, m in MODULES.items() if numbers[k][0])
    top_cat = max((v["findings"] for v in s["by_category"].values()), default=1)
    def cat_row(k: str, v: dict) -> str:
        title = f'<a href="#findings">{_e(CATEGORY_TITLES.get(k, k))}</a>'
        if v["state"] != "found":
            return (f'<div class="catrow"><div class="row">{title}'
                    f'<span class="mute">{_e(_state_copy(v, doc["model"], k))}</span></div></div>')
        return (f'<div class="catrow"><div class="row">{title}'
                f'<span>{_sev(v["worst"])} &nbsp;<b>{_num(v["findings"])}</b> findings · {_e(v["users"])} users · '
                f'{_e(_state_copy(v, doc["model"], k))}</span></div>'
                f'<div class="bar"><i class="bg-{_e(v["worst"])}" style="width:{max(2, 100 * v["findings"] // top_cat)}%"></i></div>'
                f"</div>")
    cats = "".join(cat_row(k, v) for k, v in s["by_category"].items())
    key_rows = [[_sev(v["severity"]), _e(rule_title(k)), _num(v["findings"]), _num(v["distinct_values"]), _e(v["users"]),
                 f'<a href="#rule-{_e(k)}">Open</a>'] for k, v in list(s["by_rule"].items())[:8]]
    top_users = [[_e(k), f'<span class="critical">{_e(v["critical"])}</span>', f'<span class="high">{_e(v["high"])}</span>',
                  _e(v["findings"])] for k, v in list(s["by_user"].items())[:6]]
    top_conn = [[_e(k), f'<code>{_e(v["server"])}</code>', _num(v["calls"]), _e(len(v["users"]))]
                for k, v in doc.get("connectors", {}).items() if v.get("external")][:6]
    months = list(s["by_month"].items())[-18:]
    peak = max((sum(c.values()) for _, c in months), default=1)
    trend = "".join(
        "<div>" + "".join(f'<i class="bg-{name}" style="height:{100 * c.get(name, 0) / peak:.1f}%" '
                          f'title="{_e(m)}: {_e(c.get(name, 0))} {name}"></i>' for name in ("low", "medium", "high", "critical"))
        + f"<span>{_e(m[2:])}</span></div>" for m, c in months)
    trend = f'<div class="months">{trend}</div>' if months else '<p class="mute">No dated findings.</p>'

    by_rule_rows: dict = {}
    shown = len(doc["findings"]) - doc["html_findings_omitted"]  # the HTML shows the first ones; the JSON holds all
    for f in doc["findings"][:shown]:
        by_rule_rows.setdefault(f["rule_id"], []).append(f)
    rules_html = ""
    for k, v in s["by_rule"].items():
        rows = []
        for f in by_rule_rows.get(k, [])[:200]:
            conv = f'<code>{_e(f["conversation_id"][:13])}</code>'
            if lab:
                conv = f'<a href="forensic/c/{_e(file_id(f["source"], f["conversation_id"]))}.html">Open conversation</a>'
            mask = f'<code>{_e(f["mask"])}</code>'
            if f["detector"] == "model":
                mask = _e(model_finding_text(f, doc["model"]))
            rows.append([_e(f["user"]), _e(f["timestamp"][:10]), _e(f["role"].replace("_", " ")),
                         f'<code>{_e(f["tool_name"])}</code>', _e(f["count"]), mask, conv])
        more = v["findings"] - len(rows)
        rules_html += (f'<details id="rule-{_e(k)}"><summary>{_sev(v["severity"])} &nbsp;{_e(rule_title(k))} · '
                       f'{_num(v["findings"])} findings · {_num(v["distinct_values"])} distinct · {_e(v["users"])} users'
                       f"</summary>" + _table(["User", "Date", "Where", "Tool", "Count", "Mask", "Conversation"], rows)
                       + (f'<p class="mute">{_num(more)} more findings are in findings.json.</p>' if more > 0 else "")
                       + "</details>")
    secrets = [[_e(rule_title(k)), _e(v["distinct_values"]), _e(v["occurrences"]), _who(v["users"])]
               for k, v in s["secrets"].items()]
    users = [[_e(k), f'<span class="critical">{_e(v["critical"])}</span>', f'<span class="high">{_e(v["high"])}</span>',
              _e(v["findings"]), _e(", ".join(CATEGORY_TITLES.get(c, c) for c in v["categories"]))]
             for k, v in s["by_user"].items()]
    plan = [[_e(a["horizon"]), _e(a["category"]), _e(a["action"]),
             f'<span class="g">{_e(a.get("module", ""))}</span>', _e(a["because"])] for a in doc["plan"]]
    mcp = [[_e(k), _e(v["calls"]), _e(v["users"]), _e(v["configured_on"]), f'<code>{_e(v["target"])}</code>']
           for k, v in sorted(doc["mcp_servers"].items(), key=lambda kv: -kv[1]["calls"])]
    tools = [[f"<code>{_e(k)}</code>", _e(v)] for k, v in list(doc["tools"].items())[:20]]
    connectors = [[_e(k) + ("" if v.get("external") else ' <span class="mute">(product tool)</span>'),
                   f'<code>{_e(v["server"])}</code>', _num(v["calls"]), _who(v["users"]),
                   "<br>".join(f"<code>{_e(tn)}</code>: {_e(n)}" for tn, n in list(v["tools"].items())[:5]),
                   _e(v["first"][:10]), _e(v["last"][:10])] for k, v in doc.get("connectors", {}).items()]
    hosts = [[f"<code>{_e(k)}</code>", _num(v["calls"]), _who(v["users"]),
              ", ".join(f"<code>{_e(tn)}</code>" for tn in list(v["tools"])[:3]), _e(v["first"][:10]), _e(v["last"][:10])]
             for k, v in doc.get("hosts", {}).items()]
    hosts_more = (f'<p class="mute">{_e(doc["hosts_omitted"])} more hosts are not shown.</p>'
                  if doc.get("hosts_omitted") else "")
    stats = [[_e(name), _e(st["files_read"]), _e(st["conversations"]), _e(st["records"]),
              _e(sum(st["skipped"].values())), _e(sum(st["unrecognized"].values())),
              _e(", ".join(f"{k} ({v})" for k, v in st["unrecognized"].items()) or "none")]
             for name, st in doc["read_stats"].items()]
    unrecognized = sum(sum(st["unrecognized"].values()) for st in doc["read_stats"].values())
    warn = (f'<div class="note"><b>{_e(unrecognized)} items had a shape that the reader does not know.</b> '
            'They were not scanned. See <a href="#coverage">Coverage</a>.</div>') if unrecognized else ""
    limits = [w for st in doc["read_stats"].values() for w in st.get("warnings", [])]
    if doc["totals"]["truncated_records"]:
        limits.append(f'{doc["totals"]["truncated_records"]} records were longer than the scan limit. '
                      "Only their first part was scanned.")
    cut = doc["model"].get("cut", 0)
    if cut:
        limits.append(f"{_plural(cut, 'user message')} {'was' if cut == 1 else 'were'} cut for the local model "
                      f"(over {model_lib.MAX_CHUNKS} chunks or {model_lib.MAX_CHARS:,} characters). The local "
                      "model did not read the text after the cut.")
    if doc.get("placeholders_ignored"):
        limits.append(f'{doc["placeholders_ignored"]} secret matches looked like documentation placeholders. '
                      "They are not counted.")
    limits_html = ('<div class="note"><b>The input has limits. The counts cover only what was read.</b><ul>'
                   + "".join(f"<li>{_e(w)}</li>" for w in limits) + "</ul></div>") if limits else ""
    omitted = (f'<p class="mute">{_e(doc["html_findings_omitted"])} more findings are in findings.json.</p>'
               if doc["html_findings_omitted"] else "")
    model_note = f'Local model: {_e(doc["coverage"]["model"])}' if not doc["model"]["enabled"] else \
        _e(doc["coverage"]["model"])
    lab_note = ('<div class="note"><b>Forensic lab.</b> Each finding opens in its conversation: '
                '<a href="forensic/index.html">forensic/index.html</a>. Tool calls with user, time and URL: '
                '<a href="forensic/connectors.html">forensic/connectors.html</a>. Those pages hold prompt text '
                "and secrets. Keep them on this machine.</div>") if lab else ""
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
        gate_html = ('<h2 style="margin-top:36px">Local model quality check</h2>'
                     f'<p class="sub">Each label was checked on {gate_set}. Precision and recall show the '
                     "95% interval where the set is large enough. A label that does not pass is not covered.</p>"
                     + _table(["Category", "Precision", "Recall", "Positives (n_pos)", "Flagged (n_flagged)", "Gate"],
                              gate_rows))
    score_rows = [[_e(d["name"]), f'{_e(d["points"])} / {_e(d["max"])}', _e(d["detail"])] for d in risk["drivers"]]
    back = '<p class="back"><a href="#overview">&larr; Overview</a></p>'
    level_line = {"critical": "Act this week.", "high": "Act this month.", "medium": "Plan the controls.",
                  "low": "Keep the controls."}[risk["level"]]
    mark = logo()
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AgenScan: AI usage risk assessment</title>
<style>{font_css()}{CSS}</style></head><body>
<nav><a class="brand" href="#overview">{mark}<span>AgenScan</span></a>
<a class="tab" href="#overview">Overview</a><a class="tab" href="#findings">Findings</a>
<a class="tab" href="#users">Users</a><a class="tab" href="#connectors">Connectors</a>
<a class="tab" href="#plan">Plan</a><a class="tab" href="#coverage">Coverage</a>
<a class="cta" href="#agen">Close the gaps with Agen.co</a></nav>
<main>
<section id="overview">
<div class="hero lvl-{_e(risk["level"])}"><div>
<p class="eyebrow">AI usage risk assessment · {_e(doc["generated_at"][:10])}</p>
<h1>Your AI risk is <em>{_e(risk["level"])}</em>.<br>{_e(level_line)}</h1>
<p class="lead">AgenScan read what your people and their assistants sent to AI. It found
{_num(sev["critical"])} critical and {_num(sev["high"])} high findings, and {_num(len(third))} connectors that give
assistants access to your systems.</p>
<p class="scopenote mute">{_e(_scope_line(doc))}</p>
<div class="scope"><div><b>{_num(t["users"])}</b><span>users</span></div>
<div><b>{_num(t["conversations"])}</b><span>conversations</span></div>
<div><b>{_num(t["records"])}</b><span>records scanned</span></div></div>
<a class="cta" href="#actions">See what to do first</a> &nbsp; <a class="ghost" href="#findings">Open the findings</a>
</div>
<div class="dialbox">{dial}<span class="pill" style="color:{color};background:color-mix(in srgb,{color} 14%,transparent)">{_e(risk["level"])} risk</span>
<a class="mute" style="font-size:13px" href="#coverage">How the score is built</a></div>
</div>{warn}
<div class="g4">{drivers}</div>
<div class="kpis">{kpi}</div>

<section class="band" id="actions"><p class="eyebrow">Action plan</p><h2>Do this first</h2>
<p class="sub">Each action has a fix for now, and the Agen.co control that stops it from happening again.</p>
{actions}<p><a href="#plan">Full remediation plan &rarr;</a></p></section>

<section class="band" id="agen"><p class="eyebrow">From a picture to control</p>
<h2>The scan shows the exposure. <span class="g">Agen.co controls it.</span></h2>
<p class="sub">This scan is a picture of one moment: it shows what already left. Agen.co works on each prompt and
each tool call, before the data leaves. Each module below closes one gap that this scan found.</p>
<div class="g3">{modules}</div></section>

<section class="band"><p class="eyebrow">Exposure</p><h2>Where the risk is</h2>
<div class="g2" style="margin-top:18px"><div class="card"><h3>Risk by category</h3>{cats}</div>
<div class="card"><h3>Findings by month</h3>{trend}</div></div>
<div class="card" style="margin-top:14px"><h3>Key findings</h3>
{_table(["Severity", "Detector", "Findings", "Distinct values", "Users", ""], key_rows)}
<p><a href="#findings">All findings &rarr;</a></p></div>
<div class="g2" style="margin-top:14px">
<div class="card"><h3>Users with the most risk</h3>{_table(["User", "Critical", "High", "All"], top_users)}
<p><a href="#users">All users &rarr;</a></p></div>
<div class="card"><h3>Most used connectors</h3>{_table(["Connector", "Server", "Calls", "Users"], top_conn)}
<p><a href="#connectors">All connectors and hosts &rarr;</a></p></div></div></section>
{lab_note}
<div class="note"><b>Coverage.</b> Rules: {_e(doc["coverage"]["rules"])}. {model_note}
This file holds counts, IDs and masked values. It holds no prompt text. <a href="#coverage">Details</a></div>

<div class="final"><p class="eyebrow">Next step</p><h2>Run the scan again with <span class="g">controls in place</span>.</h2>
<p>Agen.co gives each AI action an owner, a policy and a record. Put the controls in place, run AgenScan again,
and compare the counts.</p><a class="cta" href="{_e(SITE)}" rel="noopener noreferrer">Talk to Agen.co</a></div>
</section>

<section class="view" id="findings">{back}<p class="eyebrow">Drill-down</p><h2>Findings</h2>
<p class="sub">Open a detector to see each finding: the user, the date, the place and a mask of the value.</p>
{lab_note}{rules_html or '<p class="mute">None found.</p>'}{omitted}
<h2 style="margin-top:36px">Exposed secrets to rotate</h2>
{_table(["Secret type", "Distinct values", "Occurrences", "Users"], secrets)}</section>

<section class="view" id="users">{back}<p class="eyebrow">Drill-down</p><h2>Users</h2>
<p class="sub">{_e(s["users_at_risk"])} of {_e(t["users"])} users have a critical or high finding.</p>
{_table(["User", "Critical", "High", "All", "Categories"], users)}{lab_note}</section>

<section class="view" id="connectors">{back}<p class="eyebrow">Drill-down</p><h2>Connectors and internet hosts</h2>
<p class="sub">Each row is one connector: its server, who used it, and when.</p>
{_table(["Connector", "Server", "Calls", "Users", "Top tools", "First", "Last"], connectors)}
<h2 style="margin-top:36px">Internet hosts in the tool calls</h2>
<p class="sub">Hosts from the URLs that the assistant put in a tool call, for example a web fetch or a
browser step. Only the host is shown here.</p>
{_table(["Host", "Calls", "Users", "Tools", "First", "Last"], hosts)}{hosts_more}
<h2 style="margin-top:36px">MCP servers on devices</h2>
{_table(["Server", "Tool calls", "Users", "Configured on", "Target"], mcp)}
<h2 style="margin-top:36px">Most used tools</h2>{_table(["Tool", "Calls"], tools)}{lab_note}</section>

<section class="view" id="plan">{back}<p class="eyebrow">Drill-down</p><h2>Remediation plan</h2>
<p class="sub">The fix for each area, and the Agen.co module that keeps it fixed.</p>
{_table(["When", "Area", "Action", "Agen.co module", "Because"], plan)}</section>

<section class="view" id="coverage">{back}<p class="eyebrow">Drill-down</p><h2>Coverage and method</h2>
<div class="note"><b>Coverage.</b> Rules: {_e(doc["coverage"]["rules"])}. {model_note}</div>{limits_html}{gate_html}
<h2 style="margin-top:36px">Input and parser coverage</h2>
{_table(["Input", "Files", "Conversations", "Records", "Skipped", "Unrecognized", "Unrecognized shapes"], stats)}
<h2 style="margin-top:36px">How the risk score is built</h2>
<p class="sub">The score is the sum of four drivers. It is a model of this tool, not a standard. A count driver
grows with the logarithm of the count, so that one large number does not hide the others. Levels: 0 to 24 low,
25 to 49 medium, 50 to 74 high, 75 to 100 critical. {_e(MODEL_MEDIUM)}</p>
{_table(["Driver", "Points", "From"], score_rows)}</section>

<footer>{mark}<span>AgenScan is open source, by Agen.co. It ran on this machine. It sent no data to Agen.co or to
any model provider.</span></footer></main></body></html>"""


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
