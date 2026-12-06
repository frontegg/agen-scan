"""Run the rules and the local model over records, and build the assessment."""
from __future__ import annotations

import hashlib
import math
import os
import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .llm import OllamaClassifier
from .records import MCP_SERVER, OUTBOUND_ROLES, TOOL_CALL, USER, Record
from .rules import CATEGORIES, CRITICAL, CREDENTIALS, HIGH, LOW, MEDIUM, RULES, SEVERITIES, SOURCE_CODE, Scanner

SENSITIVITY_TO_SEVERITY = {"high": HIGH, "medium": MEDIUM, "low": LOW}
RANK = {s: i for i, s in enumerate(SEVERITIES)}
# The categories that have a rule check. `source_code` comes from the code-block check, not from RULES.
RULE_CATEGORIES = frozenset(r.category for r in RULES) | {SOURCE_CODE}


@dataclass
class Finding:
    detector: str  # rule | model
    rule_id: str
    category: str
    severity: str
    source: str
    user: str
    conversation_id: str
    role: str
    count: int = 1
    mask: str = ""
    value_hash: str = ""
    tool_name: str = ""
    timestamp: str = ""


@dataclass
class Conversation:
    key: tuple
    user: str
    source: str
    project: str = ""
    user_chars: int = 0
    last: str = ""
    user_text: list = field(default_factory=list)


@dataclass
class Result:
    findings: list
    records: int
    conversations: int
    users: int
    by_source: Counter
    tools: Counter
    mcp_servers: dict
    model: dict
    truncated_records: int
    connectors: dict = field(default_factory=dict)
    hosts: dict = field(default_factory=dict)
    placeholders: int = 0


def mcp_server_of(tool_name: str) -> Optional[str]:
    """`mcp__<server>__<tool>` is how Claude names an MCP tool call."""
    if tool_name.startswith("mcp__"):
        parts = tool_name.split("__")
        if len(parts) >= 3:
            return parts[1]
    return None


BUILT_IN = "Claude built-in tools"
URL_RE = re.compile(r"https?://[^\s\"'<>\\)\]}]{4,2000}")
MAX_URLS_PER_CALL = 20


def connector_of(rec: Record) -> str:
    """The connector that owns a tool call: the export names it, or the tool name holds it."""
    if rec.connector:
        return rec.connector
    server = mcp_server_of(rec.tool_name)
    if server:
        return server
    if ":" in rec.tool_name:
        return rec.tool_name.rsplit(":", 1)[0]
    return BUILT_IN


def short_tool(rec: Record) -> str:
    """The tool name without the connector, and the inner tool of a gateway call."""
    tool = rec.tool_name.rsplit(":", 1)[-1] if ":" in rec.tool_name else rec.tool_name
    return f"{tool} > {rec.inner_tool}" if rec.inner_tool else tool


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def urls_in(text: str) -> list[str]:
    """The distinct URLs in the input of a tool call, in order."""
    seen: dict[str, None] = {}
    for url in URL_RE.findall(text[:200_000]):
        seen.setdefault(url.rstrip(".,;"), None)
        if len(seen) >= MAX_URLS_PER_CALL:
            break
    return list(seen)


def _seen(entry: dict, user: str, when: str) -> None:
    entry["calls"] += 1
    entry["users"].add(user)
    if when:
        entry["first"] = min(entry["first"] or when, when)
        entry["last"] = max(entry["last"], when)


def file_id(source: str, conversation_id: str) -> str:
    """The file name of a conversation page in the forensic lab.

    A clean id stays as it is. When sanitizing or the length cap changed it, 8 hex characters of the id's
    SHA-256 are added, so `a/b` and `a_b` (or two long ids with one prefix) get different pages. A clean id that
    already ends like a suffix (`-` and 8 hex) gets one too, so it cannot take a changed id's name."""
    original = f"{source}-{conversation_id}"
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", original)[:120]
    if safe != original or re.search(r"-[0-9a-f]{8}$", safe):
        safe += "-" + hashlib.sha256(original.encode("utf-8", "surrogatepass")).hexdigest()[:8]
    return safe


def finding_sort_key(f: Finding) -> tuple:
    """A total order: `value_hash` is last, so only findings that differ in nothing else change order between runs."""
    return (RANK[f.severity], f.category, f.user, f.source, f.conversation_id, f.role, f.rule_id, f.mask,
            f.timestamp, f.value_hash)


def pseudonym(user: str, key: bytes) -> str:
    return "user-" + hashlib.sha256(key + user.encode()).hexdigest()[:10]


def analyze(records: Iterable[Record], classifier: Optional[OllamaClassifier] = None,
            llm_max: int = 300, pseudonymize: bool = False, progress=None,
            hash_key: Optional[bytes] = None) -> Result:
    # No key: a random one that lives in memory only, so hashes cannot be reversed or linked across reports.
    key = hash_key if hash_key is not None else os.urandom(32)
    scanner = Scanner(key)
    findings: dict[tuple, Finding] = {}
    conversations: dict[tuple, Conversation] = {}
    users: set = set()
    by_source: Counter = Counter()
    tools: Counter = Counter()
    mcp_servers: dict = defaultdict(lambda: {"calls": 0, "users": set(), "configured_on": set(), "target": ""})
    connectors: dict = defaultdict(lambda: {"calls": 0, "users": set(), "tools": Counter(), "server": "",
                                            "first": "", "last": "", "external": False})
    hosts: dict = defaultdict(lambda: {"calls": 0, "users": set(), "tools": Counter(), "first": "", "last": ""})
    total = 0

    def name(u: str) -> str:
        return pseudonym(u, key) if pseudonymize else u

    for rec in records:
        total += 1
        user = name(rec.user)
        users.add(user)
        by_source[rec.source] += 1
        if rec.role == MCP_SERVER:
            entry = mcp_servers[rec.tool_name]
            entry["configured_on"].add(user)
            entry["target"] = entry["target"] or rec.text
            continue
        ckey = (rec.source, rec.conversation_id)
        conv = conversations.get(ckey)
        if conv is None:
            conv = conversations[ckey] = Conversation(ckey, user, rec.source, rec.project)
        conv.last = max(conv.last, rec.timestamp)
        if rec.role == TOOL_CALL and rec.tool_name:
            tools[rec.tool_name] += 1
            server = mcp_server_of(rec.tool_name)
            if server:
                mcp_servers[server]["calls"] += 1
                mcp_servers[server]["users"].add(user)
            entry = connectors[connector_of(rec)]
            _seen(entry, user, rec.timestamp)
            entry["tools"][short_tool(rec)] += 1
            entry["server"] = entry["server"] or host_of(rec.server_url)
            # A tool of the product itself has no server and no connector prefix in its name.
            entry["external"] = entry["external"] or bool(rec.server_url or server or ":" in rec.tool_name)
            for host in {host_of(u) for u in urls_in(rec.text)} - {""}:
                _seen(hosts[host], user, rec.timestamp)
                hosts[host]["tools"][rec.tool_name] += 1
        if rec.role == USER:
            conv.user_chars += len(rec.text)
            if classifier is not None and sum(len(t) for t in conv.user_text) < classifier.max_chars:
                conv.user_text.append(rec.text[: classifier.max_chars])
        if rec.role not in OUTBOUND_ROLES:
            continue  # assistant output is not data that the organization sent
        for m in scanner.scan(rec.text):
            fkey = (rec.source, rec.conversation_id, rec.role, m.rule_id, m.value_hash)
            f = findings.get(fkey)
            if f:
                f.count += 1
            else:
                findings[fkey] = Finding("rule", m.rule_id, m.category, m.severity, rec.source, user,
                                         rec.conversation_id, rec.role, 1, m.mask, m.value_hash,
                                         rec.tool_name, rec.timestamp)
        if rec.role == USER and scanner.looks_like_code(rec.text):
            fkey = (rec.source, rec.conversation_id, rec.role, "source_code_block", "")
            f = findings.get(fkey)
            if f:
                f.count += 1
            else:
                findings[fkey] = Finding("rule", "source_code_block", SOURCE_CODE, LOW, rec.source, user,
                                         rec.conversation_id, rec.role, 1, "", "", "", rec.timestamp)

    model = {"enabled": classifier is not None, "model": getattr(classifier, "model", ""),
             "eligible": 0, "classified": 0, "invalid": 0, "errors": 0, "flagged": 0,
             "context_overflow": 0}
    if classifier is not None:
        eligible = [c for c in conversations.values() if c.user_chars >= 80]
        model["eligible"] = len(eligible)
        # Largest and newest first: more text sent means more exposure.
        eligible.sort(key=lambda c: (c.user_chars, c.last), reverse=True)
        chosen = eligible[:llm_max]
        for i, conv in enumerate(chosen, 1):
            if progress:
                progress(i, len(chosen))
            result = classifier.classify("\n\n".join(conv.user_text))
            if result is None:
                continue
            model["classified"] += 1
            severity = SENSITIVITY_TO_SEVERITY.get(result.sensitivity)
            if not result.labels or severity is None:
                continue
            model["flagged"] += 1
            for label in result.labels:
                fkey = (conv.source, conv.key[1], USER, "model:" + label, "")
                findings[fkey] = Finding("model", "model:" + label, label, severity, conv.source, conv.user,
                                         conv.key[1], USER, 1, "", "", "", conv.last)
        model["invalid"], model["errors"] = classifier.invalid, classifier.errors
        model["context_overflow"] = classifier.context_overflow

    servers = {k: {"calls": v["calls"], "users": len(v["users"]), "configured_on": len(v["configured_on"]),
                   "target": v["target"]} for k, v in mcp_servers.items()}
    ordered = sorted(findings.values(), key=finding_sort_key)
    def flat(table: dict) -> dict:
        return {k: {**v, "users": sorted(v["users"]), "tools": dict(v["tools"].most_common(8))}
                for k, v in sorted(table.items(), key=lambda kv: -kv[1]["calls"])}

    return Result(ordered, total, len(conversations), len(users), by_source, tools, servers, model,
                  scanner.truncated, flat(connectors), flat(hosts), scanner.placeholders)


def _model_state(result: Result) -> tuple[str, Optional[str]]:
    """What the Ollama run says about a category that has no model finding: (value, reason)."""
    model = result.model
    if not model["enabled"]:
        return "not_scanned", "off"
    if model["classified"] < model["eligible"]:
        return "sampled", None
    return "none_found", None


def _category_state(category: str, found: dict, result: Result) -> tuple[str, dict, Optional[str]]:
    """The state, the per-detector values and the reason of one category row."""
    detectors: dict = {}
    reason = None
    if category in RULE_CATEGORIES:
        detectors["rule"] = "none_found"
    if category != CREDENTIALS:  # credentials is rules-only by design
        detectors["model"], reason = _model_state(result)
    for detector in found:  # a finding always makes its detector "found", in any category
        detectors[detector] = "found"
    if detectors.get("model") == "found":
        reason = None
    values = set(detectors.values())
    for state in ("found", "sampled", "not_scanned"):
        if state in values:
            return state, detectors, reason if "not_scanned" in values else None
    return "none_found", detectors, None


def summarize(result: Result) -> dict:
    """Aggregates for the report. Counts and IDs only."""
    by_sev = Counter(f.severity for f in result.findings)
    by_cat: dict = defaultdict(lambda: {"findings": 0, "users": set(), "conversations": set(), "worst": LOW,
                                        "rules": Counter()})
    detected: dict = defaultdict(set)
    by_user: dict = defaultdict(lambda: {"findings": 0, "critical": 0, "high": 0, "categories": set()})
    secrets: dict = defaultdict(lambda: {"distinct": set(), "users": set(), "occurrences": 0})
    for f in result.findings:
        c = by_cat[f.category]
        c["findings"] += 1
        c["users"].add(f.user)
        c["conversations"].add((f.source, f.conversation_id))
        c["rules"][f.rule_id] += 1
        detected[f.category].add(f.detector)
        if RANK[f.severity] < RANK[c["worst"]]:
            c["worst"] = f.severity
        u = by_user[f.user]
        u["findings"] += 1
        u["categories"].add(f.category)
        if f.severity in (CRITICAL, HIGH):
            u[f.severity] += 1
        if f.category == "credentials" and f.detector == "rule":
            s = secrets[f.rule_id]
            s["distinct"].add(f.value_hash)
            s["users"].add(f.user)
            s["occurrences"] += f.count
    by_rule: dict = defaultdict(lambda: {"findings": 0, "users": set(), "distinct": set(), "occurrences": 0,
                                         "severity": LOW, "category": ""})
    by_month: dict = defaultdict(Counter)
    at_risk = set()
    for f in result.findings:
        r = by_rule[f.rule_id]
        r["findings"] += 1
        r["users"].add(f.user)
        r["distinct"].add(f.value_hash or (f.source, f.conversation_id))
        r["occurrences"] += f.count
        r["severity"], r["category"] = f.severity, f.category
        if f.timestamp[:7]:
            by_month[f.timestamp[:7]][f.severity] += 1
        if f.severity in (CRITICAL, HIGH):
            at_risk.add(f.user)
    # Rows with findings first (worst, then most findings); then the rows with none, in CATEGORIES order.
    found = sorted(by_cat.items(), key=lambda kv: (RANK[kv[1]["worst"]], -kv[1]["findings"]))
    others = [c for c in CATEGORIES if c not in by_cat]
    by_category = {}
    for k, v in found:
        state, detectors, reason = _category_state(k, detected[k], result)
        by_category[k] = {"findings": v["findings"], "users": len(v["users"]),
                          "conversations": len(v["conversations"]), "worst": v["worst"],
                          "rules": dict(v["rules"]), "state": state, "detectors": detectors, "reason": reason}
    for k in others:
        state, detectors, reason = _category_state(k, set(), result)
        by_category[k] = {"findings": 0, "users": 0, "conversations": 0, "worst": None, "rules": {},
                          "state": state, "detectors": detectors, "reason": reason}
    return {
        "by_rule": {k: {"findings": v["findings"], "users": len(v["users"]), "distinct_values": len(v["distinct"]),
                        "occurrences": v["occurrences"], "severity": v["severity"], "category": v["category"]}
                    for k, v in sorted(by_rule.items(), key=lambda kv: (RANK[kv[1]["severity"]], -kv[1]["findings"]))},
        "by_month": {m: dict(c) for m, c in sorted(by_month.items())},
        "users_at_risk": len(at_risk),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "by_category": by_category,
        "by_user": {k: {"findings": v["findings"], "critical": v["critical"], "high": v["high"],
                        "categories": sorted(v["categories"])}
                    for k, v in sorted(by_user.items(),
                                       key=lambda kv: (-kv[1]["critical"], -kv[1]["high"], -kv[1]["findings"]))},
        "secrets": {k: {"distinct_values": len(v["distinct"]), "users": sorted(v["users"]),
                        "occurrences": v["occurrences"]} for k, v in secrets.items()},
    }


LEVELS = ((75, "critical"), (50, "high"), (25, "medium"), (0, "low"))


def risk_score(summary: dict, result: Result) -> dict:
    """A score from 0 to 100, built from four drivers. It is a model of this tool, not a standard."""
    def log_points(n: int, weight: float, cap: int) -> int:
        return min(cap, round(weight * math.log2(1 + n)))

    rules = summary["by_rule"].values()
    secrets = sum(r["distinct_values"] for r in rules if r["category"] == "credentials" and r["severity"] == CRITICAL)
    sensitive = sum(r["findings"] for r in rules
                    if r["category"] != "credentials" and r["severity"] in (CRITICAL, HIGH))
    share = summary["users_at_risk"] / result.users if result.users else 0.0
    third_party = sum(1 for c in result.connectors.values() if c["external"])
    drivers = [
        {"name": "Exposed secrets", "points": log_points(secrets, 6, 30), "max": 30, "view": "findings",
         "detail": f"{secrets} distinct critical secrets in prompts, files and tool data"},
        {"name": "Sensitive data", "points": log_points(sensitive, 4, 25), "max": 25, "view": "findings",
         "detail": f"{sensitive} high findings of personal, financial or other regulated data"},
        {"name": "Spread across users", "points": round(25 * share), "max": 25, "view": "users",
         "detail": f"{summary['users_at_risk']} of {result.users} users have a critical or high finding"},
        {"name": "Connector surface", "points": log_points(third_party, 4, 20), "max": 20, "view": "connectors",
         "detail": f"{third_party} connectors give the assistant access to other systems"},
    ]
    score = sum(d["points"] for d in drivers)
    return {"score": score, "level": next(name for floor, name in LEVELS if score >= floor), "drivers": drivers}
