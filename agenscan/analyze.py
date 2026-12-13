"""Run the rules and the local model over records, and build the assessment."""
from __future__ import annotations

import hashlib
import itertools
import math
import os
import re
import sys
import time
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from typing import Iterable, Optional

from . import classifier as model_lib  # the module, so a patched DISABLED_LABELS is read at run time
from .records import MCP_SERVER, OUTBOUND_ROLES, TOOL_CALL, USER, Record
from .rules import CATEGORIES, CRITICAL, CREDENTIALS, HIGH, LOW, MEDIUM, RULES, SEVERITIES, SOURCE_CODE, Scanner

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
    connector: str = ""  # the connector of the tool call or tool result (connector_of), "" for other places
    score: Optional[float] = None  # model findings: the max score of the label in the conversation
    # Model findings, forensic page only (not in findings.json): (record index, chunk index) of the max score.
    # The record index counts the records of the conversation in reader order, without MCP_SERVER records,
    # so it is the `#r<index>` anchor of the forensic conversation page.
    top: Optional[tuple] = None


@dataclass
class Conversation:
    key: tuple
    user: str
    source: str
    project: str = ""
    last: str = ""
    records: int = 0  # records of the conversation so far (the record index of the next one)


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
# The built-in tools of each product stay in their own bucket: ChatGPT's python or Codex's shell is not Claude.
BUILT_IN_OF_SOURCE = {"chatgpt_export": "ChatGPT built-in tools", "codex": "Codex built-in tools"}
URL_RE = re.compile(r"https?://[^\s\"'<>\\)\]}]{4,2000}")
MAX_URLS_PER_CALL = 20


BUILT_IN_BUCKETS = {BUILT_IN, *BUILT_IN_OF_SOURCE.values()}


def _external(rec: Record) -> bool:
    """A tool of the product itself has no server and no connector prefix in its name."""
    return bool(rec.server_url or mcp_server_of(rec.tool_name) or ":" in rec.tool_name)


def connector_of(rec: Record) -> str:
    """The connector that owns a tool call: the export names it, or the tool name holds it."""
    if rec.connector:
        return rec.connector
    server = mcp_server_of(rec.tool_name)
    if server:
        return server
    if ":" in rec.tool_name:
        return rec.tool_name.rsplit(":", 1)[0]
    return BUILT_IN_OF_SOURCE.get(rec.source, BUILT_IN)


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


def can_fire(classifier) -> bool:
    """True when at least one label can fire: covered and not in DISABLED_LABELS (design §4.3)."""
    return any(label not in model_lib.DISABLED_LABELS and classifier.gate[label]["gate"] == "covered"
               for label in CATEGORIES)


def _percentiles(values: list) -> dict:
    """{p50, p95} by the nearest-rank rule, or None values when there is no value."""
    if not values:
        return {"p50": None, "p95": None}
    ordered = sorted(values)
    return {f"p{p}": ordered[max(1, math.ceil(p / 100 * len(ordered))) - 1] for p in (50, 95)}


def _model_block(classifier, scorer, reason: Optional[str], user_records: int, seconds: dict) -> dict:
    """The findings.json `model` block (design §4.8). The same keys on every path."""
    from . import __version__  # read at run time
    loaded = classifier is not None
    info = model_lib.platform_info()
    numpy = sys.modules.get("numpy") if loaded else None
    labels = {}
    if loaded:
        labels = {name: {**classifier.gate[name], "threshold": classifier.thresholds[name]} for name in CATEGORIES}
    s = scorer
    return {
        "enabled": loaded, "agenscan": __version__,
        "agenscan_model": classifier.version if loaded else None,
        "manifest_sha256": classifier.manifest_sha256 if loaded else None,
        "gate_set": classifier.gate_set if loaded else None,
        "model_dir_used": False, "reason": reason, "labels": labels,
        # user_records == scored + empty + errors + skipped. `skipped`: user messages that the model did not
        # read: it did not run (see `reason`), or no category is covered in this version.
        "user_records": user_records, "scored": s.scored if s else 0, "empty": s.empty if s else 0,
        "errors": s.errors if s else 0, "skipped": 0 if s else user_records,
        "error_types": dict(s.error_types) if s else {},
        "cut": s.cut if s else 0, "chunks": s.chunks if s else 0,
        "tokens_per_record": _percentiles(s.tokens_per_record if s else []),
        "chunks_per_conversation": _percentiles(s.chunks_per_conversation if s else []),
        "seconds": seconds,
        "threads": {name: os.environ.get(name) for name in model_lib.THREAD_VARS},
        "threads_trusted": classifier.threads_trusted if loaded else None,
        "python": sys.version.split()[0],
        "numpy": getattr(numpy, "__version__", None) if numpy is not None else None,
        "blas": info["blas"] if loaded else None,
        "platform": info["platform"],
        "peak_rss_mb": model_lib.peak_rss_mb(),
    }


def analyze(records: Iterable[Record], classifier=None, pseudonymize: bool = False, progress=None,
            total: int = 0, hash_key: Optional[bytes] = None, model_reason: Optional[str] = None) -> Result:
    """Rules on every outbound record; the local model (a loaded `Classifier`) on every user message.

    `progress(done, total)` follows the user messages that the model read; `total` is their number.
    `model_reason` says why the model did not run (`off`, `not_installed`, `no_model_in_release`).
    """
    # No key: a random one that lives in memory only, so hashes cannot be reversed or linked across reports.
    key = hash_key if hash_key is not None else os.urandom(32)
    scanner = Scanner(key)
    scorer = model_lib.Scorer(classifier) if classifier is not None and can_fire(classifier) else None
    findings: dict[tuple, Finding] = {}
    conversations: dict[tuple, Conversation] = {}
    users: set = set()
    by_source: Counter = Counter()
    tools: Counter = Counter()
    mcp_servers: dict = defaultdict(lambda: {"calls": 0, "users": set(), "configured_on": set(), "target": ""})
    connectors: dict = defaultdict(lambda: {"calls": 0, "users": set(), "tools": Counter(), "server": "",
                                            "first": "", "last": "", "external": False})
    hosts: dict = defaultdict(lambda: {"calls": 0, "users": set(), "tools": Counter(), "first": "", "last": ""})
    # Tool uses: one call and its result. The connector of a use is decided after the last record, from the
    # call and the result together; the connector table and the connector of each finding follow it.
    uses: dict = {}
    anon = itertools.count()
    # finding key -> {use key or None: [hits, tool name, time of the first hit]}, in the order of the hits
    finding_uses: dict = defaultdict(dict)

    def count_use(conn: str, user: str, when: str, short: str, server: str, external: bool) -> None:
        entry = connectors[conn]
        _seen(entry, user, when)
        entry["tools"][short] += 1
        entry["server"] = entry["server"] or server
        entry["external"] = entry["external"] or external

    loose_results: dict = {}  # connector -> results with no call id (counted only if the connector has no call)

    def fixed(conn: str) -> tuple:
        """A use key whose connector cannot change (nothing to count at the end)."""
        key = ("fixed", conn)
        uses.setdefault(key, {"fixed": True, "conn": conn, "explicit": True, "named": ""})
        return key

    def call_use(rec: Record, user: str) -> tuple:
        if not rec.tool_use_id:  # no result can name another connector: count it now, keep nothing per call
            conn = connector_of(rec)
            count_use(conn, user, rec.timestamp, short_tool(rec), host_of(rec.server_url), _external(rec))
            return fixed(conn)
        key = (rec.source, rec.conversation_id, rec.tool_use_id)
        early = uses.get(key)
        if early is not None and early.get("call"):
            key = ("call", next(anon))  # the same id again: another use
            early = None
        uses[key] = {"call": True, "name": rec.tool_name, "short": short_tool(rec), "user": user,
                     "when": rec.timestamp, "conn": connector_of(rec), "explicit": bool(rec.connector),
                     "named": early["conn"] if early else "", "server": host_of(rec.server_url),
                     "external": _external(rec) or bool(early and early["external"])}
        return key

    def result_use(rec: Record, user: str):
        """The use of a tool result, or None. A result whose call is not in the input is a use of its own."""
        key = (rec.source, rec.conversation_id, rec.tool_use_id) if rec.tool_use_id else None
        u = uses.get(key) if key else None
        derived = connector_of(rec) if rec.tool_name else ""
        # The connector the result names: integration_name, a connector in its tool name, or its server's host.
        named = (rec.connector or (derived if derived and derived not in BUILT_IN_BUCKETS else "")
                 or host_of(rec.server_url))
        if u is not None and not u.get("fixed"):
            u["named"] = u["named"] or named
            u["server"] = u["server"] or host_of(rec.server_url)
            u["external"] = u["external"] or _external(rec)
            return key
        if key is None:
            # No call id: the result is never a use of its own (its call, if read, counted it). Its findings go
            # to the connector it names, or its tool's bucket. A connector with no call at the end counts these
            # results as its uses, so its findings still have a block.
            conn = named or derived
            if not conn:
                return None
            loose = loose_results.setdefault(conn, {"users": set(), "tools": Counter(), "first": "", "last": "",
                                                    "server": "", "external": False})
            loose["users"].add(user)
            loose["tools"][short_tool(rec) or "(result only)"] += 1
            if rec.timestamp:
                loose["first"] = min(loose["first"] or rec.timestamp, rec.timestamp)
                loose["last"] = max(loose["last"], rec.timestamp)
            loose["server"] = loose["server"] or host_of(rec.server_url)
            loose["external"] = loose["external"] or _external(rec)
            return fixed(conn)
        if not named:
            return fixed(derived) if derived else None
        uses[key] = {"call": False, "name": rec.tool_name, "short": short_tool(rec) or "(result only)", "user": user,
                     "when": rec.timestamp, "conn": named, "explicit": True, "named": "",
                     "server": host_of(rec.server_url), "external": _external(rec)}
        return key

    count = user_records = 0
    model_seconds = 0.0
    started = time.perf_counter()

    def name(u: str) -> str:
        return pseudonym(u, key) if pseudonymize else u

    for rec in records:
        count += 1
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
        index = conv.records
        conv.records += 1
        use_key = None
        if rec.role == TOOL_CALL and rec.tool_name:
            use_key = call_use(rec, user)
            tools[rec.tool_name] += 1
            server = mcp_server_of(rec.tool_name)
            if server:
                mcp_servers[server]["calls"] += 1
                mcp_servers[server]["users"].add(user)
            for host in {host_of(u) for u in urls_in(rec.text)} - {""}:
                _seen(hosts[host], user, rec.timestamp)
                hosts[host]["tools"][rec.tool_name] += 1
        if rec.role == USER:
            user_records += 1
            if scorer is not None:  # every user message, whatever its length (design §4.3)
                t0 = time.perf_counter()
                scorer.add(ckey, index, rec.text)
                model_seconds += time.perf_counter() - t0
                if progress:
                    progress(user_records, total)
        if rec.role not in OUTBOUND_ROLES:
            continue  # assistant output is not data that the organization sent
        if rec.role != TOOL_CALL and (rec.tool_name or rec.tool_use_id or rec.connector):
            use_key = result_use(rec, user)
        tool_name = (uses[use_key].get("name") if use_key else "") or rec.tool_name
        for m in scanner.scan(rec.text):
            fkey = (rec.source, rec.conversation_id, rec.role, m.rule_id, m.value_hash)
            if use_key or fkey in finding_uses:  # plain prompt and file findings keep nothing more
                hit = finding_uses[fkey].setdefault(use_key, [0, tool_name, rec.timestamp])
                hit[0] += 1
            f = findings.get(fkey)
            if f:
                f.count += 1
            else:
                findings[fkey] = Finding("rule", m.rule_id, m.category, m.severity, rec.source, user,
                                         rec.conversation_id, rec.role, 1, m.mask, m.value_hash,
                                         tool_name, rec.timestamp)
        if rec.role == USER and scanner.looks_like_code(rec.text):
            fkey = (rec.source, rec.conversation_id, rec.role, "source_code_block", "")
            f = findings.get(fkey)
            if f:
                f.count += 1
            else:
                findings[fkey] = Finding("rule", "source_code_block", SOURCE_CODE, LOW, rec.source, user,
                                         rec.conversation_id, rec.role, 1, "", "", "", rec.timestamp)

    if scorer is not None:
        t0 = time.perf_counter()
        scorer.finish()
        fired, maxes, top = scorer.fired(), scorer.max_scores(), scorer.top()
        model_seconds += time.perf_counter() - t0
        for ckey, labels in fired.items():
            conv = conversations[ckey]
            for label in labels:
                rule_id = "model:" + label
                # One finding per conversation and label; severity medium for every label (D4).
                findings[(ckey[0], ckey[1], USER, rule_id, "")] = Finding(
                    "model", rule_id, label, MEDIUM, conv.source, conv.user, ckey[1], USER, 1, "", "", "",
                    conv.last, score=maxes[ckey][CATEGORIES.index(label)], top=top[(ckey, label)])
    seconds = {"read": 0.0, "rules": round(time.perf_counter() - started - model_seconds, 3),
               "model": round(model_seconds, 3)}
    reason = None if classifier is not None else (model_reason or "off")
    model = _model_block(classifier, scorer, reason, user_records, seconds)

    servers = {k: {"calls": v["calls"], "users": len(v["users"]), "configured_on": len(v["configured_on"]),
                   "target": v["target"]} for k, v in mcp_servers.items()}
    # Decide the connector of each use: the call's own connector name wins, then the name its result gives,
    # then what the call's tool name says. Then count the uses and split each finding by connector.
    def final(u: dict) -> str:
        return u["conn"] if u["explicit"] or not u["named"] else u["named"]

    for u in uses.values():
        if not u.get("fixed"):
            count_use(final(u), u["user"], u["when"], u["short"], u["server"], u["external"])
    for conn, loose in loose_results.items():
        if conn not in connectors:  # results with no call id and no call at all: each one is a use
            connectors[conn] = {"calls": sum(loose["tools"].values()), "users": loose["users"],
                                "tools": loose["tools"], "server": loose["server"], "first": loose["first"],
                                "last": loose["last"], "external": loose["external"]}
    split: list = []
    for fkey, f in findings.items():
        hits = finding_uses.get(fkey)
        if not hits:
            split.append(f)
            continue
        rest = f.count - sum(n for n, _, _ in hits.values())  # hits with no tool, before the first tool hit
        if rest > 0:  # the finding's own tool and time are those of its first hit, a hit with no tool
            first = hits.pop(None, [0, f.tool_name, f.timestamp])
            hits = {None: [first[0] + rest, f.tool_name, f.timestamp], **hits}
        # One finding per connector: the same value in the tool data of two connectors is two findings. Each
        # copy keeps the tool and the time of its own first hit.
        by_conn: dict = {}
        for k, (n, tool, when) in hits.items():
            conn = final(uses[k]) if k is not None else ""
            first = by_conn.setdefault(conn, [0, tool, when])
            first[0] += n
        split += [replace(f, connector=conn, count=n, tool_name=tool, timestamp=when)
                  for conn, (n, tool, when) in by_conn.items()]
    ordered = sorted(split, key=finding_sort_key)
    def flat(table: dict) -> dict:
        return {k: {**v, "users": sorted(v["users"]), "tools": dict(v["tools"].most_common(8))}
                for k, v in sorted(table.items(), key=lambda kv: -kv[1]["calls"])}

    return Result(ordered, count, len(conversations), len(users), by_source, tools, servers, model,
                  scanner.truncated, flat(connectors), flat(hosts), scanner.placeholders)


def _model_value(category: str, found: set, model: dict) -> str:
    """detectors.model of one category, in the §4.8 order: not run, disabled after release, not covered, else."""
    if not model["enabled"]:
        return "not_scanned"
    if category in model_lib.DISABLED_LABELS:
        return "disabled"
    if model["labels"][category]["gate"] != "covered":
        return "not_covered"
    return "found" if "model" in found else "none_found"


def _category_state(category: str, found: set, result: Result) -> tuple[str, dict, Optional[str]]:
    """The state, the per-detector values and the reason of one category row (design §4.8)."""
    detectors: dict = {}
    if category in RULE_CATEGORIES:
        detectors["rule"] = "none_found"
    if category != CREDENTIALS:  # credentials is rules-only by design: no model key
        detectors["model"] = _model_value(category, found, result.model)
    for detector in found:  # a finding always makes its detector "found", in any category (credentials too)
        detectors[detector] = "found"
    reason = result.model["reason"] if detectors.get("model") == "not_scanned" else None
    values = set(detectors.values())
    if "found" in values:
        return "found", detectors, reason
    if values == {"none_found"}:
        return "none_found", detectors, reason
    if "rule" in detectors:  # the rules found nothing; the model did not check
        return "partial", detectors, reason
    return detectors["model"], detectors, reason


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
