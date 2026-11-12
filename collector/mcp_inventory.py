#!/usr/bin/env python3
"""List configured MCP servers. Writes names and targets only, never a secret.

Usage: mcp_inventory.py HOME OUT_DIR
Env and header VALUES are never read into the output. A URL keeps its scheme
and host only. An argument keeps its flag name only, never its value.
"""
import json
import os
import re
import sys
from urllib.parse import urlsplit, urlunsplit

PACKAGE = re.compile(r"^(@[a-z0-9][a-z0-9._-]{0,60}/[a-z0-9][a-z0-9._-]{0,80}|[a-z0-9][a-z0-9._-]{0,80})$")


def clean_url(url):
    """Scheme and host only. A path or a query can hold a key."""
    try:
        p = urlsplit(str(url))
        host = p.hostname or ""
        if not p.scheme or not host:
            return "[unreadable url]"
        if p.port:
            host = "%s:%s" % (host, p.port)
        return urlunsplit((p.scheme, host, "", "", ""))
    except ValueError:
        return "[unreadable url]"


def clean_args(args):
    """Flag names only, never a value. A positional value is dropped."""
    out = []
    for a in args if isinstance(args, list) else []:
        a = str(a)
        if a.startswith("-"):
            name = a.split("=", 1)[0]
            if re.match(r"^--?[A-Za-z][A-Za-z0-9-]{0,40}$", name):
                out.append(name)
    return out


def package_of(args):
    """The package that a launcher such as npx or uvx runs: the word `mcp` must be in its name."""
    for a in args if isinstance(args, list) else []:
        a = str(a).split("@latest")[0]
        if PACKAGE.match(a) and "mcp" in a and not a.startswith("-"):
            return a[:140]
    return ""


def servers_from(mapping):
    out = []
    if not isinstance(mapping, dict):
        return out
    for name, cfg in mapping.items():
        if not isinstance(cfg, dict):
            continue
        entry = {"name": str(name)[:100], "type": str(cfg.get("type") or ("http" if cfg.get("url") else "stdio"))}
        if cfg.get("url"):
            entry["url"] = clean_url(cfg["url"])
        if cfg.get("command"):
            entry["command"] = os.path.basename(str(cfg["command"]))[:100]
            entry["flags"] = clean_args(cfg.get("args"))
            package = package_of(cfg.get("args"))
            if package:
                entry["package"] = package
        for field in ("env", "headers", "http_headers", "env_http_headers"):
            if isinstance(cfg.get(field), dict):
                entry[field + "_names"] = sorted(str(k)[:60] for k in cfg[field])
        out.append(entry)
    return out


def load_json(path):
    try:
        with open(path, "rb") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def main():
    home, out_dir = sys.argv[1], sys.argv[2]
    found = {}
    doc = load_json(os.path.join(home, ".claude.json"))
    if isinstance(doc, dict):
        servers = servers_from(doc.get("mcpServers"))
        for proj in (doc.get("projects") or {}).values() if isinstance(doc.get("projects"), dict) else []:
            if isinstance(proj, dict):
                servers += servers_from(proj.get("mcpServers"))
        found["claude-code"] = servers
    for rel in ("Library/Application Support/Claude/claude_desktop_config.json",
                ".config/Claude/claude_desktop_config.json", "AppData/Roaming/Claude/claude_desktop_config.json"):
        doc = load_json(os.path.join(home, rel))
        if isinstance(doc, dict):
            found["claude-desktop"] = servers_from(doc.get("mcpServers"))
    doc = load_json(os.path.join(home, ".cursor", "mcp.json"))
    if isinstance(doc, dict):
        found["cursor"] = servers_from(doc.get("mcpServers"))
    try:
        import tomllib
        with open(os.path.join(home, ".codex", "config.toml"), "rb") as fh:
            found["codex"] = servers_from(tomllib.load(fh).get("mcp_servers"))
    except (ImportError, OSError, ValueError):
        pass
    os.makedirs(out_dir, exist_ok=True)
    for client, servers in found.items():
        seen, unique = set(), []
        for s in servers:
            key = json.dumps(s, sort_keys=True)
            if key not in seen:
                seen.add(key)
                unique.append(s)
        with open(os.path.join(out_dir, client + ".json"), "w") as fh:
            json.dump({"client": client, "servers": unique}, fh, indent=1)


if __name__ == "__main__":
    main()
