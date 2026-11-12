"""Agen.co brand for the report: the logo, the fonts and the Agen.co modules that close each gap.

The report is one self-contained file. The logo and the fonts go inline. A
font file that is not in `agenscan/brand` is skipped: the report then uses
system fonts.
"""
from __future__ import annotations

import base64
import os
import re

HERE = os.path.join(os.path.dirname(__file__), "brand")
SITE = "https://agen.co"
FONTS = (("PP Neue Machina", 300, "PPNeueMachina-Light.woff2"), ("PP Neue Machina", 400, "PPNeueMachina-Regular.woff2"),
         ("PP Neue Montreal", 400, "PPNeueMontreal-Book.woff2"), ("PP Neue Montreal", 500, "PPNeueMontreal-Medium.woff2"))

# The Agen.co modules. `gap` says what the scan saw; `does` says what the module does about it.
MODULES = {
    "browser_shield": {
        "name": "Browser Shield", "kind": "DLP in the browser",
        "gap": "Secrets and personal data went into prompts.",
        "does": "Finds secrets and personal data in a prompt, in the browser. Blocks or masks them before they leave."},
    "endpoint_shield": {
        "name": "Endpoint Shield", "kind": "Control of coding agents",
        "gap": "Coding agents read keys, files and tool data on devices.",
        "does": "Sets what a coding agent on a device can read, run and send. Stops a secret before the agent sends it."},
    "mcp_gateway": {
        "name": "MCP Gateway", "kind": "One gateway for connectors",
        "gap": "Assistants call other systems through many connectors.",
        "does": "Puts each connector behind one gateway. Each call has a user identity, a policy and a record."},
    "discovery": {
        "name": "Discovery", "kind": "Inventory of AI agents and apps",
        "gap": "AI tools and connectors are in use with no owner.",
        "does": "Keeps a live inventory of the AI agents, AI apps and MCP servers in the organization, with their owners."},
    "ai_gateway": {
        "name": "AI Gateway", "kind": "Policy on model calls · Early Access",
        "gap": "Assistants call internet hosts and models with no policy.",
        "does": "Puts model calls behind one gateway, with a policy and a record for each call."},
    "threat_analyser": {
        "name": "Threat Analyser", "kind": "Assessment by Agen.co",
        "gap": "Findings need review before the organization can act.",
        "does": "The Agen.co team reviews the findings with you. Each finding becomes a detection rule and a playbook."},
}

# Which modules prevent the findings of a category from happening again.
CATEGORY_MODULES = {
    "credentials": ("browser_shield", "endpoint_shield"),
    "personal_data": ("browser_shield",), "financial_data": ("browser_shield",), "customer_data": ("browser_shield",),
    "health_data": ("browser_shield",), "hr_data": ("browser_shield",), "legal_contracts": ("browser_shield",),
    "strategy_mna": ("browser_shield",), "security_internals": ("browser_shield",),
    "source_code": ("endpoint_shield",),
}


def module_names(keys) -> str:
    return ", ".join(MODULES[k]["name"] for k in keys)


def logo() -> str:
    """The logo as inline SVG, or the name as text when the file is missing."""
    try:
        with open(os.path.join(HERE, "logo.svg"), encoding="utf-8") as fh:
            svg = fh.read()
    except OSError:
        return "<b>Agen.co</b>"
    svg = re.sub(r"<\?xml[^>]*\?>", "", svg)
    return re.sub(r'<svg width="\d+" height="\d+"', '<svg class="logo" role="img" aria-label="Agen.co"', svg, count=1)


def font_css() -> str:
    out = []
    for family, weight, name in FONTS:
        try:
            with open(os.path.join(HERE, name), "rb") as fh:
                data = base64.b64encode(fh.read()).decode("ascii")
        except OSError:
            continue
        out.append(f"@font-face{{font-family:'{family}';font-weight:{weight};font-display:swap;"
                   f"src:url(data:font/woff2;base64,{data}) format('woff2')}}")
    return "".join(out)
