"""The Agen.co modules that close each gap, and the Agen.co site.

`remediation.build_plan` names the modules of each category in findings.json (`plan[].module`).
The HTML report names no product: it shows the type of control (see `report.PREVENT`).
"""
from __future__ import annotations

SITE = "https://agen.co"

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

