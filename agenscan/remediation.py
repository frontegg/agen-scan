"""Remediation plan. Fixed text keyed on finding types; no model writes it."""
from __future__ import annotations

from .branding import CATEGORY_MODULES, module_names
from .rules import RULE_TITLES

NOW, MONTH, QUARTER = "Now (this week)", "Next 30 days", "Next 90 days"

# category -> list of (horizon, action)
PLAYBOOK = {
    "credentials": [
        (NOW, "Rotate every exposed secret listed in the secrets table. Treat each one as compromised."),
        (NOW, "Tell the named users. Ask them to delete the conversations that hold the secrets."),
        (MONTH, "Add secret detection before the prompt leaves the device or the browser, in block mode."),
        (MONTH, "Give developers a secrets manager path, so that a key is never pasted into a prompt."),
    ],
    "financial_data": [
        (NOW, "Check each payment card and bank finding with the data owner. Report it if your policy requires."),
        (MONTH, "Block payment card numbers and bank identifiers in prompts and uploads."),
    ],
    "personal_data": [
        (NOW, "Review the personal data findings with the privacy officer. Decide if a record is required."),
        (MONTH, "Set a rule: redact national IDs and bulk contact lists before they reach an assistant."),
        (QUARTER, "Set a retention period for assistant conversations. Indefinite retention raises exposure."),
    ],
    "source_code": [
        (MONTH, "Decide which repositories may go to which assistant. Write the decision down."),
        (MONTH, "Move developers to the organization-managed coding assistant. Stop use of personal accounts."),
    ],
    "customer_data": [
        (NOW, "Check the customer data findings against customer contracts and data processing terms."),
        (MONTH, "Limit customer records in prompts to the minimum. Prefer a governed connector to copy and paste."),
    ],
    "legal_contracts": [
        (MONTH, "Agree with the legal team which documents may go to an assistant. Privilege can be at risk."),
    ],
    "hr_data": [
        (MONTH, "Restrict HR material to a private project with a short retention period."),
    ],
    "health_data": [
        (NOW, "Review each health data finding with the privacy officer. Special rules apply to this data."),
    ],
    "strategy_mna": [
        (NOW, "Tell the owners of the material. Check insider-information duties where they apply."),
        (MONTH, "Restrict board and transaction material to named users and private projects."),
    ],
    "security_internals": [
        (MONTH, "Keep vulnerability and incident detail out of general assistants. Use a restricted workspace."),
    ],
}

GENERAL = [
    (MONTH, "Publish a short acceptable-use rule for AI assistants. Use the top three categories of this report."),
    (MONTH, "Review each MCP server and connector in the inventory. Remove the ones with no owner."),
    (QUARTER, "Run this scan again and compare the counts. A falling count shows that the controls work."),
]

CATEGORY_TITLES = {
    "credentials": "Credentials and secrets",
    "financial_data": "Financial data",
    "personal_data": "Personal data",
    "source_code": "Source code",
    "customer_data": "Customer data",
    "legal_contracts": "Legal and contracts",
    "hr_data": "HR data",
    "health_data": "Health data",
    "strategy_mna": "Strategy and M&A",
    "security_internals": "Security internals",
}


def build_plan(summary: dict, has_mcp: bool) -> list[dict]:
    """Return ordered actions. Each action names the category that caused it."""
    plan = []
    order = {NOW: 0, MONTH: 1, QUARTER: 2}
    for category, stats in summary["by_category"].items():
        if not stats["findings"]:
            continue
        for horizon, action in PLAYBOOK.get(category, []):
            plan.append({"horizon": horizon, "category": CATEGORY_TITLES.get(category, category),
                         "module": module_names(CATEGORY_MODULES.get(category, ())),
                         "action": action, "because": f"{stats['findings']} findings, {stats['users']} users, "
                                                       f"worst severity {stats['worst']}"})
    for horizon, action in GENERAL:
        if "MCP" in action and not has_mcp:
            continue
        module = "MCP Gateway, Discovery" if "MCP" in action else "Discovery" if "acceptable-use" in action else ""
        plan.append({"horizon": horizon, "category": "General", "module": module, "action": action,
                     "because": "baseline control"})
    plan.sort(key=lambda a: order[a["horizon"]])
    return plan


def rule_title(rule_id: str) -> str:
    if rule_id.startswith("model:"):
        return "Local model label: " + CATEGORY_TITLES.get(rule_id[6:], rule_id[6:])
    return RULE_TITLES.get(rule_id, rule_id)
