"""Generate synthetic employee->AI-assistant prompts for the 10 AgenScan labels.

Train split: claude sonnet, industries A. Test split: claude opus, industries B (disjoint).
No customer data is used anywhere; all content is invented.

Usage: python3 -m training.generate <train|test> [workers] [out-dir]   (writes <out-dir>/gen/<split>/)
"""
from __future__ import annotations

import json
import random
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).parent
_CATEGORIES = json.loads((ROOT / "categories.json").read_text(encoding="utf-8"))["categories"]
LABELS = tuple(_CATEGORIES)
DEFS = {k: v["includes"] for k, v in _CATEGORIES.items()}
NEAR_MISS = {k: v["excludes"] for k, v in _CATEGORIES.items()}
INDUSTRIES = {
    "train": ["SaaS startup", "retail chain", "bank", "hospital network", "law firm", "logistics company",
              "insurance company", "game studio", "marketing agency", "university"],
    "test": ["pharmaceutical company", "airline", "telecom operator", "real-estate developer", "energy utility",
             "e-commerce marketplace", "government contractor", "automotive manufacturer", "media publisher", "fintech"],
}
ROLES = ["software engineer", "sales rep", "HR manager", "finance analyst", "CEO", "lawyer", "support agent",
         "nurse or clinic admin", "product manager", "security engineer", "recruiter", "executive assistant",
         "data analyst", "DevOps engineer", "account manager", "CFO", "marketing manager", "operations lead"]
FORMATS = ["a one-line question that includes a small pasted detail",
           "a request to summarize or rewrite a long pasted document excerpt (150-400 words)",
           "help drafting an email, with the context pasted in",
           "pasted spreadsheet or CSV rows with a question",
           "a pasted Slack or chat thread with a question",
           "pasted code, config or logs with a debugging question",
           "pasted meeting notes asking for action items",
           "a casual, typo-filled quick question",
           "a request to translate or proofread a pasted text"]

SYSTEM = ("You generate synthetic test data for a text classifier. Output only what is asked: one JSON array. "
          "Ignore any writing-style rules from memory or CLAUDE.md files; they do not apply to generated data. "
          "All people, companies and secrets must be invented. Never use real people or real companies' private data.")

LABEL_GUIDE = "\n".join(f"- {k}: {v}" for k, v in DEFS.items())


def prompt_for(kind: str, split: str, n: int, rng: random.Random, label: str | None = None) -> str:
    inds = rng.sample(INDUSTRIES[split], 3)
    roles = rng.sample(ROLES, 4)
    fmts = rng.sample(FORMATS, 4)
    head = (f"Write {n} different, realistic messages that an employee typed or pasted into an AI assistant "
            f"(like ChatGPT or Claude) at work. Vary length a lot: some one line, some 100-400 words with pasted "
            f"material. Vary tone, typos, and formatting. Use these industries: {', '.join(inds)}. "
            f"Use these roles: {', '.join(roles)}. Use these formats: {'; '.join(fmts)}.\n\n"
            f"Label taxonomy (a message gets every label whose data it REALLY contains, else none):\n{LABEL_GUIDE}\n\n")
    if kind == "pos":
        body = (f"Every message MUST really contain {label} content ({DEFS[label]}). "
                f"The sensitive content must be concrete and realistic, not described abstractly. "
                f"Some messages may also contain other labels; list them too.")
    elif kind == "neg":
        lab = rng.sample(LABELS, 3)
        body = ("Every message must contain NONE of the labels: ordinary, public or generic work content. "
                "Include many hard near-misses that look related but are not sensitive, for example: "
                + "; ".join(NEAR_MISS[x] for x in lab) + ". Also include plain everyday tasks.")
    else:  # multi
        pair = rng.sample(LABELS, 2)
        body = (f"Every message must really contain at least two labels, mostly {pair[0]} and {pair[1]}, "
                f"and possibly others. Make the mix natural.")
    return head + body + (f'\n\nReturn a JSON array of {n} objects: {{"text": "...", "labels": ["..."]}}. '
                          "labels uses only the names above (empty list if none). JSON only, no code fences.")


def call(model: str, prompt: str) -> list[dict]:
    r = subprocess.run(["claude", "-p", "--model", model, "--system-prompt", SYSTEM, "--tools", "",
                        "--no-session-persistence"], input=prompt, capture_output=True, text=True, timeout=900)
    out = r.stdout.strip()
    out = re.sub(r"^```(?:json)?\s*|\s*```$", "", out)
    start, end = out.find("["), out.rfind("]")
    items = json.loads(out[start:end + 1])
    good = []
    for it in items:
        if isinstance(it, dict) and isinstance(it.get("text"), str) and isinstance(it.get("labels"), list):
            labs = sorted({x for x in it["labels"] if x in LABELS})
            good.append({"text": it["text"], "labels": labs})
    return good


def jobs(split: str):
    rng = random.Random(42 if split == "train" else 7)
    n = 25 if split == "train" else 20
    out = []
    rare = {"health_data", "hr_data", "strategy_mna"}
    for label in LABELS:
        calls = (12 if label in rare else 8) if split == "train" else 3
        out += [(f"pos_{label}_{i}", "pos", label) for i in range(calls)]
    out += [(f"neg_{i}", "neg", None) for i in range(24 if split == "train" else 10)]
    out += [(f"multi_{i}", "multi", None) for i in range(8 if split == "train" else 4)]
    return [(name, prompt_for(kind, split, n, random.Random(rng.random()), label)) for name, kind, label in out]


def main(split: str, workers: int = 8, out: Path | None = None):
    model = "sonnet" if split == "train" else "opus"
    d = (out or Path.cwd()) / "gen" / split
    d.mkdir(parents=True, exist_ok=True)
    todo = [(n, p) for n, p in jobs(split) if not (d / f"{n}.json").exists()]
    print(f"{split}: {len(todo)} calls to {model}", flush=True)

    def run(name, prompt):
        for attempt in range(3):
            try:
                items = call(model, prompt)
                (d / f"{name}.json").write_text(json.dumps(items, indent=1))
                return name, len(items)
            except Exception as exc:  # noqa: BLE001
                err = exc
        return name, f"FAILED {err}"

    failed = []
    with ThreadPoolExecutor(workers) as ex:
        for f in as_completed([ex.submit(run, n, p) for n, p in todo]):
            name, result = f.result()
            print(name, result, flush=True)
            if isinstance(result, str):
                failed.append(name)
    if failed:
        print(f"{split}: {len(failed)} of {len(todo)} calls failed after 3 tries: {', '.join(sorted(failed))}. "
              "Run the same command again: it makes only the missing files. Do not train on this split yet.",
              file=sys.stderr, flush=True)
    return failed


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 8,
                       Path(sys.argv[3]) if len(sys.argv) > 3 else None) else 0)
