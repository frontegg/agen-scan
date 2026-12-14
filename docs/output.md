# The report

What the scan writes, how to read it, and how the risk score is built. Back to
the [README](../README.md).

- [Output files](#output-files)
- [report.html from the top](#reporthtml-from-the-top)
- [Drill-downs](#drill-downs)
- [What it detects](#what-it-detects)
- [The 10 categories](#the-10-categories)
- [Category states](#category-states)
- [The risk score](#the-risk-score)
- [Forensic lab](#forensic-lab)
- [Check that the result is right](#check-that-the-result-is-right)
- [Limits](#limits)

## Output files

| File | Holds prompt text? | Holds personal data? | Use |
|---|---|---|---|
| `report.html` | No | User names or emails, conversation IDs, connector names, internet hosts | The CISO dashboard |
| `report.md` | No | No: counts, categories, risk score and plan only | A ticket or an email |
| `findings.json` | No | Same as `report.html` | Other tools. Counts, masks, keyed hashes. `schema_version: 2`. |
| `forensic/` (with `--forensic`) | **Yes**, and unmasked secrets | Yes | Check one finding. Keep it on this computer. |

With `--pseudonymize-users`, user names and emails become pseudonyms and inputs
show as `<source>: input 1`, `input 2`. These stay in `report.html` and `findings.json`:
conversation IDs, connector names, internet hosts, the masks (two characters at
each end and the length) and the keyed hashes. An organization admin can map a
conversation ID back to its user in claude.ai. So a pseudonymized report is not
anonymous: judge what to share from this list.

`findings.json` also names, for each gap in the remediation plan, the Agen.co
product modules that close it (`plan[].module`). The HTML report names only
the type of control. The scan sends nothing to Agen.co.

## report.html from the top

`report.html` is one file with system fonts, no script and no external request.
It is light by default, dark when the system asks for it, and light in print.

1. The scan command (each input by its file or folder name only) and a run log.
2. The finding counts by severity, as text tags (`[CRITICAL]`, `[HIGH]`, …).
3. A risk score from 0 to 100 and the four drivers behind it.
4. "Do this first": the actions with the numbers of this organization. Each has
   a fix for now and the type of control that prevents it.
5. Risk by category (all 10 categories, each with its state), findings by
   month, key findings, the users with the most risk, the most used connectors.
6. Findings by detector, Users, Conversations, Connectors and internet hosts,
   Remediation plan, Coverage and method.

The input limits ("The input has limits") and the read statistics (records
read, skipped and not recognized for each input) are in Coverage and method.

## Drill-downs

Every count is a link to the findings behind it, with plain anchors.

| Select | Opens |
|---|---|
| A severity tile | That severity: its detectors, users and conversations |
| A category or a month | Its detectors, users and conversations |
| A user | The user's detectors and each conversation with a finding |
| A connector | Its server, calls, dates, users and tools |
| A conversation ID | Every finding of that conversation: detector, date, place, tool, mask |
| A detector | Each finding of that detector |
| Critical secrets to rotate | Only the critical credentials, the same scope as the total |

Each block links back to its section. The HTML holds up to 10,000 findings and
1,000 rows in a table. `findings.json` always holds all findings. Each cut says
how many rows are only in `findings.json`.

## What it detects

Only data that the organization sent is scanned: user messages, files, project
documents, tool calls and tool results. Assistant text is not scanned.

- **Rules, on all of that data.** Private keys, cloud and API keys, tokens,
  connection strings, secrets in assignments, payment cards (issuer prefix and
  Luhn check), IBAN (checksum), US Social Security numbers, Israeli ID numbers
  (checksum and context word), bulk email lists, source code blocks.
- **Local model, on user messages only.** The categories marked "model" in
  [The 10 categories](#the-10-categories). It reads the first 32,768
  characters and 8 chunks of 512 tokens of a message; the report counts the cut
  messages. Each model finding is **medium**, with its score. Treat it as a
  lead to review.
- **Inventory.** MCP servers and connectors with call counts, users and dates.
  The internet hosts in tool calls (host only).

## The 10 categories

| Category | Rules | Local model |
|---|---|---|
| Credentials and secrets | Yes | No |
| Source code | Yes | Yes |
| Personal data | Yes | Yes |
| Financial data | Yes | Yes |
| Customer data | No | Yes |
| Legal and contracts | No | Yes |
| HR data | No | Yes |
| Health data | No | Yes |
| Strategy and M&A | No | Yes |
| Security internals | No | Yes |

The last six come from the local model only. With `--model off` they show
"Not scanned".

## Category states

Each category has a state (`summary.by_category` in `findings.json`).

| State | Meaning |
|---|---|
| Found | A rule or the local model found it. The row says which. |
| None found | Every check of the category ran and found nothing. |
| Partial | The rules found nothing; the local model did not check it. |
| Not scanned | The local model did not run: `--model off`, or not installed. |
| Not covered | The local model did not pass the quality check for this category in this version. |
| Not checked | The category was turned off after the release. |

## The risk score

A score from 0 to 100: the sum of four drivers. It is a model of this tool,
not a standard. The code is `risk_score` in `agenscan/analyze.py`.

| Driver | Maximum | From | Growth |
|---|---|---|---|
| Exposed secrets | 30 | Distinct critical credential values | `6 × log2(1 + n)` |
| Sensitive data | 25 | Critical and high findings that are not credentials | `4 × log2(1 + n)` |
| Spread across users | 25 | The share of users with a critical or high finding | `25 × share` (linear) |
| Connector surface | 20 | Connectors that give an assistant access to other systems | `4 × log2(1 + n)` |

Each driver is rounded and capped at its maximum. Levels: 0 to 24 low, 25 to 49
medium, 50 to 74 high, 75 to 100 critical. Local model findings are medium, so
they do not add to the score. Scores from 0.1 and 1.0 cannot be compared.

## Forensic lab

`--forensic` writes static pages into `forensic/` in the report folder:

- `index.html`: each match by detector and by user. A row opens the
  conversation at the record with the match, with the match marked.
- `connectors.html`: each connector, its server, and each tool call with the
  user, the time, the tool and the URLs in the call.
- `c/`: one page for each conversation.

**These pages hold prompt text and unmasked secrets.** Share `report.html`; keep
`forensic/` on this computer. The pages have no script and all text is escaped.
`--forensic` cannot be combined with `--pseudonymize-users`.

## Check that the result is right

1. The scan ended with exit 0.
2. In Coverage and method, each input shows its records and
   "0 unrecognized items". The same count is on the `read …` line of the scan
   output. Unrecognized items mean that part of the input was not read: run
   `inspect` (Claude export) and open an issue.
3. Every part of a multi-part Claude export is in `input/export` (the reader
   counts only the parts it finds: check the number of ZIP files against the
   download page).
4. The fetch output and the scan output have no `note:` lines (from the fetch
   or the readers).
5. "The input has limits" lists every cut: a bundle at its size cap, a fetch
   that stopped at `--max-chats`, a part that could not be read, the HTML
   limit. For complete coverage it lists only the expected items for device
   bundles: `the bundle covers the last N days only.`, and
   `MCP inventory skipped: windows.` or `MCP inventory skipped: no python3.`
   for a Windows or no-python3 bundle. Each item starts with `<user>@<host>: `.
5. Make the synthetic export in a clone: `python3 -m tests.synthetic --out demo`
   writes `demo/claude-export.zip` (the file of
   [Try it now](../README.md#try-it-now-about-2-minutes)) and `demo/expected.json`.
   Scan the ZIP as in Try it now. `demo/expected.json` lists the planted rule findings. This command compares
   them with `report/findings.json` and prints `PASS` or the rules that differ
   (the local model adds findings of its own; they are not in the list):

   ```sh
   jq -rn --slurpfile e demo/expected.json --slurpfile f report/findings.json '($f[0].findings | group_by(.category + "/" + .rule_id) | map({key: (.[0].category + "/" + .[0].rule_id), value: length}) | from_entries) as $got | [$e[0].expected | to_entries[] | select($got[.key] != .value)] | if length == 0 then "PASS" else "FAIL: \(.)" end'
   ```

## Limits

- The readers load the whole export into memory.
- File bodies are scanned only where the source gives extracted text. Images
  and other binary content are not scanned.
- The rules know English keywords and a few Hebrew ones.
- The local model uses one CPU core. A large export can take tens of minutes;
  the progress line shows the time left.
- The Claude export reader reads `conversations.json`, `users.json` and
  `projects.json` (project instructions and documents). Memories and the
  artifact list are not read.
- The scan does not remove duplicates across inputs: see
  [Combine sources](../README.md#combine-sources).
- Not built yet: the ChatGPT Enterprise Compliance API, and a live feed from
  Claude Enterprise. ChatGPT Business and Enterprise workspaces cannot export
  their conversations.
