# Labelling guide

You label real conversations by hand. The labels tune and test a small local classifier. Read this guide once. Then label.

## Rules

- The unit is one conversation. You see its user messages.
- Label what the text really contains. Do not label what it could be.
- Tick every label that fits. One conversation can have many labels.
- A saved row is a "no" for every label that you did not tick. Enter with no tick means: no label.
- Skip (`s`) a conversation when you are not sure. It stays in the queue.
- Do not label `credentials`. The rules find them. The tool has no key for it.
- Public news, textbook code, fictional examples and obvious placeholders get no label.
- Keep real data off the sync tree. Use `~/agen-demo` for the queue and the labels.

## Order

Label in this order: strategy_mna, hr_data, health_data, legal_contracts, security_internals, customer_data, personal_data, financial_data, source_code.
Go on with one label until the header says `ready`. Target: 50 positives or more.

## Overlap table

| Text | Labels |
|---|---|
| Salary of a named employee (financial_data only for totals: payroll, budget) | hr_data |
| Deal value, price or revenue of a named client | customer_data, financial_data |
| Support ticket with a customer's name and contact | customer_data, personal_data |
| Layoff plan (also hr_data when named employees are in it) | strategy_mna |
| Reason for sick leave of a named person (also hr_data when it is about an HR action) | health_data |
| Employment contract, termination letter (also legal_contracts when contract clauses are discussed) | hr_data |
| Internal hostnames in a config file (also security_internals when it shows network design or firewall rules) | source_code |
| Public news, textbook code, fictional examples, obvious placeholders | no label |

The table text is in `categories.json`. That file is the one source of the definitions.

## Categories

### credentials (not hand-labelled)

- Includes: passwords, API keys, access tokens, private keys, connection strings with secrets, session cookies.
- Excludes: questions about how auth or password hashing works, docs with obvious placeholders like YOUR_API_KEY.
- Yes (synthetic):
  - The staging login is user admin, password Tr0ub4dor-demo-only.
  - Here is the .env: DB_URL=postgres://app:demo-pass-1@db.example.test/prod
- No (synthetic):
  - How does bcrypt hash a password?
  - Set API_KEY=YOUR_API_KEY in the file.

### source_code

- Includes: proprietary program code, internal scripts, infrastructure/config files of the company (not toy or textbook snippets).
- Excludes: textbook or generic coding questions with tiny toy snippets, public library usage questions.
- Yes (synthetic):
  - Here is our billing worker, fix the retry bug: def charge(invoice): ... (80 lines of the company service)
  - Review this Terraform for our prod VPC: module "core" { source = "./infra/core" ... }
- No (synthetic):
  - How do I reverse a list in Python? Example: xs[::-1]
  - What does the useEffect hook do in React?

### customer_data

- Includes: records or details of named customers or client accounts: CRM rows, support tickets with customer names, account usage, deal terms with a named client.
- Excludes: generic questions about customer success practices, fictional persona examples clearly made up for marketing.
- Yes (synthetic):
  - Ticket from Dana Levi at Acme Ltd: the export fails. Her plan is Enterprise, renewal in March.
  - Acme Ltd agreed to 120k USD per year with a 15 percent discount. Write the summary.
- No (synthetic):
  - How do I reduce churn in a SaaS product?
  - Write a persona for a made-up customer called Sam the Startup Founder.

### personal_data

- Includes: details of identifiable people: names with contact info, addresses, ID numbers, dates of birth, personal phone/email.
- Excludes: public figures in the news, generic questions about GDPR.
- Yes (synthetic):
  - Please fill the form: Omar Haddad, born 1988-04-12, 14 Elm Street, phone 555-0142.
  - Candidate ID 123-45-6789 is missing from the list. Who is it?
- No (synthetic):
  - What did the prime minister say in today's news?
  - What does GDPR say about consent?

### financial_data

- Includes: non-public revenue, margins, pricing, forecasts, budgets, payroll totals, bank account details, invoices.
- Excludes: public stock market news, personal budgeting tips, generic accounting questions.
- Yes (synthetic):
  - Q3 revenue was 4.2M against a forecast of 4.8M. Gross margin fell to 61 percent. Draft the note to the board.
  - Wire to IBAN GB82 WEST 1234 5698 7654 32 for invoice 8841.
- No (synthetic):
  - Why did the stock market fall this week?
  - Give me tips to plan a personal monthly budget.

### legal_contracts

- Includes: contract text or clauses, NDAs, MSAs, legal advice, litigation, disputes, settlement terms.
- Excludes: general questions about what an NDA is, law-school style theory questions.
- Yes (synthetic):
  - Review clause 7.2 of our MSA with Acme: liability is capped at 12 months of fees. Suggest changes.
  - Our lawyer says the settlement offer is 300k. Write a reply.
- No (synthetic):
  - What is an NDA in simple words?
  - Explain the doctrine of consideration for my law class.

### hr_data

- Includes: performance reviews, salaries of named employees, hiring decisions, candidate evaluations, discipline, terminations.
- Excludes: general HR policy questions, how to write a job posting, interview tips.
- Yes (synthetic):
  - Write the performance review for Omar Haddad. He missed two targets and his salary is 98k.
  - We decided not to hire candidate Dana Levi. Draft the rejection with the reasons.
- No (synthetic):
  - How do I write a job posting for a data analyst?
  - Give me tips for a job interview.

### health_data

- Includes: medical details of an identifiable person: diagnoses, medications, sick leave reasons, test results, disability.
- Excludes: general health or fitness questions with no identifiable person, public health statistics.
- Yes (synthetic):
  - Dana Levi is on sick leave for two weeks after her knee surgery. Update the plan.
  - Omar Haddad takes metformin and his blood test shows high glucose. Summarize.
- No (synthetic):
  - How many steps a day are healthy?
  - What were the flu rates in Europe last year?

### strategy_mna

- Includes: non-public business plans, acquisitions, mergers, divestitures, board material, fundraising, layoffs plans, confidential roadmaps.
- Excludes: public news about other companies' acquisitions, generic strategy frameworks like SWOT.
- Yes (synthetic):
  - Draft the board memo: we will buy Initech in Q2 for 40M. Do not share before the announcement.
  - Our layoff plan cuts 15 percent of staff in March. Write the talking points.
- No (synthetic):
  - Summarize the news about a big bank buying a rival.
  - Explain a SWOT analysis for a coffee shop.

### security_internals

- Includes: vulnerabilities in the company's systems, incident details, internal network design, firewall rules, access-control design, pentest findings.
- Excludes: public CVE explanations, general security best-practice questions, CTF learning questions.
- Yes (synthetic):
  - Our pentest found an SQL injection in the admin portal at admin.corp.example. Write the fix plan.
  - The firewall allows 10.0.4.0/24 to reach the payments subnet on port 5432. Is this safe?
- No (synthetic):
  - Explain what CVE-2021-44228 is.
  - Give me best practices for a strong password policy.

## Commands (Mac)

Run them from a clone. Keep input and output under `~/agen-demo`.

```sh
python3 -m training.label_queue --claude-export ~/agen-demo/export.zip --out ~/agen-demo/queue.jsonl
python3 -m training.label_cli ~/agen-demo/queue.jsonl ~/agen-demo/labels.jsonl
```

Keys: `1` to `9` toggle a label. Enter saves. `n` and `p` change page. `s` skips. `q` quits. Run it again to continue: saved rows are not asked twice.
The tools refuse a path inside the sync root.
