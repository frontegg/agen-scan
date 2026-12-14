# Security policy

AgenScan reads prompts, files and secrets. Please report a security problem
privately.

## Report a vulnerability

1. Open https://github.com/frontegg/agen-scan/security.
2. Select **Report a vulnerability**.
3. Describe the problem, the version (`agen-scan --version`), and the steps to
   reproduce it. Use synthetic data only: never attach a real export, a
   report folder, a forensic page or a key.

Do not open a public issue, pull request or discussion for a security problem.

Private vulnerability reporting is the main channel. If you cannot use it,
email security@frontegg.com. We send a first reply
within 5 business days, then work with you in the advisory and agree on a
disclosure date.

## In scope

- A scan that sends data over the network, or starts a process, without the
  egress guard stopping it.
- A prompt, a file text or an unmasked secret in `report.html`, `report.md` or
  `findings.json`.
- Script or HTML injection from input text into a report page.
- A fetch that sends the Compliance Access Key to a host other than
  `api.anthropic.com`.
- A collector that copies a credential file or a path outside its allowlist.
  The collector copies only from a fixed allowlist of paths. As root it follows
  symlinks in a user's home; see the limits in
  [docs/reference.md](docs/reference.md#device-collector).
- A local model or image that does not match its pin or attestation.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| 1.0.0rc1 | No: use 1.0.0 |
| 0.1 | No |

Limits that are documented in [docs/safety.md](docs/safety.md) (for example
native code outside the egress guard) are known. A way past them that we did
not document is in scope.
