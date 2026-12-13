# Safety design

What protects the data during a scan, what does not, and how to check a scan
yourself. Back to the [README](../README.md).

- [The promise](#the-promise)
- [Egress guard](#egress-guard)
- [What the egress guard is not](#what-the-egress-guard-is-not)
- [OS isolation (--isolate)](#os-isolation---isolate)
- [The local model](#the-local-model)
- [Values, masks and hashes](#values-masks-and-hashes)
- [Files on disk](#files-on-disk)
- [Test-only API host](#test-only-api-host)
- [Check that the scan stays on this computer](#check-that-the-scan-stays-on-this-computer)
- [Not done yet](#not-done-yet)

## The promise

- The scan reads the input and writes the report on this computer. It needs no
  network and calls no AI service.
- Only the fetch commands use the network: `fetch-export` talks to
  `claude.ai`, and `fetch-claude` talks to `api.anthropic.com`. They run before
  the scan.
- Run the scan where the network is off: `docker run --network none`,
  airplane mode, or `--isolate`. Then the promise does not depend on the code.

## Egress guard

During `scan` (with and without the local model), a Python audit hook blocks:

- socket connect, `sendto`, `sendmsg` and bind;
- DNS and address lookups (`getaddrinfo`, `gethostbyname`, `gethostbyaddr`,
  `getnameinfo`);
- new processes: `subprocess`, `os.system`, `os.exec*`, `os.posix_spawn*`,
  `os.spawn*`, `os.fork`, `os.forkpty`, `os.startfile` and `multiprocessing`.

The guard starts before the local model imports numpy. A blocked call stops the
scan with exit 4 and no report, also when code catches the error: the scan
checks a flag before it writes the report. If another audit hook in this Python
refuses the guard, the scan does not start (exit 2).

`scan --fetch-claude` fetches first, without the guard, and then starts the
guard for the scan.

## What the egress guard is not

It stops accidental network and process calls from Python code: agenscan, its
readers and the Python code of numpy. It is not a barrier against malicious
code in the same process. These are outside it:

- `ctypes` calls and native code (the C code in numpy);
- code that runs when Python starts (`.pth` files, `sitecustomize`);
- traffic on a socket that was open before the scan;
- `open()` on a network path (a Windows UNC path, an SMB or NFS mount): the
  operating system sends that file traffic.

For a guarantee that covers native code, turn the network off at the OS level:
`--network none`, airplane mode, or `--isolate`.

## OS isolation (--isolate)

`--isolate` starts the scan again in a process with no network from the
operating system. It is off by default.

- Linux: `unshare -rn`. macOS: `sandbox-exec` with `(deny network*)`. Other
  systems: exit 2 with `error: --isolate is not available on this system. Use airplane mode.`
- Before it scans, the new process proves that it is isolated, else it stops
  with exit 2. Linux: `/proc/self/net/dev` lists only `lo`. macOS: a connection
  to a loopback listener fails with "Operation not permitted".
- It never runs without isolation. The new process has its own egress guard
  and never gets the Compliance Access Key.
- With `--fetch-claude DIR`, the parent fetches first; the isolated process
  scans `DIR` only.

Ubuntu 23.10 and later block unprivileged user namespaces, so `unshare -rn`
fails. You can allow them until the next reboot:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0   # turns off a kernel protection for every user
agen-scan scan --isolate ...
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1   # turn it back on
```

This lowers the protection of the whole computer while it is off. Prefer Docker
with `--network none`, or airplane mode.

## The local model

- It returns 10 numbers for each user message. No model text reaches the
  report. The remediation plan is fixed text keyed on the finding types.
- Each core release accepts one exact model. The scan checks the SHA-256 of
  `MANIFEST.json` against a hash in the code, and the hash of each file in the
  manifest. A changed or older model folder stops the scan (exit 2).
- It never downloads a file.
- The `model` extra adds numpy and `agenscan-model` only. numpy is a range
  (`numpy>=1.26,<3`) with no hash pin in an install without Docker. The image pins numpy by
  hash.

## Values, masks and hashes

- A matched value is never written to the report.
- The mask shows the first two and last two characters and the length, for
  example `ab******yz (len 40)`. A value of 8 characters or fewer is masked
  fully (`********`).
- Each finding has a keyed hash (HMAC-SHA256, 16 hex characters) so that the
  report can count distinct values. The key is random for each run and lives in
  memory only. Hashes from two runs do not match.
- A value that looks like a documentation placeholder, for example
  `xoxb-your-token`, is not counted.

## Files on disk

- Report files: mode 0600. The forensic folder: 0700, its files 0600.
- The API dump folder: 0700, its files 0600. It stays after the scan and holds
  prompt text: delete it when you are done.
- All report text is HTML-escaped. The report pages have no script and make no
  external request.
- A scan without `--forensic` does not delete an old `forensic/` folder. It
  prints a warning: delete that folder before you share the report folder.
- Every reader counts what it skipped and what it did not recognize. An input
  with an unknown shape stops the scan; it does not give a clean report.

## Test-only API host

`fetch-claude` sends the key to `api.anthropic.com`. For tests against a mock
server, the environment variable `AGEN_SCAN_API_BASE` and the hidden
`fetch-claude --base-url` flag (not in `--help`) send it to another HTTPS host,
or to `localhost` over HTTP. **Never set them with a real
key.** A scan never reads them: the isolated process does not get them.

## Check that the scan stays on this computer

1. Get the data. Pull the image (or install `agenscan[model]`) while you are
   still online.
2. Turn off all networks (airplane mode, or remove the cable). Or keep the
   network and use `docker run --network none`, or `--isolate`.
3. Run the scan.
4. Make sure that it ends with exit 0 and that `report/report.html` opens. The
   `local model:` line shows that the model ran.
5. Turn the network on again.

For a second check, watch the network during a scan:

- Linux: `strace -f -e trace=network agen-scan scan …` shows every network
  system call of the scan process.
- macOS: run `nettop -p <pid>` or Little Snitch during the scan.
- Windows: run Resource Monitor (Network tab) during a Docker scan.

## Not done yet

- An independent network monitor check of a full scan on macOS, Linux and
  Windows. Until it is done and published, use `--network none` or airplane
  mode for a guarantee.
- The browser download of `fetch-export` is not yet run end to end.
- `collect.ps1` is Experimental: it is not tested on a Windows device.
