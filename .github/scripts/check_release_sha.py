#!/usr/bin/env python3
"""May this sha be released? (stdlib only; runs from the main checkout, never from the code it checks)

Yes when either is true:
  (a) it is on main: an ancestor of refs/remotes/origin/main in the --src checkout (fetch-depth 0);
  (b) it is the head of an OPEN pull request into main that a person approved at this exact commit
      (the release PR before its merge: the TestPyPI rehearsal and the model publish).
      main has no branch protection, so the PR review decision is always null: the reviews decide. Per author, the
      latest review that is APPROVED or CHANGES_REQUESTED counts. Accepted only when one of those is APPROVED,
      on commit `sha`, by an author that is not a Bot, not the PR author and can push to the repository, and
      none is CHANGES_REQUESTED. A PR with more than 100 reviews is refused: only the last 100 are read.
Else exit 1 with a message that names both options. A failed query fails closed.
(b) needs GH_TOKEN with `pull-requests: read` in the environment of this step only.
"""
import argparse
import json
import subprocess
import sys

QUERY = """
query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: OPEN, baseRefName: "main", first: 50, after: $after) {
      nodes {
        number headRefOid baseRefName author { login }
        reviews(last: 100) {
          totalCount
          nodes { state submittedAt authorCanPushToRepository author { __typename login } commit { oid } }
        }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""


def on_main(sha: str, src: str, run) -> bool:
    r = run(["git", "-C", src, "merge-base", "--is-ancestor", sha, "refs/remotes/origin/main"],
            capture_output=True, text=True)
    if r.returncode not in (0, 1):
        print(f"note: cannot compare {sha} with main: {r.stderr.strip()[:300]}", file=sys.stderr)
    return r.returncode == 0


def approved_at(pr: dict, sha: str) -> bool:
    """A person with push access, other than the PR author, approved commit `sha`, and no reviewer's latest
    verdict asks for changes."""
    latest = {}
    for r in (pr.get("reviews") or {}).get("nodes") or []:
        login = (r.get("author") or {}).get("login")
        if not login or r.get("state") not in ("APPROVED", "CHANGES_REQUESTED"):
            continue
        if login not in latest or (r.get("submittedAt") or "") >= (latest[login].get("submittedAt") or ""):
            latest[login] = r
    if any(r["state"] == "CHANGES_REQUESTED" for r in latest.values()):
        return False
    pr_author = (pr.get("author") or {}).get("login")
    return any(r["state"] == "APPROVED" and (r.get("commit") or {}).get("oid") == sha
               and r["author"].get("__typename") != "Bot" and r["author"]["login"] != pr_author
               and r.get("authorCanPushToRepository") is True
               for r in latest.values())


def approved_pr(sha: str, repo: str, run):
    """The number of the open PR into main whose head is `sha` and that is approved at `sha`, or None.
    Raises RuntimeError when the query fails."""
    owner, _, name = repo.partition("/")
    after = None
    while True:
        cmd = ["gh", "api", "graphql", "-f", f"query={QUERY}", "-F", f"owner={owner}", "-F", f"name={name}"]
        if after:
            cmd += ["-F", f"after={after}"]
        r = run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"the pull request query failed: {r.stderr.strip()[:300]}")
        try:
            prs = json.loads(r.stdout)["data"]["repository"]["pullRequests"]
        except (ValueError, KeyError, TypeError):
            raise RuntimeError("the pull request query gave an answer of an unknown shape") from None
        for pr in prs["nodes"]:
            if pr.get("headRefOid") != sha or pr.get("baseRefName") != "main":
                continue
            total = (pr.get("reviews") or {}).get("totalCount")
            if not isinstance(total, int) or total > 100:
                raise RuntimeError(f"pull request #{pr.get('number')} has more than 100 reviews ({total}). The check "
                                   "reads the last 100 only, so it does not accept this PR")
            if approved_at(pr, sha):
                return pr["number"]
        if not prs["pageInfo"]["hasNextPage"]:
            return None
        after = prs["pageInfo"]["endCursor"]


def main(argv=None, run=subprocess.run) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sha", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--repo", required=True)
    args = ap.parse_args(argv)
    if on_main(args.sha, args.src, run):
        print(f"{args.sha} is on main")
        return 0
    try:
        number = approved_pr(args.sha, args.repo, run)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        number = None
    if number is not None:
        print(f"{args.sha} is the head of pull request #{number} into main, and it is approved")
        return 0
    print(f"error: {args.sha} is not on main, and it is not the head of an open pull request into main that "
          "is approved. Release a commit on main, or the head of the approved release PR.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
