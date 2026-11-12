"""Download step for a Claude organization data export.

Claude gives the Primary Owner a manifest: a small JSON file with one download
link for each part of the export. This step reads the manifest and downloads
each part into a local folder. The scan step then reads that folder with no
network.

The links need the browser login of the Primary Owner. A plain download gets
the claude.ai web page, not the file. So this step has two modes:

- direct: download each link. Works only if the link gives the file with no login.
- browser: open all the links in the default browser, then move each ZIP file
  from the downloads folder of the user into the local folder as it arrives.

This step talks to the host in the manifest links only (`claude.ai`). It runs
without a model and it reads no prompt text.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile

ALLOWED_HOSTS = ("claude.ai",)
NAME_OK = re.compile(r"^[a-z][a-z0-9_]{0,40}-\d{1,4}\.zip$")
MAX_FILES = 2000
CHUNK = 1 << 20
USER_AGENT = "agen-scan"


class ManifestError(Exception):
    pass


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise urllib.error.HTTPError(newurl, code, "redirect to a URL that is not https", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_manifest(path: str, allowed_hosts=ALLOWED_HOSTS) -> list[dict]:
    """Return the parts as [{filename, category, url}]. Refuse a manifest that is not safe."""
    try:
        with open(path, "rb") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ManifestError(f"{path}: cannot read the manifest: {exc}") from None
    files = doc.get("data_files") if isinstance(doc, dict) else None
    if not isinstance(files, list) or not files:
        raise ManifestError(f"{path}: no `data_files` list. This is not a Claude export manifest.")
    if len(files) > MAX_FILES:
        raise ManifestError(f"{path}: {len(files)} parts is more than the limit of {MAX_FILES}")
    parts, seen = [], set()
    for i, item in enumerate(files):
        if not isinstance(item, dict):
            raise ManifestError(f"{path}: part {i} is not an object")
        name, url = item.get("filename"), item.get("export_url")
        if not isinstance(name, str) or not NAME_OK.fullmatch(name) or name in seen:
            raise ManifestError(f"{path}: part {i} has a file name that is not expected")
        split = urllib.parse.urlsplit(url if isinstance(url, str) else "")
        if split.scheme != "https" or split.hostname not in allowed_hosts:
            raise ManifestError(f"{path}: part {i} ({name}) has a link that is not https://{allowed_hosts[0]}/...")
        seen.add(name)
        parts.append({"filename": name, "category": str(item.get("category") or "unknown")[:40], "url": url})
    return parts


def _mb(n: int) -> str:
    return f"{n / 1_000_000:.1f} MB"


def _download(opener, url: str, dest: str, timeout: int) -> int:
    tmp = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/zip, */*"})
    total = 0
    try:
        with opener.open(req, timeout=timeout) as resp, \
                os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
            while True:
                chunk = resp.read(CHUNK)
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
        if not zipfile.is_zipfile(tmp):
            raise ValueError("the answer is not a ZIP file (the link needs a browser login, or it expired)")
        os.replace(tmp, dest)
        return total
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def _list_zips(downloads: str) -> set[str]:
    try:
        return {n for n in os.listdir(downloads) if n.lower().endswith(".zip")}
    except OSError as exc:
        raise ManifestError(f"cannot read the downloads folder {downloads}: {exc}. "
                            "Give this terminal access to the folder, or use --downloads-dir.") from None


def _pick(name: str, downloads: str, before: set[str]) -> str | None:
    """The file the browser saved: the exact name, or a new ZIP with that stem (`name (1).zip`)."""
    now = _list_zips(downloads)
    if name in now:
        return name
    stem = name[:-4]
    close = sorted(n for n in now - before if n.startswith(stem))
    return close[0] if close else None


def _collect(pending: list[dict], downloads: str, before: set[str], wait: int, sleep, log) -> list[dict]:
    """Move each file the browser saved. Stop when all are here, or when `wait` seconds pass with no new file."""
    idle, sizes = 0, {}
    while pending and idle <= wait:
        for p in list(pending):
            found = _pick(p["filename"], downloads, before)
            src = os.path.join(downloads, found) if found else ""
            size = os.path.getsize(src) if found and zipfile.is_zipfile(src) else -1
            if size >= 0 and sizes.get(p["filename"]) == (found, size):   # same size two times: finished
                shutil.move(src, p["dest"])
                os.chmod(p["dest"], 0o600)
                pending.remove(p)
                idle = 0
                log(f"{p['tag']}: ok, {_mb(size)}")
            sizes[p["filename"]] = (found, size)
        if pending:
            if idle and idle % 30 == 0:
                log(f"      waiting for {len(pending)} browser downloads ({idle} s with no new file)")
            sleep(2)
            idle += 2
    return pending


def fetch(manifest_path: str, out_dir: str, log=print, opener=None, allowed_hosts=ALLOWED_HOSTS,
          timeout: int = 600, browser: bool = True, downloads_dir: str | None = None, wait: int = 120,
          open_url=webbrowser.open, sleep=time.sleep) -> dict:
    """Get each part into `out_dir`. Skip a part that is already there. Return a summary."""
    parts = read_manifest(manifest_path, allowed_hosts)
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    opener = opener or urllib.request.build_opener(_HttpsOnly)
    downloads = downloads_dir or os.path.join(os.path.expanduser("~"), "Downloads")
    by_category: dict[str, int] = {}
    for p in parts:
        by_category[p["category"]] = by_category.get(p["category"], 0) + 1
    log(f"[1/3] manifest: {len(parts)} parts ("
        + ", ".join(f"{n} {c}" for c, n in sorted(by_category.items())) + ")")
    log(f"[2/3] download: from {allowed_hosts[0]} into {out_dir}")
    skipped, failed, todo = 0, {}, []
    for i, p in enumerate(parts, 1):
        p["dest"] = os.path.join(out_dir, p["filename"])
        p["tag"] = f"      {i}/{len(parts)} {p['filename']}"
        if os.path.isfile(p["dest"]) and zipfile.is_zipfile(p["dest"]):
            skipped += 1
            log(f"{p['tag']}: already here, skipped")
        else:
            todo.append(p)
    pending: list[dict] = []
    for n, p in enumerate(todo):                 # direct download, until the first link refuses it
        error = ""
        try:
            log(f"{p['tag']}: ok, {_mb(_download(opener, p['url'], p['dest'], timeout))}")
        except urllib.error.HTTPError as exc:
            error = f"HTTP {exc.code}"
            exc.close()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            error = str(getattr(exc, "reason", exc))
        if error and browser:
            pending = todo[n:]
            break
        if error:
            failed[p["filename"]] = error
            log(f"{p['tag']}: FAILED, {error}")
    if pending:
        before = _list_zips(downloads)
        log("      The links need your browser login. The browser opens all the links now.")
        log(f"      Log in to claude.ai as the Primary Owner if the browser asks. Save each file to {downloads}.")
        for p in pending:
            if p["filename"] not in before:
                open_url(p["url"])
                sleep(1)
        log(f"      opened {len(pending)} links; waiting for the files")
        for p in _collect(pending, downloads, before, wait, sleep, log):
            failed[p["filename"]] = "no file from the browser"
            log(f"{p['tag']}: FAILED, no file in {downloads}. "
                "If the browser shows \"Expired link\", the link was used.")
    done = [p for p in todo if p["filename"] not in failed]
    total = sum(os.path.getsize(p["dest"]) for p in done)
    log(f"      {len(done)} new ({_mb(total)}), {skipped} already here, {len(failed)} failed")
    if failed:
        log("      A link works for 24 hours and stops after one use.")
        log(f"      If you have a failed file, save it into {out_dir} and run the same command again.")
        log("      If a link was used, start a new export in the Claude organization settings.")
    return {"parts": len(parts), "downloaded": len(done), "skipped": skipped, "failed": sorted(failed),
            "bytes": total}
