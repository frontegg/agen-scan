"""Fetch step for Claude Enterprise: read the Compliance API into a local dump.

This is the only part of agen-scan that talks to the network. It talks to the
Anthropic API host only. It runs without a model. The scan step then reads the
dump with no network.

Built from the public Compliance API docs. It was tested against a mock
server only, not against a live organization.
"""
from __future__ import annotations

import datetime
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

API_VERSION = "2026-10-21"
DEFAULT_BASE = "https://api.anthropic.com"
KEY_ENV = "ANTHROPIC_COMPLIANCE_ACCESS_KEY"
TOOL_BLOCK_LIMIT = 50_000


RETRY_STATUS = (502, 503, 504, 529)  # back off and retry; 429 and 500 have their own rules
MAX_WAIT = 60                        # the back-off doubles from 1 s up to this


class ApiError(Exception):
    """An API error. The text shows `error.message` and the `request-id` header, never the key."""

    def __init__(self, status: int, message: str, request_id: str = ""):
        rid = f" (request-id {request_id})" if request_id else ""
        super().__init__(f"HTTP {status}: {message}{rid}")
        self.status = status
        self.request_id = request_id


def _retry_wait(status: int, headers, backoff: float) -> float | None:
    """Seconds to wait before the same request again, or None for no retry (Anthropic compliance errors page).

    429: `retry-after`, else the back-off. 500: only with `x-should-retry: true`. 502/503/504/529: the back-off.
    Any other status (400, 401, 403, 404, 409, ...): no retry."""
    if status == 429:
        wait = (headers.get("retry-after") or "").strip()
        return min(float(wait), 120) if wait.replace(".", "", 1).isdigit() else backoff
    if status == 500:
        return backoff if (headers.get("x-should-retry") or "").strip().lower() == "true" else None
    return backoff if status in RETRY_STATUS else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send the key to another URL: never follow one. urllib then raises the 3xx as HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, key: str, base_url: str = DEFAULT_BASE, timeout: int = 300, max_retries: int = 6,
                 sleep=None):
        parsed = urllib.parse.urlsplit(base_url)
        local = parsed.hostname in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme != "https" and not local:
            raise ValueError("the API base URL must use https")
        self.base = base_url.rstrip("/")
        self._key = key
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep  # None: time.sleep, looked up at each wait
        self.requests = 0
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _wait(self, seconds: float) -> None:
        (self._sleep or time.sleep)(seconds)

    def get(self, path: str, params: dict | None = None) -> dict:
        """One GET. A retry sends the same URL, so a page cursor (`after_id`, `page`) is kept."""
        query = urllib.parse.urlencode({k: v for k, v in (params or {}).items() if v is not None})
        url = f"{self.base}{path}" + (f"?{query}" if query else "")
        backoff = 1
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, headers={"x-api-key": self._key, "anthropic-version": API_VERSION})
            self.requests += 1
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", "replace")
                headers = exc.headers
                exc.close()
                if 300 <= exc.code < 400:
                    raise ApiError(exc.code, "the API sent a redirect. Redirects are not followed: the key "
                                   "stays on the API host", (headers.get("request-id") or "").strip()[:100]) from None
                error = ApiError(exc.code, _error_message(body), (headers.get("request-id") or "").strip()[:100])
                wait = _retry_wait(exc.code, headers, backoff)
                if wait is None or attempt == self.max_retries:
                    raise error from None
                self._wait(wait)
                backoff = min(backoff * 2, MAX_WAIT)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt == self.max_retries:
                    raise ApiError(0, str(exc)) from None
                self._wait(backoff)
                backoff = min(backoff * 2, MAX_WAIT)
        raise ApiError(0, "retries used up")  # pragma: no cover

    def cursor_pages(self, path: str, params: dict):
        """Chats and chat messages: `after_id` from `last_id`, until `has_more` is false."""
        params = dict(params)
        while True:
            page = self.get(path, params)
            yield page
            if not page.get("has_more") or not page.get("last_id"):
                return
            params["after_id"] = page["last_id"]

    def token_pages(self, path: str, params: dict):
        """Users and sessions: `page` from `next_page`, until it is null."""
        params = dict(params)
        while True:
            page = self.get(path, params)
            yield page
            if not page.get("next_page"):
                return
            params["page"] = page["next_page"]


def _error_message(body: str) -> str:
    """`error.message` of the error body (parsed whole, then cut), else the start of the body."""
    try:
        message = json.loads(body).get("error", {}).get("message")
    except (ValueError, AttributeError):
        message = None
    return str(message or body)[:500]


def _write(path: str, doc) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False)


def _safe(identifier: str) -> str:
    return "".join(c for c in str(identifier) if c.isalnum() or c in "_-")[:120] or "unknown"


def fetch(client: Client, out_dir: str, since_days: int | None = None, max_chats: int | None = None,
          sessions: bool = True, log=print) -> dict:
    since = None
    if since_days:
        start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=since_days)
        since = start.strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest = {"source": "claude_compliance_api", "fetched_at": datetime.datetime.now(
        datetime.timezone.utc).isoformat(timespec="seconds"), "since": since, "chats": 0, "chats_deleted": 0,
        "sessions": 0, "notes": []}
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    os.chmod(out_dir, 0o700)  # also a folder that was there: the dump holds prompt text (design §12)

    users: dict[str, str] = {}
    try:
        for page in client.token_pages("/v1/compliance/organizations", {"limit": 1000}):
            for org in page.get("data", []):
                for upage in client.token_pages(f"/v1/compliance/organizations/{org['uuid']}/users", {"limit": 1000}):
                    for u in upage.get("data", []):
                        users[u["id"]] = u.get("email") or u["id"]
    except ApiError as exc:
        manifest["notes"].append(f"user list not read: {exc}")
    _write(os.path.join(out_dir, "users.json"), users)

    params = {"limit": 1000, "order_by": "created_at", "created_at.gte": since}
    cut = False  # True only when a chat that is not deleted is left out because of --max-chats
    for page in client.cursor_pages("/v1/compliance/apps/chats", params):
        for chat in page.get("data", []):
            full = max_chats is not None and manifest["chats"] >= max_chats
            if chat.get("deleted_at"):
                if not full:
                    manifest["chats_deleted"] += 1
                continue
            if full:
                cut = True
                break
            messages, meta = [], chat
            path = f"/v1/compliance/apps/chats/{urllib.parse.quote(chat['id'], safe='')}/messages"
            for mpage in client.cursor_pages(path, {"limit": 1000, "tool_use_input_max_chars": TOOL_BLOCK_LIMIT,
                                                    "tool_result_max_chars": TOOL_BLOCK_LIMIT}):
                messages.extend(mpage.get("chat_messages", []))
                meta = {k: v for k, v in mpage.items() if k != "chat_messages"} or chat
            meta = {**chat, **meta, "chat_messages": messages}
            _write(os.path.join(out_dir, "chats", _safe(chat["id"]) + ".json"), meta)
            manifest["chats"] += 1
            if manifest["chats"] % 100 == 0:
                log(f"fetched {manifest['chats']} chats")
        if cut:
            manifest["notes"].append(f"stopped at --max-chats {max_chats}")
            break

    if sessions:
        try:
            for page in client.token_pages("/v1/compliance/apps/sessions/local",
                                           {"limit": 500, "created_at.gte": since}):
                for session in page.get("data", []):
                    data = []
                    path = f"/v1/compliance/apps/sessions/local/{urllib.parse.quote(session['id'], safe='')}/messages"
                    try:
                        for mpage in client.token_pages(path, {"limit": 1000,
                                                               "tool_use_input_max_bytes": TOOL_BLOCK_LIMIT,
                                                               "tool_result_max_bytes": TOOL_BLOCK_LIMIT}):
                            data.extend(mpage.get("data", []))
                    except ApiError as exc:
                        manifest["notes"].append(f"session {session['id']} not read: {exc}")
                        continue
                    _write(os.path.join(out_dir, "sessions", _safe(session["id"]) + ".json"),
                           {"session": session, "data": data})
                    manifest["sessions"] += 1
        except ApiError as exc:
            manifest["notes"].append(f"local sessions not read: {exc}")

    manifest["requests"] = client.requests
    _write(os.path.join(out_dir, "manifest.json"), manifest)
    return manifest
