#!/bin/sh
# agen-scan collector for macOS and Linux.
#
# Copies AI coding assistant transcripts of this device into one bundle for
# the agen-scan scanner. It is read-only: it changes no file of the user.
# It copies from a fixed allowlist of paths. It never copies a credential file.
#
#   collect.sh --out DIR [--days 30] [--max-mb 200] [--upload-url URL]
#
# Run as the user: collects that user. Run as root (MDM): collects every home.
# The bundle holds prompt text. Write it only to a place that the admin owns.
set -eu
umask 077

VERSION="0.1.0"
OUT=""; DAYS=30; MAX_MB=200; UPLOAD_URL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --days) DAYS="$2"; shift 2 ;;
    --max-mb) MAX_MB="$2"; shift 2 ;;
    --upload-url) UPLOAD_URL="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$OUT" ] || { echo "error: --out DIR is required" >&2; exit 2; }
case "$DAYS$MAX_MB" in *[!0-9]*) echo "error: --days and --max-mb must be numbers" >&2; exit 2 ;; esac
case "$UPLOAD_URL" in ""|https://*) ;; *) echo "error: --upload-url must use https" >&2; exit 2 ;; esac

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HOST=$(hostname 2>/dev/null | tr -c 'A-Za-z0-9._-' '_' | cut -c1-60)
OS=$(uname -s)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT"

WORK=""
cleanup() { if [ -n "$WORK" ] && [ -d "$WORK" ]; then rm -rf "${WORK:?}"; fi; }
trap cleanup EXIT INT TERM

# A Python that is safe to call. On macOS /usr/bin/python3 can be a stub that
# opens an install dialog, so it is used only when the developer tools exist.
PY=""
if command -v python3 >/dev/null 2>&1; then
  PY=$(command -v python3)
  if [ "$OS" = "Darwin" ] && [ "$PY" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then PY=""; fi
fi

# copy_tree SRC_ROOT NAME_PATTERN DEST_ROOT : copy recent files, newest first, until the size cap.
copy_tree() {
  src="$1"; pattern="$2"; dest="$3"
  [ -d "$src" ] || return 0
  # Newest first. A path that holds a newline fails the file test below and is skipped.
  find "$src" -type f -name "$pattern" -mtime "-$DAYS" -exec ls -t {} + 2>/dev/null | while IFS= read -r f; do
    [ -f "$f" ] || continue
    mkdir -p "$dest"
    used=$(du -sk "$dest" | cut -f1)
    # Each source gets half of the cap, so that one large source cannot crowd out the other.
    if [ "$used" -ge $((MAX_MB * 512)) ]; then : > "$STAGE/.truncated"; break; fi
    rel=${f#"$src"/}
    mkdir -p "$dest/$(dirname -- "$rel")"
    cp -- "$f" "$dest/$rel"
  done
}

collect_home() {
  home="$1"; user="$2"
  [ -d "$home/.claude/projects" ] || [ -d "$home/.codex/sessions" ] || return 0
  safe_user=$(printf %s "$user" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-60)
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/agen-scan.XXXXXX")
  NAME="agen-scan-$HOST-$safe_user-$STAMP"
  STAGE="$WORK/$NAME"
  mkdir -p "$STAGE"
  copy_tree "$home/.claude/projects" "*.jsonl" "$STAGE/claude-code/projects"
  copy_tree "$home/.codex/sessions" "rollout-*.jsonl" "$STAGE/codex/sessions"
  mcp="skipped: no python3"
  if [ -n "$PY" ] && [ -f "$SELF_DIR/mcp_inventory.py" ]; then
    if "$PY" "$SELF_DIR/mcp_inventory.py" "$home" "$STAGE/mcp" 2>/dev/null; then mcp="collected"; else mcp="failed"; fi
  fi
  truncated=false
  if [ -f "$STAGE/.truncated" ]; then truncated=true; fi
  files=$(find "$STAGE" -type f ! -name .truncated | wc -l | tr -d ' ')
  cat > "$STAGE/manifest.json" <<EOF
{"collector_version":"$VERSION","host":"$HOST","user":"$safe_user","os":"$OS","collected_at":"$STAMP",
 "days":$DAYS,"max_mb":$MAX_MB,"truncated":$truncated,"files":$files,"mcp_inventory":"$mcp"}
EOF
  BUNDLE="$OUT/$NAME.tar.gz"
  COPYFILE_DISABLE=1 tar -czf "$BUNDLE" --exclude .truncated -C "$WORK" "$NAME"
  chmod 600 "$BUNDLE"
  cleanup; WORK=""
  echo "wrote $BUNDLE ($files files, mcp inventory: $mcp)"
  if [ -n "$UPLOAD_URL" ]; then
    curl --fail --silent --show-error --proto '=https' --tlsv1.2 -T "$BUNDLE" "$UPLOAD_URL" \
      && echo "uploaded $NAME.tar.gz" && rm -f "${BUNDLE:?}"
  fi
}

if [ "$(id -u)" -eq 0 ]; then
  for home in /Users/* /home/*; do
    [ -d "$home" ] || continue
    case "$(basename "$home")" in Shared|Guest|lost+found) continue ;; esac
    collect_home "$home" "$(basename "$home")"
  done
else
  collect_home "$HOME" "$(id -un)"
fi
