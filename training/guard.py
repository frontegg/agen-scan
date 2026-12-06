"""Refuse to write real data inside the folder that syncs to other machines."""
from __future__ import annotations

import os
import sys
from pathlib import Path


def guard_root(repo: Path, base: Path = Path("/")) -> Path:
    """The folder that syncs: `<base>/Users/<name>/<top>` or `<base>/home/<name>/<top>`.

    A repository outside such a path is guarded by its parent folder.
    """
    repo = Path(os.path.realpath(repo))
    base = Path(os.path.realpath(base))
    try:
        parts = repo.relative_to(base).parts
    except ValueError:
        return repo.parent
    if len(parts) >= 3 and parts[0] in ("Users", "home"):
        return base.joinpath(*parts[:3])
    return repo.parent


def _default_root() -> Path:
    return guard_root(Path(__file__).resolve().parent.parent)


def refuse_synced_path(path: str, root: Path | None = None) -> None:
    """Exit with code 2 when `path` is inside the guard root."""
    root = _default_root() if root is None else Path(root)
    real = Path(os.path.realpath(path))
    # samefile also catches a case variant on a case-insensitive volume.
    for ancestor in (real, *real.parents):
        try:
            inside = os.path.samefile(ancestor, root)
        except OSError:  # a part of a new file path does not exist yet
            continue
        if inside:
            print(f"error: {path} is inside {root}, which syncs to other machines. "
                  "Write real data under ~/agen-demo.", file=sys.stderr)
            raise SystemExit(2)
