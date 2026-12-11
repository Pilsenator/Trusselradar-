"""File-based storage under docs/data so that GitHub Pages can serve it directly.

    docs/data/state.json          run state (seen URLs, HTTP cache, source health)
    docs/data/items/<id>.json     one file per curated item
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def write_json(path: Path, data: Any, *, compact: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        if compact:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
        else:
            json.dump(data, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    tmp.replace(path)


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Store:
    def __init__(self, data_dir: Path):
        self.dir = Path(data_dir)
        self.items_dir = self.dir / "items"
        self.state_path = self.dir / "state.json"
        self.state: dict[str, Any] = read_json(self.state_path, {}) or {}
        self.state.setdefault("seen", {})
        self.state.setdefault("http_cache", {})
        self.state.setdefault("sources", {})
        self.state.pop("boilerplate", None)
        self.boilerplate_path = self.dir / "boilerplate.json"
        self.boilerplate: dict[str, Any] = read_json(self.boilerplate_path, {}) or {}

    # ---- seen URLs
    def is_seen(self, canon: str) -> bool:
        rec = self.state["seen"].get(canon)
        if rec is None:
            return False
        # Transient errors are retried up to three times
        return not (rec.get("status") == "error" and rec.get("tries", 1) < 3)

    def mark_seen(self, canon: str, status: str, **extra: Any) -> None:
        prev = self.state["seen"].get(canon, {})
        rec = {"status": status, "ts": now_iso(), **extra}
        if status == "error":
            rec["tries"] = prev.get("tries", 0) + 1
        self.state["seen"][canon] = rec

    def prune_seen(self, keep_days: int = 180) -> None:
        cutoff = datetime.now(timezone.utc) - timedelta(days=keep_days)
        seen = self.state["seen"]
        for k in [k for k, v in seen.items() if (parse_iso(v.get("ts")) or cutoff) < cutoff and v.get("status") != "included"]:
            del seen[k]

    def save_state(self) -> None:
        write_json(self.state_path, self.state)
        write_json(self.boilerplate_path, self.boilerplate, compact=True)

    # ---- items
    def save_item(self, item: dict) -> None:
        write_json(self.items_dir / f"{item['id']}.json", item)

    def load_item(self, item_id: str) -> dict | None:
        return read_json(self.items_dir / f"{item_id}.json")

    def delete_item(self, item_id: str) -> bool:
        p = self.items_dir / f"{item_id}.json"
        if p.exists():
            p.unlink()
            return True
        return False

    def iter_items(self) -> Iterator[dict]:
        if not self.items_dir.exists():
            return
        for p in sorted(self.items_dir.glob("*.json")):
            with open(p, encoding="utf-8") as fh:
                yield json.load(fh)
