"""Loading of YAML configuration (sources, actors, keywords, settings)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = Path(os.environ.get("TRUSSELRADAR_CONFIG", ROOT / "config"))


@dataclass
class Source:
    id: str
    name: str
    org: str
    kind: str
    tier: int
    rationale: str = ""
    feed: str | list | None = None
    html: str | None = None
    lang: str = "en"
    type: str = "rss"
    link_pattern: str | None = None
    extract_iocs: bool = True
    enabled: bool = True

    @property
    def feed_urls(self) -> list[str]:
        if not self.feed:
            return []
        return list(self.feed) if isinstance(self.feed, (list, tuple)) else [self.feed]

    @property
    def track(self) -> str:
        return "norge" if self.lang == "nb" else "statlig"

    def to_public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "org": self.org,
            "kind": self.kind,
            "tier": self.tier,
            "feed": self.feed_urls[0] if self.feed_urls else None,
            "lang": self.lang,
            "html": self.html,
            "enabled": self.enabled,
            "rationale": " ".join(self.rationale.split()),
        }


@dataclass
class Config:
    settings: dict[str, Any]
    sources: list[Source]
    actors: dict[str, Any]
    keywords: dict[str, Any]
    norway: dict[str, Any] = field(default_factory=dict)
    root: Path = ROOT

    @property
    def data_dir(self) -> Path:
        return self.root / self.settings.get("data_dir", "docs/data")

    @property
    def site_dir(self) -> Path:
        return self.root / self.settings.get("site_dir", "docs")

    def source(self, source_id: str) -> Source | None:
        return next((s for s in self.sources if s.id == source_id), None)

    def setting(self, *path: str, default: Any = None) -> Any:
        node: Any = self.settings
        for key in path:
            if not isinstance(node, dict) or key not in node:
                return default
            node = node[key]
        return node


def _load_yaml(path: Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def load_config(config_dir: Path | None = None, root: Path | None = None) -> Config:
    cdir = Path(config_dir) if config_dir else CONFIG_DIR
    settings = _load_yaml(cdir / "settings.yaml")
    raw_sources = _load_yaml(cdir / "sources.yaml").get("sources", [])
    sources = []
    for raw in raw_sources:
        known = {k: v for k, v in raw.items() if k in Source.__dataclass_fields__}
        src = Source(**known)
        if src.html and not src.link_pattern:
            raise ValueError(f"Kilde {src.id}: 'html' krever 'link_pattern'")
        if not src.feed and not src.html:
            raise ValueError(f"Kilde {src.id}: mangler både 'feed' og 'html'")
        sources.append(src)
    ids = [s.id for s in sources]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplikate kilde-id-er i sources.yaml")
    return Config(
        settings=settings,
        sources=sources,
        actors=_load_yaml(cdir / "actors.yaml"),
        norway=_load_yaml(cdir / "norway.yaml") if (cdir / "norway.yaml").exists() else {},
        keywords=_load_yaml(cdir / "keywords.yaml"),
        root=Path(root) if root else ROOT,
    )
