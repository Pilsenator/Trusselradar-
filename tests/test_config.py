import re

from trusselradar.classify import build_matcher
from trusselradar.config import load_config


def test_config_loads_and_is_consistent():
    cfg = load_config()
    assert len(cfg.sources) >= 20
    for s in cfg.sources:
        assert s.tier in (1, 2, 3)
        assert s.kind in ("gov", "vendor", "news")
        assert s.rationale.strip(), s.id
        if s.link_pattern:
            re.compile(s.link_pattern)
    countries = set(cfg.actors["countries"])
    for a in cfg.actors["actors"]:
        assert a["country"] in countries, a["name"]
        assert a["aliases"], a["name"]
    build_matcher(cfg.actors)


def test_no_alias_belongs_to_two_countries():
    cfg = load_config()
    seen = {}
    for a in cfg.actors["actors"]:
        for al in a["aliases"]:
            key = al.lower()
            assert seen.get(key, a["country"]) == a["country"], al
            seen[key] = a["country"]
