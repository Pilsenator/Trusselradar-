"""Regression tests for the "China: <Russian actor>" defect (Dec 2026) and invariants that
make sure contradictory output is never published."""
import json
from pathlib import Path

import pytest

from trusselradar.classify import attribute, build_matcher
from trusselradar.config import Source, load_config
from trusselradar.export import export_all
from trusselradar.extract import html_to_article
from trusselradar.pipeline import Pipeline, finalize_quality
from trusselradar.quality import check_item
from trusselradar.summarize import rule_summary
from tests.test_pipeline import FakeResp

FIX = Path(__file__).parent / "fixtures"
CFG = load_config()
M = build_matcher(CFG.actors)


def test_passing_mention_is_not_primary():
    art = html_to_article((FIX / "article_plume.html").read_text(), "https://g.example/x")
    a = attribute(M, art.title, art.text)
    assert [p["name"] for p in a.primary] == ["PLUME CASTLE"]
    assert a.countries == ["china"]
    # COLD RELIC (Star Blizzard) and ARMORY CASTLE are still recorded, but only as passing mentions
    assert any(x["name"] == "Star Blizzard" for x in a.actors)


def test_only_passing_mentions_gives_no_primary_actor():
    a = attribute(M, "Monthly brief", "Salt Typhoon was mentioned once. The report is China-linked and PRC-nexus.")
    assert a.primary == []
    assert a.countries == ["china"]


class PlumeHttp:
    max_attachment = 10**7

    def get(self, url, **kw):
        if url.endswith("/feed"):
            return FakeResp(url, "<?xml version='1.0'?><rss version='2.0'><channel><title>x</title>"
                                 "<item><title>From Edge Appliances to Fileless Residency: PLUME CASTLE Deploys a Bootkit</title>"
                                 "<link>https://g.example/plume</link><pubDate>Wed, 09 Dec 2026 10:00:00 +0000</pubDate></item>"
                                 "</channel></rss>", "application/rss+xml")
        return FakeResp(url, (FIX / "article_plume.html").read_text())


@pytest.fixture()
def plume_run(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    cfg = load_config(root=tmp_path)
    cfg.settings["max_age_days"] = 5000
    cfg.sources = [Source(id="gtig", name="Google Threat Intelligence Group (Mandiant)", org="G", kind="vendor",
                          tier=1, feed="https://g.example/feed")]
    (tmp_path / "docs").mkdir()
    p = Pipeline(cfg, http=PlumeHttp())
    p.run()
    export_all(cfg, p.store)
    return cfg, p


def test_regression_plume_castle_end_to_end(plume_run):
    cfg, p = plume_run
    it = next(p.store.iter_items())
    text = it["summary"]["executive_summary"]
    assert "PLUME CASTLE" in text and "Kina" in text
    for wrong in ("Star Blizzard", "COLD RELIC", "Russland", "FSB", "ARMORY CASTLE"):
        assert wrong not in text, wrong
    assert not it.get("quality_warnings")
    idx = json.loads((cfg.data_dir / "index.json").read_text())
    assert idx["items"][0]["actors"] == ["PLUME CASTLE"]
    bundle = json.loads((cfg.data_dir / "exports" / "stix2-bundle.json").read_text())
    sets = [o["name"] for o in bundle["objects"] if o["type"] == "intrusion-set"]
    assert sets == ["PLUME CASTLE"]
    assert "Star Blizzard" not in (cfg.site_dir / "feed.xml").read_text()
    assert "Star Blizzard" not in (cfg.data_dir / "exports" / "iocs.csv").read_text()


def test_quality_gate_catches_and_replaces_inconsistent_summary(plume_run):
    _, p = plume_run
    it = next(p.store.iter_items())
    it["summary"]["executive_summary"] = "Kilden rapporterer aktivitet knyttet til Kina: Star Blizzard (Russland, FSB Senter 18)."
    problems = check_item(it, M)
    assert any("Star Blizzard" in x for x in problems) and any("Russland" in x for x in problems)
    finalize_quality(it, M)
    assert "Star Blizzard" not in it["summary"]["executive_summary"]
    assert it["quality_warnings"]  # flagged for the dashboard


def test_llm_disagreement_is_flagged(plume_run):
    _, p = plume_run
    it = next(p.store.iter_items())
    it["summary"] = rule_summary(it) | {"generated_by": "llm:test", "state_nexus": "russia"}
    assert check_item(it, M)


def test_published_repository_data_is_consistent():
    """Every item published in docs/data must pass the consistency checks."""
    items_dir = Path(__file__).resolve().parent.parent / "docs" / "data" / "items"
    for f in items_dir.glob("*.json"):
        item = json.loads(f.read_text())
        rerun = check_item(item, M)
        assert not rerun or item.get("quality_warnings"), (f.name, rerun)
        if item.get("summary", {}).get("generated_by") == "regelbasert":
            assert not [w for w in rerun if "Sammendraget" in w], (f.name, rerun)


def test_latest_posts_block_does_not_leak_actors_or_cves():
    art = html_to_article((FIX / "article_template_leak.html").read_text(), "https://vendor.example/blog/x")
    assert "VAPOR PANDA" not in art.text and "CVE-2026-114938" not in art.text
    a = attribute(M, art.title, art.text)
    assert a.score < CFG.settings["state_score_threshold"] and not a.primary
    # an IOC table where every hash is hyperlinked must survive
    assert "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" in art.text


def test_dated_recent_posts_block_is_removed():
    art = html_to_article((FIX / "article_template_dates.html").read_text(), "https://vendor.example/blog/y")
    assert "CVE-2026-114938" not in art.text and "Patch Tuesday" not in art.text
    assert "VAPOR PANDA continued" in art.text


def test_attack_timeline_in_article_is_kept():
    html = ("<html><body><article><h1>Intrusion timeline</h1><p>APT28 activity.</p><ul>"
            "<li>2026-11-02: initial access via VPN appliance</li><li>2026-11-05: lateral movement to HSS</li>"
            "<li>2026-11-09: exfiltration of subscriber data</li></ul></article></body></html>")
    art = html_to_article(html, "https://x.example/t")
    assert "lateral movement to HSS" in art.text


def test_shared_template_lines_are_removed_across_articles(tmp_path, monkeypatch):
    """Two articles from one source share a 'recent posts' block that no HTML rule catches.
    The shared lines must not drive attribution or IOC extraction in either article."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    template = ("<p>Recent: New Details Emerge on VAPOR PANDA Global ARTEX Campaign Today</p>"
                "<p>Recent: VAPOR PANDA Targets Cloud Tenants Across Several Regions</p>"
                "<p>Recent: Java4Shell (CVE-2026-114938) Detection and Response Guidance</p>")
    pages = {
        "a": "<p>Synthetic. This post covers our new identity product launch and partner integrations.</p>",
        "b": "<p>Synthetic. Research on prompt safety in large language models and agent guardrails.</p>",
    }

    class Http:
        max_attachment = 10**7

        def get(self, url, **kw):
            if url.endswith("/feed"):
                items = "".join(f"<item><title>Post {k} about something</title><link>https://v.example/{k}</link>"
                                "<pubDate>Wed, 09 Dec 2026 10:00:00 +0000</pubDate></item>" for k in pages)
                return FakeResp(url, f"<?xml version='1.0'?><rss version='2.0'><channel><title>x</title>{items}</channel></rss>",
                                "application/rss+xml")
            k = url.rsplit("/", 1)[-1]
            return FakeResp(url, f"<html><body><article><h1>Post {k}</h1>{pages[k]}{template}</article></body></html>")

    cfg = load_config(root=tmp_path)
    cfg.settings["max_age_days"] = 5000
    cfg.sources = [Source(id="v", name="Vendor", org="V", kind="vendor", tier=1, feed="https://v.example/feed")]
    (tmp_path / "docs").mkdir()
    p = Pipeline(cfg, http=Http())
    stats = p.run()
    assert stats.get("included", 0) == 0, "template mentions of VAPOR PANDA must not attribute unrelated posts"
