"""Regression tests for the VAPOR PANDA defect (Dec 2026).

CrowdStrike's article pages yielded only the "recent posts" list as article text. That list is
identical on every page, so cross-article template removal stripped all of it, and the item was
scored on its title alone: relevance 0, no IOCs, priority "lav", for a report that names two
telecom operators as victims. Nothing flagged it.
"""
from pathlib import Path

import pytest

from trusselradar.classify import build_matcher
from trusselradar.config import Source, load_config
from trusselradar.extract import html_to_article
from trusselradar.pipeline import Pipeline, thin_priority_floor
from tests.test_pipeline import FakeResp

FIX = Path(__file__).parent / "fixtures"
CFG = load_config()
M = build_matcher(CFG.actors)

TEMPLATE_ONLY = ("<html><body><main><section class='recent-posts'>"
                 "<article><span>12/10/26</span><h3><a href='/blog/vp'>New Details Emerge on VAPOR PANDA's Global Campaign</a></h3></article>"
                 "<article><span>12/09/26</span><h3><a href='/blog/b'>Mass Opportunistic Exploitation of CVE-2026-142748</a></h3></article>"
                 "<article><span>12/08/26</span><h3><a href='/blog/c'>Patch Tuesday Analysis December 2026</a></h3></article>"
                 "</section></main></body></html>")


def test_body_outside_article_element_is_extracted():
    art = html_to_article((FIX / "article_body_outside_article.html").read_text(), "https://v.example/blog/vp")
    assert "blind XXE" in art.text and "golden ticket" in art.text
    assert "Patch Tuesday" not in art.text  # the cards are not the root any more


def test_wrapper_with_noise_word_in_class_keeps_body():
    html = ("<html><body><div class='post-share-wrapper'>"
            + "".join(f"<p>Paragraph {i}: APT28 operators targeted carrier routers and VPN gateways in Europe.</p>" for i in range(12))
            + "<div class='share'><a href='#'>Share on X</a></div></div></body></html>")
    art = html_to_article(html, "https://v.example/x")
    assert "Paragraph 11" in art.text and "Share on X" not in art.text


def test_share_widget_is_still_removed():
    html = ("<html><body><article>" + "".join(f"<p>Body paragraph {i} about Volt Typhoon and edge devices.</p>" for i in range(10))
            + "<div class='social-share'><p>Share this article with your colleagues on social media today.</p></div>"
            "</article></body></html>")
    art = html_to_article(html, "https://v.example/x")
    assert "Body paragraph 9" in art.text and "colleagues" not in art.text


def test_jsonld_article_body_is_captured():
    art = html_to_article((FIX / "article_jsonld_only.html").read_text(), "https://v.example/blog/vp")
    assert "golden ticket" in art.alt_text and "WebLogic" in art.alt_text


def test_thin_priority_floor():
    th = {"priority_thresholds": {"kritisk": 72, "høy": 52, "middels": 32}}
    assert thin_priority_floor(th, "lav", 22, 1) == ("høy", 52)
    assert thin_priority_floor(th, "lav", 22, 2) == ("middels", 32)
    assert thin_priority_floor(th, "kritisk", 80, 1) == ("kritisk", 80)


def _run(tmp_path, monkeypatch, vapor_page: str):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    pages = {"vp": vapor_page, "b": TEMPLATE_ONLY, "c": TEMPLATE_ONLY}

    class Http:
        max_attachment = 10**7

        def get(self, url, **kw):
            if url.endswith("/feed"):
                titles = {"vp": "New Details Emerge on VAPOR PANDA's Global Campaign",
                          "b": "Mass Opportunistic Exploitation of CVE-2026-142748",
                          "c": "Patch Tuesday Analysis December 2026"}
                items = "".join(f"<item><title>{t}</title><link>https://v.example/blog/{k}</link>"
                                "<pubDate>Thu, 10 Dec 2026 06:00:00 +0000</pubDate></item>" for k, t in titles.items())
                return FakeResp(url, f"<?xml version='1.0'?><rss version='2.0'><channel><title>x</title>{items}</channel></rss>",
                                "application/rss+xml")
            return FakeResp(url, pages[url.rsplit("/", 1)[-1]])

    cfg = load_config(root=tmp_path)
    cfg.settings["max_age_days"] = 5000
    cfg.sources = [Source(id="cs", name="Vendor Blog", org="V", kind="vendor", tier=1, feed="https://v.example/feed")]
    (tmp_path / "docs").mkdir()
    p = Pipeline(cfg, http=Http())
    p.run()
    items = {i["title"]: i for i in p.store.iter_items()}
    return p, items["New Details Emerge on VAPOR PANDA's Global Campaign"]


def test_regression_vapor_panda_recovered_from_jsonld(tmp_path, monkeypatch):
    p, it = _run(tmp_path, monkeypatch, (FIX / "article_jsonld_only.html").read_text())
    assert it["extraction"]["status"] == "ok" and it["extraction"]["method"] == "json-ld"
    assert it["relevance"]["score"] > 0 and it["relevance"]["categories"]
    assert it["attribution"]["primary_actors"][0]["mentions"] > 1
    assert it["priority"] != "lav"
    assert not any("Artikkelteksten" in w for w in it.get("quality_warnings", []))


def test_regression_vapor_panda_body_outside_article(tmp_path, monkeypatch):
    p, it = _run(tmp_path, monkeypatch, (FIX / "article_body_outside_article.html").read_text())
    assert it["extraction"]["status"] == "ok" and it["extraction"]["method"] == "html"
    assert it["relevance"]["categories"] and it["priority"] != "lav"


def test_thin_article_is_flagged_not_buried(tmp_path, monkeypatch):
    """No extractor can recover the body: the item must be flagged and kept visible."""
    p, it = _run(tmp_path, monkeypatch, TEMPLATE_ONLY)
    assert it["extraction"]["status"] == "thin"
    assert it["priority"] == "høy"  # tier 1 floor, so the daily brief reads the primary source
    assert any("Artikkelteksten kunne ikke hentes ut" in w for w in it["quality_warnings"])
    assert "kunne ikke hentes ut automatisk" in it["summary"]["executive_summary"]
    st = p.store.state["sources"]["cs"]
    assert st["extraction"]["thin"] == 3 and "extraction_warning" in st
    # the other two posts were excluded on thin text; they are marked so they can be reset later
    thin_seen = [v for v in p.store.state["seen"].values() if v.get("status") == "excluded"]
    assert thin_seen and all(v.get("thin") for v in thin_seen)
