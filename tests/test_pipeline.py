"""End-to-end test with a fake HTTP layer (no network)."""
import json
import shutil
from pathlib import Path

import pytest

from trusselradar import fetch as F
from trusselradar.config import Source, load_config
from trusselradar.export import digest_markdown, export_all
from trusselradar.pipeline import Pipeline
from trusselradar.store import Store

FIX = Path(__file__).parent / "fixtures"

FEED = """<?xml version="1.0"?><rss version="2.0"><channel><title>Test</title><link>https://testlab.example</link>
<description>t</description>
<item><title>Salt Typhoon targets carrier edge routers in Europe</title><link>https://testlab.example/blog/salt?utm_source=rss</link>
<pubDate>Wed, 09 Dec 2026 10:00:00 +0000</pubDate><description>Synthetic.</description></item>
<item><title>Five tips for a better SOC</title><link>https://testlab.example/blog/tips</link>
<pubDate>Wed, 09 Dec 2026 09:00:00 +0000</pubDate></item>
<item><title>Ancient post</title><link>https://testlab.example/blog/old</link>
<pubDate>Fri, 01 Jan 1999 09:00:00 +0000</pubDate></item>
</channel></rss>"""


class FakeResp:
    def __init__(self, url, body, ctype="text/html", status=200):
        self.url, self.status_code = url, status
        self.content = body.encode() if isinstance(body, str) else body
        self.text = body if isinstance(body, str) else body.decode()
        self.headers = {"Content-Type": ctype}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class FakeHttp:
    max_attachment = 10_000_000

    def __init__(self):
        self.calls = []

    def get(self, url, **kw):
        self.calls.append(url)
        if url.endswith("/feed"):
            return FakeResp(url, FEED, "application/rss+xml")
        if "/blog/salt" in url:
            return FakeResp(url, (FIX / "article_salt.html").read_text())
        if "/blog/tips" in url:
            return FakeResp(url, (FIX / "article_marketing.html").read_text())
        if url.endswith("salt-typhoon-iocs.csv"):
            return FakeResp(url, (FIX / "salt-typhoon-iocs.csv").read_text(), "text/plain")
        return FakeResp(url, "not found", status=404)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("NOTIFY_WEBHOOK_URL", raising=False)
    cfg = load_config(root=tmp_path)
    cfg.settings["data_dir"] = "docs/data"
    cfg.settings["max_age_days"] = 100000  # fixtures have fixed dates
    cfg.sources = [Source(id="testlab", name="Test Lab", org="Test", kind="vendor", tier=1,
                          feed="https://testlab.example/feed")]
    (tmp_path / "docs").mkdir()
    http = FakeHttp()
    return cfg, http


def test_full_run(env):
    cfg, http = env
    cfg.settings["max_age_days"] = 5000
    p = Pipeline(cfg, http=http)
    stats = p.run()
    assert stats["included"] == 1
    assert stats["skipped"] == 1  # marketing post below threshold; ancient post filtered before fetch
    assert not any("/blog/old" in c for c in http.calls)

    items = list(p.store.iter_items())
    assert len(items) == 1
    it = items[0]
    assert it["attribution"]["countries"] == ["china"]
    assert it["priority"] in ("kritisk", "høy")
    assert it["summary"]["generated_by"] == "regelbasert"
    assert "Salt Typhoon" in it["summary"]["executive_summary"]
    vals = {i["value"] for i in it["iocs"]}
    assert "103.79.77.20" in vals and "ns1.carrier-sync.info" in vals  # from the linked CSV
    assert any(a["url"].endswith(".csv") and a["iocs"] >= 3 for a in it["attachments"])

    export_all(cfg, p.store)
    data = cfg.data_dir
    idx = json.loads((data / "index.json").read_text())
    assert idx["item_count"] == 1 and idx["items"][0]["id"] == it["id"]
    csv_text = (data / "exports" / "iocs.csv").read_text()
    assert "45.61.135.10" in csv_text
    assert "cisco-update.net" in (data / "exports" / "domain.txt").read_text()
    bundle = json.loads((data / "exports" / "stix2-bundle.json").read_text())
    types = {o["type"] for o in bundle["objects"]}
    assert {"report", "indicator", "intrusion-set", "vulnerability", "relationship", "identity"} <= types
    assert (cfg.site_dir / "feed.xml").read_text().count("<entry>") == 1
    assert "Salt Typhoon" in digest_markdown(cfg, p.store, days=100000)

    # second run: nothing new, nothing re-fetched
    http.calls.clear()
    p2 = Pipeline(cfg, http=http)
    stats2 = p2.run()
    assert stats2.get("included", 0) == 0
    assert all(c.endswith("/feed") for c in http.calls)


def test_canonical_url_strips_tracking():
    assert F.canonical_url("https://A.example/x?utm_source=rss&id=3#frag") == "https://a.example/x?id=3"
    assert F.item_id("https://a.example/x?utm_medium=y") == F.item_id("https://a.example/x")


def test_requeue_clears_feed_cache(env):
    from trusselradar.__main__ import cmd_requeue
    import types
    cfg, http = env
    cfg.settings["max_age_days"] = 5000
    p = Pipeline(cfg, http=http)
    p.run()
    p.store.state["http_cache"]["https://testlab.example/feed"] = {"etag": "x"}
    p.store.save_state()
    cmd_requeue(cfg, types.SimpleNamespace(all=True, item_ids=[]))
    st = Store(cfg.data_dir).state
    assert "https://testlab.example/feed" not in st["http_cache"]
    assert not any(v["status"] == "included" for v in st["seen"].values())
