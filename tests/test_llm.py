"""LLM path with a mocked Anthropic client (no network, no key needed)."""
import json
import sys
import types

from trusselradar.pipeline import Pipeline

from tests.test_pipeline import FakeHttp, env  # noqa: F401 – reuse fixture


def _install_fake_anthropic(monkeypatch, payload: dict):
    calls = {}

    class Messages:
        def create(self, **kw):
            calls.update(kw)
            block = types.SimpleNamespace(type="text", text="```json\n" + json.dumps(payload) + "\n```")
            return types.SimpleNamespace(content=[block])

    class Client:
        def __init__(self, *a, **k):
            self.messages = Messages()

    monkeypatch.setitem(sys.modules, "anthropic", types.SimpleNamespace(Anthropic=Client))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    return calls


BASE = {
    "state_nexus": "china", "state_nexus_rationale": "Kilden attribuerer til Salt Typhoon.",
    "actors": ["Salt Typhoon"], "executive_summary": "Kort norsk sammendrag.",
    "key_points": ["Cisco IOS XE"], "targeted_sectors": ["telekom"], "telecom_tech_relevance": 5,
    "relevance_rationale": "Direkte relevant.", "recommended_actions": ["Patch IOS XE"],
    "confidence": "høy", "benign_iocs": ["telemetry-gw.top", "not-in-candidates.com"],
}


def test_llm_summary_and_benign_removal(env, monkeypatch):  # noqa: F811
    cfg, http = env
    calls = _install_fake_anthropic(monkeypatch, BASE)
    p = Pipeline(cfg, http=http)
    p.run()
    it = next(p.store.iter_items())
    assert it["summary"]["generated_by"].startswith("llm:")
    assert it["summary"]["executive_summary"] == "Kort norsk sammendrag."
    values = {i["value"] for i in it["iocs"]}
    assert "telemetry-gw.top" not in values
    assert {i["value"] for i in it["iocs_removed"]} == {"telemetry-gw.top"}
    assert "norsk" in calls["system"]
    assert "cisco-update.net" in calls["messages"][0]["content"]


def test_llm_can_exclude(env, monkeypatch):  # noqa: F811
    cfg, http = env
    _install_fake_anthropic(monkeypatch, BASE | {"state_nexus": "none"})
    p = Pipeline(cfg, http=http)
    stats = p.run()
    assert stats.get("included", 0) == 0
    assert any(v["status"] == "excluded_by_llm" for v in p.store.state["seen"].values())


def test_llm_failure_falls_back(env, monkeypatch):  # noqa: F811
    cfg, http = env

    class Boom:
        def __init__(self, *a, **k):
            raise RuntimeError("api down")

    monkeypatch.setitem(sys.modules, "anthropic", types.SimpleNamespace(Anthropic=Boom))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    p = Pipeline(cfg, http=http)
    p.run()
    it = next(p.store.iter_items())
    assert it["summary"]["generated_by"] == "regelbasert"
    assert "api down" in it["llm_error"]
