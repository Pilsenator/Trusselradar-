from pathlib import Path

from trusselradar.classify import attribute, build_matcher, priority, qualifies, relevance
from trusselradar.config import load_config
from trusselradar.extract import html_to_article

FIX = Path(__file__).parent / "fixtures"
CFG = load_config()
M = build_matcher(CFG.actors)
TH = CFG.settings["state_score_threshold"]


def test_salt_typhoon_article_attributed_to_china():
    art = html_to_article((FIX / "article_salt.html").read_text(), "https://testlab.example/x")
    a = attribute(M, art.title, art.text)
    assert a.score >= TH
    assert a.countries == ["china"]
    assert a.actors[0]["name"] == "Salt Typhoon"
    assert a.actors[0]["in_title"]
    assert a.telecom_actor


def test_marketing_article_below_threshold():
    art = html_to_article((FIX / "article_marketing.html").read_text(), "https://vendor.example/x")
    a = attribute(M, art.title, art.text)
    assert not qualifies(a, TH)  # one passing mention of APT28 in marketing copy
    names = {x["name"] for x in a.actors}
    assert "APT44 / Sandworm" not in names  # "Iridium Communications" must not match IRIDIUM
    assert not a.unknown_names  # "Activision Blizzard" is not a Microsoft actor name


def test_naming_conventions_catch_new_names():
    a = attribute(M, "New actor Granular Typhoon", "Granular Typhoon hit telcos. Granular Typhoon again. GLASS BEAR too.")
    names = {u["name"] for u in a.unknown_names}
    assert "Granular Typhoon" in names and "GLASS BEAR" in names
    assert a.countries[0] == "china"


def test_apt_number_variants():
    for txt in ["APT28", "APT 28", "APT-28"]:
        a = attribute(M, "", f"{txt} phishing. {txt} again. {txt} once more.")
        assert a.actors and a.actors[0]["name"] == "APT28", txt


def test_relevance_and_priority():
    art = html_to_article((FIX / "article_salt.html").read_text(), "https://testlab.example/x")
    a = attribute(M, art.title, art.text)
    r = relevance(CFG.keywords, art.title, art.text, a)
    assert r["score"] >= 60
    assert "telecom_core" in r["categories"]
    level, score = priority(CFG.settings, state_score=a.score, relevance_score=r["score"], tier=1,
                            iocs_high=10, exploitation=True)
    assert level in ("kritisk", "høy")
    low, _ = priority(CFG.settings, state_score=5, relevance_score=5, tier=3, iocs_high=0, exploitation=False)
    assert low == "lav"


def test_gtig_2026_naming():
    title = "From Edge Appliances to Fileless Windows Residency: PLUME CASTLE Deploys FLASHHILL Bootkit"
    body = "PLUME CASTLE targeted edge appliances. PLUME CASTLE then moved to Windows hosts."
    a = attribute(M, title, body)
    assert a.score >= TH and a.countries == ["china"]
    b = attribute(M, "COLD RELIC: A Case Study", "COLD RELIC phishing. COLD RELIC again.")
    assert b.actors[0]["name"] == "Star Blizzard" and b.countries == ["russia"]
