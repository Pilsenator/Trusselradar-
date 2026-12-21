"""Norway track: scope detection, classification, ransomware.live and weekly statistics."""
import json

import pytest

from trusselradar.classify import attribute, build_matcher
from trusselradar.config import Source, load_config
from trusselradar.export import export_all
from trusselradar.norway import build_norway_matcher, classify_incident, in_scope
from trusselradar.pipeline import Pipeline
from trusselradar.quality import check_item
from tests.test_pipeline import FakeResp

CFG = load_config()
M = build_matcher(CFG.actors)
NM = build_norway_matcher(CFG.norway)

BING = "http://www.bing.com/news/apiclick.aspx?ref=FexRss&aid=&tid=x&url={}&c=1&mkt=en-us"
ARTICLES = {
    "kommune": ("Kommune rammet av løsepengevirus",
                "<p>Synthetic. Nordvik kommune ble natt til mandag rammet av løsepengevirus. Angriperne kom inn via "
                "en upatchet sårbarhet i kommunens VPN-løsning. Løsepengegruppen Akira har tatt på seg angrepet.</p>"),
    "ddos": ("Russisk hackergruppe hevder å stå bak dataangrep mot Norge",
             "<p>Synthetic. Den prorussiske gruppen NoName057(16) tok på seg DDoS-angrepet som slo ut nettsidene til "
             "flere norske kraftselskap i helgen.</p>"),
    "frankrike": ("Franske dagligvarekjeder rammet av dataangrep",
                  "<p>Synthetic. Flere kjeder i Frankrike er rammet. Det er ingen kjent norsk tilknytning.</p>"),
    "ikea": ("Datalekkasje fra Ikea – nordmenn rammet",
             "<p>Synthetic. Kunder i Norge er berørt av en datalekkasje hos en internasjonal møbelkjede.</p>"),
    "ikea2": ("Ikea utsatt for global datalekkasje – norske kunder rammet",
              "<p>Synthetic. Møbelkjeden bekrefter at også kunder i Norge er berørt av lekkasjen.</p>"),
    "trend": ("Tidobling i meldinger om dataangrep mot norske virksomheter",
              "<p>Synthetic. Datatilsynet fikk 700 varsler om dataangrep i november, mot 70 i fjor.</p>"),
    "negasjon": ("Utsatt for omfattende IT-problemer: – Ingenting som tyder på dataangrep",
                 "<p>Synthetic. Kommunen har hatt driftsproblemer i Norge hele dagen.</p>"),
    "australia": ("Flere hackerangrep mot dagligvarekjeder i Australia",
                  "<p>Synthetic. Kjedene i Australia er rammet. Norske kjeder er ikke berørt.</p>"),
    "junk": ("For 21 min siden",
             "<p>Synthetic. Tripletex er utsatt for et hackerangrep, og kunder i Norge kan være rammet.</p>"),
}
RL = [
    {"activity": "Construction", "country": "NO", "data_size": "120 GB", "description": "", "discovered": "2026-12-11 08:00:00",
     "group_name": "thegentlemen", "post_title": "Testbygg AS", "post_url": "http://x.onion/a", "published": "2026-12-11 07:00:00",
     "ransom": "", "website": "testbygg.no"},
]


class Http:
    max_attachment = 10**7

    def get(self, url, **kw):
        if "bing.com/news/search" in url:
            items = "".join(
                f"<item><title>{t}</title><link>{BING.format('https%3a%2f%2fnyheter.example%2f' + k)}</link>"
                "<pubDate>Wed, 09 Dec 2026 10:00:00 GMT</pubDate><description>Synthetic.</description></item>"
                for k, (t, _) in ARTICLES.items())
            return FakeResp(url, f"<?xml version='1.0'?><rss version='2.0'><channel><title>b</title>{items}</channel></rss>",
                            "application/rss+xml")
        if "ransomware.live" in url:
            r = FakeResp(url, json.dumps(RL), "application/json")
            r.json = lambda: RL
            return r
        k = url.rsplit("/", 1)[-1]
        t, body = ARTICLES[k]
        if k == "junk":
            t = "Tripletex utsatt for hackerangrep"
        return FakeResp(url, f"<html><head><title>{t}</title></head><body><article><h1>{t}</h1>{body}</article></body></html>")


@pytest.fixture()
def run(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    cfg = load_config(root=tmp_path)
    cfg.settings["max_age_days"] = 5000
    cfg.sources = [
        Source(id="no-nyheter", name="Norske nyheter", org="Bing", kind="news", tier=3, lang="nb",
               feed=["https://www.bing.com/news/search?q=dataangrep&format=rss"], extract_iocs=False),
        Source(id="rl", name="ransomware.live – norske ofre", org="rl", kind="news", tier=3, lang="nb",
               type="ransomware_live", feed="https://api.ransomware.live/v2/countryvictims/NO", extract_iocs=False),
    ]
    (tmp_path / "docs").mkdir()
    p = Pipeline(cfg, http=Http())
    p.run()
    export_all(cfg, p.store)
    items = {it["title"]: it for it in p.store.iter_items()}
    return cfg, p, items


def test_scope(run):
    _, _, items = run
    assert "Franske dagligvarekjeder rammet av dataangrep" not in items
    assert "Kommune rammet av løsepengevirus" in items
    assert "Datalekkasje fra Ikea – nordmenn rammet" in items
    # Bing links are unwrapped to the publisher's own URL
    assert items["Kommune rammet av løsepengevirus"]["url"] == "https://nyheter.example/kommune"


def test_ransomware_incident_classified(run):
    _, _, items = run
    n = items["Kommune rammet av løsepengevirus"]["norway"]
    assert n["actor_type"] == "kriminell" and "Akira" in n["groups"] and n["claimed"]
    assert "Løsepengevirus" in n["methods"]
    assert {"Utnyttet sårbarhet", "VPN/brannmur/edge-enhet"} <= set(n["vectors"])
    assert "Offentlig forvaltning" in n["sectors"]
    s = items["Kommune rammet av løsepengevirus"]["summary"]["executive_summary"]
    assert "kriminell" in s and "vpn" in s.lower()


def test_hacktivist_ddos_gets_both_tracks(run):
    _, _, items = run
    it = items["Russisk hackergruppe hevder å stå bak dataangrep mot Norge"]
    assert set(it["tracks"]) == {"statlig", "norge"}
    assert it["norway"]["actor_type"] == "hacktivist" and it["norway"]["claimed"]
    assert it["norway"]["groups"] == ["NoName057(16)"]
    assert "DDoS/tjenestenekt" in it["norway"]["methods"] and "Energi og kraft" in it["norway"]["sectors"]
    assert it.get("weak_attribution")  # phrase only, no named state actor
    assert it["priority"] in ("lav", "middels", "høy")


def test_unknown_actor_and_vector_are_reported_as_unknown(run):
    _, _, items = run
    n = items["Datalekkasje fra Ikea – nordmenn rammet"]["norway"]
    assert n["actor_type"] == "ukjent" and n["vectors"] == ["Ikke oppgitt"]


def test_ransomware_live_victims(run):
    _, _, items = run
    it = items["Løsepengegruppen thegentlemen hevder angrep på Testbygg AS"]
    assert it["tracks"] == ["norge"] and it["norway"]["victim"]["website"] == "testbygg.no"
    assert it["norway"]["claimed"] and it["norway"]["actor_type"] == "kriminell"
    assert it["norway"]["sectors"] == ["Bygg og anlegg"]


def test_all_norway_items_pass_quality_checks(run):
    _, _, items = run
    for it in items.values():
        assert not check_item(it, M), (it["title"], check_item(it, M))
        assert "statlig" in it["tracks"] or it["attribution"]["countries"] == []


def test_weekly_stats(run):
    cfg, _, _ = run
    st = json.loads((cfg.data_dir / "stats.json").read_text())
    w = st["weeks"][0]
    assert w["tracks"]["norge"] == 6  # kommune, ddos, ikea (+ikea2 merged), trend, junk→Tripletex, ransomware.live
    assert w["no_context"] == 1 and w["no_incidents"] == 5
    assert w["no_actor_types"]["Kriminell"] == 2
    assert w["no_vectors"]["Ikke oppgitt"] >= 1
    idx = json.loads((cfg.data_dir / "index.json").read_text())
    assert all(i["norway"] for i in idx["items"])


def test_same_incident_from_two_outlets_is_merged(run):
    _, p, items = run
    assert "Ikea utsatt for global datalekkasje – norske kunder rammet" not in items
    first = items["Datalekkasje fra Ikea – nordmenn rammet"]
    assert [r["title"] for r in first["also_reported"]] == ["Ikea utsatt for global datalekkasje – norske kunder rammet"]


def test_context_negation_foreign_and_junk_titles(run):
    _, _, items = run
    assert items["Tidobling i meldinger om dataangrep mot norske virksomheter"]["norway"]["kind"] == "kontekst"
    assert items["Tidobling i meldinger om dataangrep mot norske virksomheter"]["priority"] == "lav"
    assert not any("Ingenting som tyder på dataangrep" in t for t in items)
    assert "Flere hackerangrep mot dagligvarekjeder i Australia" not in items
    assert "Tripletex utsatt for hackerangrep" in items and "For 21 min siden" not in items


def test_lenient_rss_parser():
    from trusselradar.fetch import _lenient_rss
    bad = (b"<?xml version='1.0'?><rss><channel><item><title>Datainnbrudd hos X \x0b</title>"
           b"<link>https://digi.example/a</link><pubDate>Mon, 21 Dec 2026 07:11:20 +0100</pubDate></item></channel></rss>")
    items = _lenient_rss(bad)
    assert items[0]["link"] == "https://digi.example/a" and items[0]["title"].startswith("Datainnbrudd")


def test_english_source_needs_norway_in_same_sentence():
    a = attribute(M, "Akira takedown", "")
    text = "Police across Europe including Norway participated. Separately, a ransomware attack hit Belgium."
    assert in_scope(NM, "Akira takedown", "", text, "en") is None
    text2 = "Hackers compromised a Norwegian energy company via spear-phishing."
    sc = in_scope(NM, "Report", "", text2, "en")
    assert sc
    inc = classify_incident(NM, "Report", text2, a)
    assert inc["vectors"] == ["Phishing/e-post"] and inc["sectors"] == ["Energi og kraft"]


@pytest.mark.parametrize("title,expected", [
    ("Suspected Chinese hackers use Telegram to target organization in Belarus", "china"),
    ("Russian hacker jailed for attacks on U.S. and European energy facilities", "russia"),
    ("Kinesiske hackere angrep norsk forskningsinstitutt", "china"),
])
def test_journalistic_attribution_phrases(title, expected):
    from trusselradar.classify import qualifies
    a = attribute(M, title, "")
    assert qualifies(a, CFG.settings["state_score_threshold"]) and a.countries == [expected]


def test_russian_speaking_criminals_are_not_state():
    a = attribute(M, "Russian-speaking ransomware gang hits hospital", "")
    assert a.score == 0


@pytest.mark.parametrize("a,b,same", [
    ("Equinor hit by cyber attack: Norwegian Energy Giant targeted", "Cyberangrep hos Equinor: Pågår fortsatt", True),
    ("Equinor Says Cyberattack Stopped", "Equinor Cyberattack: Europe's Largest Gas Supplier Detects Attack", True),
    ("Kondomeriet utsatt for datainnbrudd", "Kunder varslet etter datainnbrudd hos Kondomeriet", True),
    ("Tripletex utsatt for hackerangrep", "Kondomeriet utsatt for datainnbrudd", False),
    ("Bank rammet av alvorlig hackerangrep", "Banker om dataangrep: Garanterer betaling", False),
    ("Polish Energy Giants Report Cyberattacks", "Norwegian Energy Giant Targeted By Hackers Says Report", False),
])
def test_same_incident_matching(a, b, same):
    from trusselradar.pipeline import _same_entity
    assert _same_entity(a, b) is same


def test_news_without_cyber_content_is_not_state_track():
    from trusselradar.norway import is_cyber
    assert not is_cyber(NM, "Nvidia-aksjen falt. Saken gjelder smugling og kinesisk etterretning.")
    assert is_cyber(NM, "Kinesisk etterretning sto bak dataangrepet.")
