from pathlib import Path

from trusselradar.config import load_config
from trusselradar.extract import extract_iocs, find_ioc_links, html_to_article, refang

FIX = Path(__file__).parent / "fixtures"
CFG = load_config()
ALLOW = set(CFG.settings["domain_allowlist"]) | {"testlab.example"}
EXACT = set(CFG.settings["exact_allowlist"])


def _iocs(text):
    return {(i.type, i.value): i for i in extract_iocs(text, allow_sub=ALLOW, allow_exact=EXACT)}


def _article():
    return html_to_article((FIX / "article_salt.html").read_text(), "https://testlab.example/blog/salt")


def test_refang_variants():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("hXXp[://]bad(.)org") == "http://bad.org"
    assert refang("user[@]mail[dot]ru") == "user@mail.ru"
    assert refang("1.2.3[.]4") == "1.2.3.4"


def test_article_metadata_and_noise_removed():
    art = _article()
    assert art.title.startswith("Salt Typhoon targets carrier")
    assert art.published.startswith("2026-12-09")
    assert "evil-sidebar.com" not in art.text  # <aside class="related-posts">
    assert "privacy@testlab.example" not in art.text  # footer


def test_expected_iocs_found():
    found = _iocs(_article().text)
    for key in [
        ("ipv4", "45.61.135.10"), ("ipv4", "185.220.101.4"), ("ipv6", "2a01:4f8:c17:b8f::2"),
        ("domain", "cisco-update.net"), ("domain", "telemetry-gw.top"),
        ("url", "https://cisco-update.net/ios/upd.bin"), ("email", "noc-support@telecom-alerts.com"),
        ("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
        ("md5", "5d41402abc4b2a76b9719d911017c592"), ("sha1", "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"),
        ("cve", "CVE-2023-20198"), ("mitre_attack", "T1090.003"),
    ]:
        assert key in found, key


def test_defanged_values_kept_even_on_allowlisted_platform():
    found = _iocs(_article().text)
    ioc = found[("domain", "d3a1b2c3.cloudfront.net")]
    assert ioc.defanged and ioc.confidence == "high"


def test_false_positives_filtered():
    found = _iocs(_article().text)
    values = {v for (_, v) in found}
    for bad in ["system.net", "libc.so", "update.zip", "10.20.30.40", "192.168.1.1", "1.0.0.1",
                "research@testlab.example", "www.cisa.gov", "github.com",
                "0123456789abcdef0123456789abcdef01234567"]:
        assert bad not in values, bad
    assert not any(t == "url" and "cisa.gov" in v for (t, v) in found)


def test_confidence_from_ioc_section():
    found = _iocs(_article().text)
    assert found[("ipv4", "185.220.101.4")].confidence == "high"  # in IOC table, not defanged


def test_medium_confidence_outside_section():
    text = ("Intro paragraph. " * 30) + "The actor used plain-c2.example.ru for staging.\n" + ("More text. " * 30)
    found = _iocs(text)
    assert found[("domain", "plain-c2.example.ru")].confidence == "medium"


def test_ioc_links_to_github_files():
    links = find_ioc_links(_article())
    assert links == ["https://raw.githubusercontent.com/testlab/iocs/main/2026/salt-typhoon-iocs.csv"]
