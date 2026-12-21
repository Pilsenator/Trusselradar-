"""Executive summaries.

With ANTHROPIC_API_KEY set, Claude writes a Norwegian executive summary, assesses relevance
for a large technology/telecom company, confirms or rejects the Russia/China state-actor
attribution and flags likely false-positive IOC candidates.

Without a key, a rule-based Norwegian summary is composed from metadata only (actors,
categories, IOC counts, CVEs). It never copies sentences from the source article, so the
published dataset stays clear of copyrighted text.
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

log = logging.getLogger(__name__)

SYSTEM_PROMPT = """Du er senior trusseletterretningsanalytiker i en stor nordisk teknologi- og \
telekomvirksomhet (mobil- og fastnett, internett-backbone, datasenter, skytjenester, \
bedriftsmarked). Du skriver korte, presise beslutningsgrunnlag for CISO og ledergruppe, og \
tekniske prioriteringer for SOC og nettverksdrift.

Regler:
- Skriv på {language}. Bruk etablerte engelske fagtermer der det er naturlig (f.eks. zero-day, edge-enhet, C2).
- Bygg kun på kildeteksten. Ikke finn på fakta, aktører, CVE-er eller IOC-er.
- Skill mellom det kilden påstår og det som er bekreftet. Gjengi kildens attribusjon og sikkerhetsgrad.
- Ikke siter lange tekstbiter fra kilden. Formuler med egne ord.
- Svar KUN med ett gyldig JSON-objekt etter skjemaet du får."""

USER_TEMPLATE = """Kilde: {source} (nivå {tier}, {kind})
Tittel: {title}
Publisert: {published}
URL: {url}

Automatisk forhåndsklassifisering (kan være feil):
- Hovedaktør(er): {actors}
- Land: {countries}
- Relevanskategorier: {categories}

IOC-kandidater funnet automatisk (type: verdi). Marker de som tydelig IKKE er ondsinnede indikatorer
(legitime tjenester, referanser, eksempler, forfatterens egne domener, ofre som bare nevnes):
{ioc_candidates}

KILDETEKST (kan være avkortet):
\"\"\"
{text}
\"\"\"

Returner JSON med nøyaktig disse feltene:
{{
  "state_nexus": "russia" | "china" | "both" | "none" | "unclear",
  "state_nexus_rationale": "én setning om hvorfor",
  "actors": ["kanoniske aktørnavn som kilden faktisk knytter aktiviteten til"],
  "executive_summary": "3–5 setninger for ledelsen: hva skjedde, hvem står bak (med kildens sikkerhetsgrad), hvem rammes, hvorfor det betyr noe for oss",
  "key_points": ["3–6 korte tekniske nøkkelpunkter: initial tilgang, TTP-er, verktøy, infrastruktur, CVE-er"],
  "targeted_sectors": ["sektorer/regioner som rammes"],
  "telecom_tech_relevance": 1-5,
  "relevance_rationale": "1–2 setninger om relevans for en stor nordisk teknologi- og telekomaktør",
  "recommended_actions": ["2–5 konkrete tiltak: patching, jakt, deteksjon, konfigurasjon"],
  "confidence": "høy" | "middels" | "lav",
  "benign_iocs": ["verdier fra kandidatlisten som ikke er ondsinnede"],
  "incident": {{
    "victim": "navngitt offer, eller null",
    "actor_type": "statlig" | "kriminell" | "hacktivist" | "ukjent",
    "actor_type_rationale": "hva i kilden som tilsier aktørtypen, og om det er en påstand fra aktøren selv",
    "attack_method": "hvordan angrepet ble utført, kort",
    "initial_access": "inngangsvektor slik kilden beskriver den, eller «ikke oppgitt»"
  }}
}}
Feltet "incident" fylles bare ut når saken gjelder et konkret angrep; ellers null.
Gjelder saken et angrep mot en norsk virksomhet uten statlig aktør, sett "state_nexus" til "unclear", ikke "none"."""


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    head = int(limit * 0.75)
    return text[:head] + "\n[…]\n" + text[-(limit - head):]


def _parse_json(raw: str) -> dict[str, Any]:
    raw = raw.strip()
    raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.MULTILINE).strip()
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end < 0:
        raise ValueError("fant ikke JSON i modellsvaret")
    return json.loads(raw[start:end + 1])


def llm_available(cfg) -> bool:
    return bool(cfg.setting("llm", "enabled", default=True) and os.environ.get("ANTHROPIC_API_KEY"))


def llm_summary(cfg, *, item: dict, text: str, ioc_candidates: list[dict]) -> dict[str, Any]:
    import anthropic  # imported lazily so the tool runs without the SDK

    model = os.environ.get("TRUSSELRADAR_MODEL") or cfg.setting("llm", "model", default="claude-sonnet-5-5")
    language = cfg.setting("llm", "language", default="norsk bokmål")
    cand = [c for c in ioc_candidates if c["type"] in ("domain", "url", "email", "ipv4", "ipv6")][:200]
    cand_txt = "\n".join(f"{c['type']}: {c['value']}" for c in cand) or "(ingen)"
    prompt = USER_TEMPLATE.format(
        source=item["source_name"], tier=item["source_tier"], kind=item["source_kind"],
        title=item["title"], published=item.get("published") or "ukjent", url=item["url"],
        actors=", ".join(a["name"] for a in item["attribution"].get("primary_actors", [])) or "ingen tydelig hovedaktør",
        countries=", ".join(item["attribution"]["countries"]) or "uklart",
        categories=", ".join(v["label"] for v in item["relevance"]["categories"].values()) or "ingen",
        ioc_candidates=cand_txt,
        text=_truncate(text, int(cfg.setting("llm", "max_input_chars", default=24000))),
    )
    client = anthropic.Anthropic()
    resp = client.messages.create(
        model=model,
        max_tokens=int(cfg.setting("llm", "max_output_tokens", default=1800)),
        system=SYSTEM_PROMPT.format(language=language),
        messages=[{"role": "user", "content": prompt}],
    )
    raw = "".join(getattr(b, "text", "") for b in resp.content)
    data = _parse_json(raw)
    data["generated_by"] = f"llm:{model}"
    # Only candidates we actually sent may be removed
    sent = {c["value"] for c in cand}
    data["benign_iocs"] = [v for v in data.get("benign_iocs", []) if v in sent]
    try:
        data["telecom_tech_relevance"] = max(1, min(5, int(data.get("telecom_tech_relevance", 3))))
    except (TypeError, ValueError):
        data["telecom_tech_relevance"] = None
    return data


COUNTRY_NO = {"russia": "Russland", "china": "Kina"}
TYPE_NO = {
    "ipv4": "IPv4-adresser", "ipv6": "IPv6-adresser", "domain": "domener", "url": "URL-er",
    "email": "e-postadresser", "md5": "MD5", "sha1": "SHA1", "sha256": "SHA256", "sha512": "SHA512",
}


def norway_rule_summary(item: dict) -> dict[str, Any]:
    """Norwegian incident: what, who (type + basis), how (method, initial access), sector."""
    n = item["norway"]
    victim = (n.get("victim") or {}).get("name")
    methods = [m.lower() for m in n.get("methods", [])]
    method_txt = " og ".join(methods[:2]) if methods else "et cyberangrep"
    sector_txt = f" innen {', '.join(s.lower() for s in n['sectors'][:2])}" if n.get("sectors") else ""
    target = f"{victim}" if victim else "norsk virksomhet"
    claimed = " Aktøren har selv tatt på seg angrepet (påstand, ikke verifisert)." if n.get("claimed") else ""
    vectors = [v for v in n.get("vectors", []) if v != "Ikke oppgitt"]
    parts = [
        f"{item['source_name']} melder om {method_txt} mot {target}{sector_txt}.",
        f"Antatt aktørtype: {n['actor_type_label'].lower()} ({n['actor_type_basis']}).{claimed}",
        f"Inngangsvektor: {', '.join(vectors).lower()}." if vectors else "Inngangsvektor er ikke oppgitt i kilden.",
    ]
    actions = ["Les primærkilden og vurder om egne leverandører, kunder eller samme bransje er berørt."]
    if "Løsepengevirus" in n.get("methods", []):
        actions.append("Sjekk om virksomheten er leverandør eller kunde, og om delte data kan være lekket.")
    if "VPN/brannmur/edge-enhet" in vectors or "Utnyttet sårbarhet" in vectors:
        actions.append("Kontroller patchstatus på tilsvarende edge-utstyr i eget miljø.")
    if "DDoS/tjenestenekt" in n.get("methods", []):
        actions.append("Kontroller DDoS-beskyttelse for egne publikumstjenester.")
    return {
        "state_nexus": "unclear", "state_nexus_rationale": "", "actors": [p["name"] for p in item["attribution"].get("primary_actors", [])],
        "executive_summary": " ".join(parts), "key_points": [], "targeted_sectors": n.get("sectors", []),
        "telecom_tech_relevance": None, "relevance_rationale": "", "recommended_actions": actions,
        "confidence": "lav", "benign_iocs": [], "generated_by": "regelbasert",
    }


def rule_summary(item: dict) -> dict[str, Any]:
    """Deterministic Norwegian summary built from extracted metadata only."""
    if item.get("norway") and "statlig" not in item.get("tracks", ["statlig"]):
        return norway_rule_summary(item)
    attr = item["attribution"]
    rel = item["relevance"]
    primary = attr.get("primary_actors", [])
    actor_txt = ", ".join(
        f"{a['name']} ({COUNTRY_NO.get(a['country'], a['country'])}"
        + (f", {a['sponsor']}" if a.get("source") == "katalog" and a.get("sponsor") else "") + ")"
        for a in primary[:3]
    )
    country_txt = " og ".join(COUNTRY_NO.get(c, c) for c in attr["countries"]) or "uklart land"
    counts = item.get("ioc_counts", {})
    net = sum(counts.get(t, 0) for t in ("ipv4", "ipv6", "domain", "url", "email"))
    hashes = sum(counts.get(t, 0) for t in ("md5", "sha1", "sha256", "sha512"))
    cves = [i["value"] for i in item.get("iocs", []) if i["type"] == "cve"][:6]
    cats = [v["label"] for v in sorted(rel["categories"].values(), key=lambda v: -v["score"])][:3]

    if actor_txt:
        parts = [f"{item['source_name']} rapporterer aktivitet knyttet til {country_txt}: {actor_txt}."]
    else:
        parts = [f"{item['source_name']} omtaler statlig aktivitet knyttet til {country_txt}. "
                 "Ingen enkeltaktør står sentralt i teksten."]
    thin = (item.get("extraction") or {}).get("status") == "thin"
    if thin:
        parts.append("Artikkelteksten kunne ikke hentes ut automatisk, så vurderingen bygger bare på tittelen.")
    if cats:
        parts.append(f"Relevansområder for oss: {', '.join(cats).lower()}.")
    if net or hashes:
        parts.append(f"Det er trukket ut {net} nettverksindikatorer og {hashes} filhasher.")
    if cves:
        parts.append(f"Sårbarheter som nevnes: {', '.join(cves)}.")

    actions = []
    if cves:
        actions.append(f"Verifiser eksponering og patchstatus for {', '.join(cves[:4])}.")
    if net:
        actions.append("Søk etter nettverksindikatorene i DNS-, proxy-, NetFlow- og brannmurlogger (minst 90 dager tilbake).")
    if hashes:
        actions.append("Søk etter filhashene i EDR og legg dem inn i blokkeringslister.")
    if "network_infrastructure" in rel["categories"] or rel.get("telecom_actor"):
        actions.append("Kontroller integritet og konfigurasjon på berørte nettverks- og edge-enheter.")
    actions.append("Les primærkilden for TTP-er og deteksjonslogikk.")

    if item.get("norway"):
        n = item["norway"]
        vectors = [v for v in n.get("vectors", []) if v != "Ikke oppgitt"]
        parts.append("Saken gjelder også norske virksomheter"
                     + (f" ({', '.join(n['sectors'][:2]).lower()})" if n.get("sectors") else "")
                     + (f"; oppgitt inngangsvektor: {', '.join(vectors).lower()}" if vectors else "") + ".")
    return {
        "state_nexus": "both" if len(attr["countries"]) > 1 else (attr["countries"][0] if attr["countries"] else "unclear"),
        "state_nexus_rationale": "Regelbasert: basert på aktørnavn og attribusjonsfraser i teksten.",
        "actors": [a["name"] for a in primary],
        "executive_summary": " ".join(parts),
        "key_points": [],
        "targeted_sectors": [],
        "telecom_tech_relevance": None,
        "relevance_rationale": "",
        "recommended_actions": actions,
        "confidence": "lav",
        "benign_iocs": [],
        "generated_by": "regelbasert",
    }


def safe_summary(item: dict, problems: list[str]) -> dict[str, Any]:
    """Minimal text used if a rule-based summary fails the consistency checks."""
    countries = " og ".join(COUNTRY_NO.get(c, c) for c in item["attribution"]["countries"]) or "uklart land"
    return rule_summary(item) | {
        "executive_summary": f"{item['source_name']} omtaler statlig aktivitet knyttet til {countries}. "
                             "Les primærkilden for aktør og detaljer.",
        "actors": [],
        "generated_by": "regelbasert",
        "fallback_reason": problems,
    }
