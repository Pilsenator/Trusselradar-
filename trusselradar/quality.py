"""Consistency checks that run on every item before it is stored and published.

The goal is that contradictory output (e.g. "activity linked to China: <Russian actor>")
can never be published silently. Rule-based summaries are verified strictly; if a check fails,
the summary is replaced by a minimal, safe text and the item is flagged. LLM summaries are
checked for disagreement with the deterministic attribution and flagged for review.
"""
from __future__ import annotations

from .classify import Matcher, attribute

COUNTRY_LABEL = {"russia": "Russland", "china": "Kina"}


def check_item(item: dict, matcher: Matcher) -> list[str]:
    problems: list[str] = []
    attr = item["attribution"]
    countries = set(attr.get("countries", []))
    primary = attr.get("primary_actors", [])
    names = {p["name"] for p in primary}

    for p in primary:
        if p["country"] not in countries:
            problems.append(f"Hovedaktør {p['name']} ({COUNTRY_LABEL.get(p['country'], p['country'])}) "
                            f"passer ikke med sakens land ({', '.join(sorted(countries)) or 'ingen'}).")

    s = item.get("summary") or {}
    text = s.get("executive_summary", "")
    if s.get("generated_by") == "regelbasert":
        hit = attribute(matcher, "", text)
        mentioned = {a["name"] for a in hit.actors} | {u["name"] for u in hit.unknown_names}
        stray = sorted(mentioned - names)
        if stray:
            problems.append(f"Sammendraget nevner aktør(er) som ikke er hovedaktør: {', '.join(stray)}.")
        for code, label in COUNTRY_LABEL.items():
            if label in text and code not in countries:
                problems.append(f"Sammendraget nevner {label}, men saken er ikke knyttet til {label}.")
    elif s.get("generated_by", "").startswith("llm"):
        nexus = s.get("state_nexus")
        llm_countries = {"russia": {"russia"}, "china": {"china"}, "both": {"russia", "china"}}.get(nexus)
        if llm_countries is not None and countries and not (llm_countries & countries):
            problems.append(f"Modellen vurderer opphav som «{nexus}», mens den automatiske attribusjonen sier "
                            f"{', '.join(sorted(countries))}. Kontroller primærkilden.")
    return problems
