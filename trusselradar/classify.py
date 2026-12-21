"""Attribution matching (Russia/China state actors), tech/telecom relevance and priority."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

ACTOR_WEIGHT = 3
CONVENTION_WEIGHT = 3
PHRASE_WEIGHT = 2
WEAK_WEIGHT = 1
TITLE_BONUS = 4


def _alias_regex(alias: str) -> re.Pattern:
    case_sensitive = alias.isupper() and len(alias) > 2 and not re.search(r"\d", alias)
    body = re.escape(alias)
    body = body.replace(r"\ ", r"[\s\-]+")
    # APT28 / APT 28 / APT-28
    body = re.sub(r"^(APT|UNC|TA|UAC|TAG|DEV)(\\-)?(\d)", r"\1[\\s\\-]?\3", body)
    return re.compile(rf"(?<![\w-]){body}(?![\w-])", 0 if case_sensitive else re.IGNORECASE)


@dataclass
class Matcher:
    actors: list[dict]
    patterns: list[tuple[re.Pattern, dict, int]]  # (regex, actor, weight)
    conventions: list[tuple[re.Pattern, str, str]]
    phrases: list[tuple[re.Pattern, str]]
    countries: dict[str, Any]


def build_matcher(actor_cfg: dict) -> Matcher:
    pats = []
    for actor in actor_cfg.get("actors", []):
        for alias in actor.get("aliases", []):
            pats.append((_alias_regex(alias), actor, ACTOR_WEIGHT))
        for alias in actor.get("weak_aliases", []) or []:
            pats.append((_alias_regex(alias), actor, WEAK_WEIGHT))
    convs = [(re.compile(c["pattern"]), c["country"], c.get("vendor", "")) for c in actor_cfg.get("naming_conventions", [])]
    phrases = []
    for country, lst in (actor_cfg.get("generic_phrases") or {}).items():
        for ph in lst:
            phrases.append((_alias_regex(ph), country))
    for country, lst in (actor_cfg.get("generic_patterns") or {}).items():
        for pat in lst:
            phrases.append((re.compile(pat, re.IGNORECASE), country))
    return Matcher(actor_cfg.get("actors", []), pats, convs, phrases, actor_cfg.get("countries", {}))


@dataclass
class Attribution:
    score: float
    countries: list[str]
    actors: list[dict]  # [{name, country, sponsor, telecom_focus, mentions, matched}]
    unknown_names: list[dict]  # convention matches not in catalog [{name, country, vendor}]
    phrases: list[str]
    telecom_actor: bool = False
    primary: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "state_score": round(self.score, 1),
            "countries": self.countries,
            "primary_actors": self.primary,
            "actors": self.actors,
            "other_actor_names": self.unknown_names,
            "attribution_phrases": self.phrases,
        }


def _damped(count: int) -> float:
    return 1 + min(count - 1, 4) * 0.5 if count > 0 else 0


def attribute(m: Matcher, title: str, text: str) -> Attribution:
    full = f"{title}\n{text}"
    score = 0.0
    country_score: dict[str, float] = {}
    actor_hits: dict[str, dict] = {}

    for rx, actor, weight in m.patterns:
        n_body = len(rx.findall(full))
        if not n_body:
            continue
        in_title = bool(rx.search(title))
        rec = actor_hits.setdefault(actor["name"], {
            "name": actor["name"], "country": actor["country"], "sponsor": actor.get("sponsor", ""),
            "telecom_focus": bool(actor.get("telecom_focus")), "mentions": 0, "matched": [],
            "_score": 0.0, "_title": False, "_strong": False,
        })
        rec["mentions"] += n_body
        rec["matched"].append(_pretty(rx))
        rec["_title"] = rec["_title"] or in_title
        rec["_strong"] = rec["_strong"] or weight >= ACTOR_WEIGHT
        rec["_score"] = max(rec["_score"], weight)

    actors_out = []
    for rec in actor_hits.values():
        s = rec["_score"] * _damped(rec["mentions"]) + (TITLE_BONUS if rec["_title"] else 0)
        if not rec["_strong"]:
            s = min(s, 2)  # weak aliases alone can never pass the threshold
        score += s
        country_score[rec["country"]] = country_score.get(rec["country"], 0) + s
        actors_out.append({k: v for k, v in rec.items() if not k.startswith("_")}
                          | {"in_title": rec["_title"], "weak_only": not rec["_strong"]})

    known_names = {a["name"].lower() for a in actors_out}
    alias_names = {al.lower() for a in m.actors for al in a.get("aliases", [])}
    unknown: dict[str, dict] = {}
    for rx, country, vendor in m.conventions:
        for hit in rx.findall(full):
            name = hit.strip()
            key = name.lower()
            if key in alias_names or key in known_names:
                continue
            u = unknown.setdefault(key, {"name": name, "country": country, "vendor": vendor, "mentions": 0})
            u["mentions"] += 1
    for u in unknown.values():
        s = CONVENTION_WEIGHT * _damped(u["mentions"]) + (TITLE_BONUS if u["name"] in title else 0)
        score += s
        country_score[u["country"]] = country_score.get(u["country"], 0) + s

    phrases_found = []
    for rx, country in m.phrases:
        n = len(rx.findall(full))
        if n:
            s = PHRASE_WEIGHT * _damped(n) + (2 if rx.search(title) else 0)
            score += s
            country_score[country] = country_score.get(country, 0) + s
            phrases_found.append(_pretty(rx))

    unknown_list = sorted(unknown.values(), key=lambda u: -u["mentions"])
    for u in unknown_list:
        u["in_title"] = u["name"] in title
    actors_out.sort(key=lambda a: (-int(a["in_title"]), -a["mentions"]))
    primary = select_primary_actors(actors_out, unknown_list)
    countries = countries_for(primary, country_score)
    return Attribution(
        score=score,
        countries=countries,
        actors=actors_out,
        unknown_names=unknown_list,
        phrases=sorted(set(phrases_found)),
        telecom_actor=any(p["telecom_focus"] for p in primary),
        primary=primary,
    )


def qualifies(attr: "Attribution", threshold: float) -> bool:
    """State-actor track: enough score AND either a primary actor or an explicit attribution phrase.
    A single passing mention of an actor name (e.g. in marketing copy) is not enough."""
    return attr.score >= threshold and bool(attr.primary or attr.phrases)


# --------------------------------------------------------------------------- primary actors
# ONE definition of "the actor(s) this item is about", used by every consumer (summary,
# dashboard, STIX, Atom, notifications, digest). An actor mentioned in passing is never
# presented as the subject of an item.
PRIMARY_MIN_MENTIONS = 2
PRIMARY_MIN_SHARE = 0.2  # of the most-mentioned actor


def select_primary_actors(catalog: list[dict], convention: list[dict]) -> list[dict]:
    """Merge catalogue and naming-convention hits and keep only the actors the text is about.

    An actor is primary if it is named in the title, or if it is mentioned at least twice AND
    at least 20 % as often as the most-mentioned actor. Weak-alias-only hits never qualify.
    """
    cands = []
    for a in catalog:
        cands.append({
            "name": a["name"], "country": a["country"], "sponsor": a.get("sponsor", ""),
            "telecom_focus": bool(a.get("telecom_focus")), "mentions": int(a.get("mentions", 0)),
            "in_title": bool(a.get("in_title")), "source": "katalog", "_strong": not a.get("weak_only"),
            "matched": list(dict.fromkeys(a.get("matched", []))),
        })
    for u in convention:
        cands.append({
            "name": u["name"], "country": u["country"], "sponsor": f"navnekonvensjon ({u.get('vendor', '')})",
            "telecom_focus": False, "mentions": int(u.get("mentions", 0)),
            "in_title": bool(u.get("in_title")), "source": "navnekonvensjon", "_strong": True,
            "matched": [u["name"]],
        })
    if not cands:
        return []
    top = max(c["mentions"] for c in cands)
    keep = [
        c for c in cands
        if c["_strong"] and (c["in_title"] or (c["mentions"] >= PRIMARY_MIN_MENTIONS and c["mentions"] >= top * PRIMARY_MIN_SHARE))
    ]
    keep.sort(key=lambda c: (-int(c["in_title"]), -c["mentions"]))
    return [{k: v for k, v in c.items() if not k.startswith("_")} for c in keep]


def countries_for(primary: list[dict], country_score: dict[str, float]) -> list[str]:
    """Countries of an item. With primary actors, their countries ARE the item's countries
    (consistency by construction). Without, fall back to the weighted phrase/mention score."""
    if primary:
        return list(dict.fromkeys(p["country"] for p in primary))
    if not country_score:
        return []
    top = max(country_score.values())
    return sorted([c for c, v in country_score.items() if v >= max(3, top * 0.4)], key=lambda c: -country_score[c])


def _pretty(rx: re.Pattern) -> str:
    p = rx.pattern
    if len(p) > 80:  # flexible regex pattern
        return "mønster: " + ("russisk aktør" if re.search(r"Russ|russ", p) else "kinesisk aktør")
    p = re.sub(r"^\(\?<!\[\\w-\]\)|\(\?!\[\\w-\]\)$", "", p)
    p = p.replace(r"[\s\-]+", " ").replace(r"[\s\-]?", "").replace("\\", "")
    return p


# --------------------------------------------------------------------------- relevance
@lru_cache(maxsize=4)
def _keyword_regexes(cats: tuple) -> list:
    out = []
    for cat_id, label, weight, kws in cats:
        rxs = [(kw, _alias_regex(kw) if not kw.isupper() else re.compile(rf"(?<![\w-]){re.escape(kw)}(?![\w-])")) for kw in kws]
        out.append((cat_id, label, weight, rxs))
    return out


def relevance(keyword_cfg: dict, title: str, text: str, attribution: Attribution) -> dict:
    cats = tuple(
        (cid, c.get("label", cid), float(c.get("weight", 1)), tuple(c.get("keywords", [])))
        for cid, c in (keyword_cfg.get("categories") or {}).items()
    )
    full = f"{title}\n{text}"
    raw = 0.0
    hits: dict[str, dict] = {}
    for cat_id, label, weight, rxs in _keyword_regexes(cats):
        cat_score = 0.0
        matched = []
        for kw, rx in rxs:
            n = len(rx.findall(full))
            if n:
                matched.append(kw)
                cat_score += weight * (1 + min(n - 1, 3) * 0.5) / 2.5
                if rx.search(title):
                    cat_score += weight
        if matched:
            cat_score = min(cat_score, weight * 4)  # cap per category
            hits[cat_id] = {"label": label, "score": round(cat_score, 1), "keywords": matched[:12]}
            raw += cat_score
    if attribution.telecom_actor:
        raw += 18
    score = int(min(100, round(raw * 100 / 75)))
    return {"score": score, "categories": hits, "telecom_actor": attribution.telecom_actor}


def priority(settings: dict, *, state_score: float, relevance_score: int, tier: int,
             iocs_high: int, exploitation: bool, llm_relevance: int | None = None) -> tuple[str, int]:
    state_norm = min(100.0, state_score * 100 / 25)
    tier_score = {1: 100, 2: 70, 3: 40}.get(tier, 50)
    rel = relevance_score
    if llm_relevance is not None:  # 1–5 from the model
        rel = round(0.5 * relevance_score + 0.5 * (llm_relevance - 1) * 25)
    composite = 0.5 * rel + 0.25 * state_norm + 0.15 * tier_score + (6 if iocs_high >= 5 else 0) + (8 if exploitation else 0)
    composite = int(min(100, round(composite)))
    th = settings.get("priority_thresholds", {})
    if composite >= th.get("kritisk", 72):
        level = "kritisk"
    elif composite >= th.get("høy", 52):
        level = "høy"
    elif composite >= th.get("middels", 32):
        level = "middels"
    else:
        level = "lav"
    return level, composite
