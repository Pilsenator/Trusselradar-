"""Norway track: cyberattacks against Norwegian organisations, any actor type.

Two steps:
1. Scope: does the text describe an attack with a Norwegian victim/context?
2. Classification: actor type (statlig/hacktivist/kriminell/ukjent), attack method,
   initial access vector, victim sector, named groups, and whether attribution is a *claim*.

The classification is keyword based and deliberately conservative: it reports what the text
says ("ikke oppgitt" when nothing is said) and never guesses a vector.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .classify import Attribution

CLAIM_RE = re.compile(
    r"\bhevder\b|\bhevdet\b|\b(?:tar|tok|tatt) på seg\b|\bpåtatt\b|\bclaim(?:s|ed)?\b|\btook responsibility\b",
    re.IGNORECASE,
)
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


def _term_rx(term: str) -> re.Pattern:
    prefix = term.endswith("*")
    t = term[:-1] if prefix else term
    body = re.escape(t).replace(r"\ ", r"[\s\-]+")
    tail = r"[\wæøåÆØÅ-]*" if prefix else r"(?![\wæøåÆØÅ])"
    flags = 0 if (t.isupper() and len(t) > 2 and not prefix) else re.IGNORECASE
    return re.compile(rf"(?<![\wæøåÆØÅ]){body}{tail}", flags)


def _compile(terms) -> list[tuple[str, re.Pattern]]:
    return [(t.rstrip("*"), _term_rx(t)) for t in terms or []]


@dataclass
class NorwayMatcher:
    norway: list
    attack: list
    foreign: list
    actor_types: dict  # key -> (label, [(term, rx)], [(group, rx)])
    methods: dict
    vectors: dict
    sectors: dict
    incident: list
    context: list
    negation: list
    org_markers: list
    cyber: list


def build_norway_matcher(cfg: dict, extra_groups: list[str] | None = None) -> NorwayMatcher:
    at = {}
    for key, v in (cfg.get("actor_types") or {}).items():
        groups = list(v.get("groups") or [])
        if key == "kriminell" and extra_groups:
            groups += [g for g in extra_groups if len(g) >= 4]
        at[key] = (v.get("label", key), _compile(v.get("terms")), _compile(dict.fromkeys(groups)))

    def cats(name):
        return {k: (v.get("label", k), _compile(v.get("terms"))) for k, v in (cfg.get(name) or {}).items()}

    return NorwayMatcher(
        norway=_compile(cfg.get("norway_terms")), attack=_compile(cfg.get("attack_terms")),
        foreign=_compile(cfg.get("foreign_terms")), actor_types=at,
        methods=cats("methods"), vectors=cats("vectors"), sectors=cats("sectors"),
        incident=[re.compile(p, re.IGNORECASE) for p in cfg.get("incident_patterns") or []],
        context=[re.compile(p, re.IGNORECASE) for p in cfg.get("context_patterns") or []],
        negation=[re.compile(p, re.IGNORECASE) for p in cfg.get("negation_patterns") or []],
        org_markers=[re.compile(p) for p in cfg.get("norwegian_org_markers") or []],
        cyber=_compile(cfg.get("cyber_terms")),
    )


def is_cyber(nm: "NorwayMatcher", text: str) -> bool:
    return bool(_hits(nm.cyber, text))


def _any(rxs, text) -> bool:
    return any(rx.search(text) for rx in rxs)


def incident_kind(nm: NorwayMatcher, title: str, lead: str) -> str:
    """«hendelse» (a concrete victim was attacked) or «kontekst» (trends, advice, law enforcement)."""
    if _any(nm.incident, title) and not _any(nm.context, title):
        return "hendelse"
    if _any(nm.context, title):
        return "kontekst"
    return "hendelse" if _any(nm.incident, lead) else "kontekst"


def _hits(pairs, text) -> list[str]:
    return [t for t, rx in pairs if rx.search(text)]


def in_scope(nm: NorwayMatcher, title: str, lead: str, text: str, lang: str) -> dict | None:
    """Return scope evidence if this is an attack with Norwegian context, else None."""
    head = f"{title}\n{lead}"
    if _any(nm.negation, head):
        return None
    if lang == "nb":
        attack_head = _hits(nm.attack, head)
        if not attack_head:
            return None
        body = text[:1500]
        nor = _hits(nm.norway, head + "\n" + body)
        nor_head = _hits(nm.norway, head)
        foreign = _hits(nm.foreign, head + "\n" + text[:600])
        if foreign and not nor_head:
            return None  # «USAs luftforsvar …», «… i Australia»: foreign incident in a Norwegian outlet
        org = any(rx.search(head + "\n" + body) for rx in nm.org_markers)
        if nor or org:
            return {"basis": "norsk kilde, norsk tilknytning i teksten", "attack_terms": attack_head[:5],
                    "norway_terms": (nor or ["norsk virksomhet (AS/ASA/.no/kommune)"])[:5]}
        return None  # Norwegian outlets also cover foreign incidents: require an explicit Norwegian link
    for sent in _SENT_SPLIT.split(f"{title}. {lead}. {text[:20000]}"):
        if len(sent) > 600:
            continue
        nor = _hits(nm.norway, sent)
        if nor and any(n not in ("kommune", "fylkeskommune") for n in nor):
            att = _hits(nm.attack, sent)
            if att:
                return {"basis": "norsk tilknytning i samme setning som angrep", "attack_terms": att[:5],
                        "norway_terms": nor[:5]}
    return None


def _dedupe_groups(names: set[str]) -> list[str]:
    """«NoName057» and «NoName057(16)» are the same group: keep the most specific name."""
    keep = [n for n in names if not any(o != n and o.lower().startswith(n.lower()) for o in names)]
    return sorted(keep)


def sector_from_activity(cfg: dict, activity: str | None) -> list[str]:
    """Map ransomware.live's English industry label to our Norwegian sector labels."""
    if not activity:
        return []
    m = (cfg.get("ransomware_live_activity") or {})
    for key, label in m.items():
        if key.lower() in activity.lower():
            return [label]
    return []


def classify_incident(nm: NorwayMatcher, title: str, text: str, attr: Attribution) -> dict:
    full = f"{title}\n{text}"
    head = f"{title}\n{text[:600]}"  # victim sector: title and lead, not every organisation named in the article
    evidence: dict[str, list[str]] = {}
    groups: dict[str, list[str]] = {}
    for key, (_, terms, grp) in nm.actor_types.items():
        evidence[key] = _hits(terms, full)
        groups[key] = _hits(grp, full)

    state_actors = [p["name"] for p in attr.primary]
    if state_actors:
        actor_type, basis = "statlig", f"navngitt statlig aktør: {', '.join(state_actors[:3])}"
    elif groups.get("hacktivist"):
        actor_type, basis = "hacktivist", f"navngitt gruppe: {', '.join(groups['hacktivist'][:3])}"
    elif groups.get("kriminell"):
        actor_type, basis = "kriminell", f"navngitt løsepengegruppe: {', '.join(groups['kriminell'][:3])}"
    elif evidence.get("hacktivist"):
        actor_type, basis = "hacktivist", f"stikkord: {', '.join(evidence['hacktivist'][:3])}"
    elif evidence.get("kriminell"):
        actor_type, basis = "kriminell", f"stikkord: {', '.join(evidence['kriminell'][:3])}"
    elif attr.phrases or evidence.get("statlig"):
        actor_type = "statlig"
        basis = "attribusjonsfrase: " + ", ".join((attr.phrases or evidence["statlig"])[:3])
    else:
        actor_type, basis = "ukjent", "ingen opplysninger om aktør i teksten"

    def labels(cat):
        return [label for _, (label, pairs) in cat.items() if _hits(pairs, full)]

    vectors = labels(nm.vectors)
    return {
        "actor_type": actor_type,
        "actor_type_label": {"statlig": "Statlig/statsstøttet", "hacktivist": "Hacktivist",
                             "kriminell": "Kriminell", "ukjent": "Ukjent"}[actor_type],
        "actor_type_basis": basis,
        "claimed": bool(CLAIM_RE.search(full)),
        "groups": _dedupe_groups({g for v in groups.values() for g in v}),
        "methods": labels(nm.methods),
        "vectors": vectors or ["Ikke oppgitt"],
        "sectors": [label for _, (label, pairs) in nm.sectors.items() if _hits(pairs, head)],
    }
