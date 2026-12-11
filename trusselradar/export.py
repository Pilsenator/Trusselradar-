"""Exports: dashboard index, IOC CSV, plain-text blocklists, STIX 2.1 bundle, Atom feed, digest."""
from __future__ import annotations

import csv
import io
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from .config import Config
from .store import Store, now_iso, parse_iso, write_json

NS = uuid.UUID("6f4b1d2e-6c5e-4a0e-9b62-747275737365")  # namespace for deterministic STIX ids
PRIORITY_ORDER = {"kritisk": 0, "høy": 1, "middels": 2, "lav": 3}
BLOCKLIST_TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "sha512"]


def _sort_key(item: dict) -> str:
    return item.get("published") or item.get("first_seen") or ""


def _compact(item: dict) -> dict:
    s = item.get("summary", {})
    return {
        "id": item["id"],
        "title": item["title"],
        "url": item["url"],
        "source_id": item["source_id"],
        "source_name": item["source_name"],
        "source_tier": item["source_tier"],
        "source_kind": item["source_kind"],
        "published": item.get("published"),
        "first_seen": item.get("first_seen"),
        "countries": item["attribution"]["countries"],
        "actors": sorted({*(a["name"] for a in item["attribution"]["actors"] if a["mentions"] >= 2 or a["in_title"]),
                          *(s.get("actors") or [])}),
        "other_actor_names": [u["name"] for u in item["attribution"].get("other_actor_names", [])][:5],
        "priority": item["priority"],
        "priority_score": item["priority_score"],
        "relevance_score": item["relevance"]["score"],
        "relevance_categories": [v["label"] for v in item["relevance"]["categories"].values()],
        "executive_summary": s.get("executive_summary", ""),
        "summary_by": s.get("generated_by", ""),
        "ioc_counts": item.get("ioc_counts", {}),
        "cves": [i["value"] for i in item.get("iocs", []) if i["type"] == "cve"][:12],
    }


def _window(items: list[dict], days: int) -> list[dict]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    return [i for i in items if (parse_iso(_sort_key(i)) or datetime.now(timezone.utc)) >= cutoff]


def _stix_ts(iso: str | None) -> str:
    dt = parse_iso(iso) or datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, kind + ':' + key)}"


def _pattern(ioc: dict) -> str | None:
    v = ioc["value"].replace("\\", "\\\\").replace("'", "\\'")
    t = ioc["type"]
    return {
        "ipv4": f"[ipv4-addr:value = '{v}']",
        "ipv6": f"[ipv6-addr:value = '{v}']",
        "domain": f"[domain-name:value = '{v}']",
        "url": f"[url:value = '{v}']",
        "email": f"[email-addr:value = '{v}']",
        "md5": f"[file:hashes.MD5 = '{v}']",
        "sha1": f"[file:hashes.'SHA-1' = '{v}']",
        "sha256": f"[file:hashes.'SHA-256' = '{v}']",
        "sha512": f"[file:hashes.'SHA-512' = '{v}']",
    }.get(t)


def stix_bundle(items: list[dict]) -> dict:
    ident = {
        "type": "identity", "spec_version": "2.1", "id": _sid("identity", "trusselradar"),
        "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
        "name": "Trusselradar (automatisk OSINT-innsamling)", "identity_class": "system",
    }
    objects: dict[str, dict] = {ident["id"]: ident}
    for item in items:
        ts = _stix_ts(item.get("published") or item.get("first_seen"))
        refs: list[str] = []
        sets = []
        for a in item["attribution"]["actors"]:
            if a["mentions"] < 2 and not a["in_title"]:
                continue
            sid = _sid("intrusion-set", a["name"])
            objects.setdefault(sid, {
                "type": "intrusion-set", "spec_version": "2.1", "id": sid, "created": ts, "modified": ts,
                "name": a["name"], "aliases": sorted(set(a.get("matched", [])) - {a["name"]}) or None,
                "description": f"Attribuert til {a['country']} ({a.get('sponsor', '')}).",
                "created_by_ref": ident["id"],
            })
            if objects[sid].get("aliases") is None:
                objects[sid].pop("aliases", None)
            sets.append(sid)
            refs.append(sid)
        for ioc in item.get("iocs", []):
            if ioc["type"] == "cve":
                vid = _sid("vulnerability", ioc["value"])
                objects.setdefault(vid, {
                    "type": "vulnerability", "spec_version": "2.1", "id": vid, "created": ts, "modified": ts,
                    "name": ioc["value"], "created_by_ref": ident["id"],
                    "external_references": [{"source_name": "cve", "external_id": ioc["value"]}],
                })
                refs.append(vid)
                continue
            pat = _pattern(ioc)
            if not pat:
                continue
            iid = _sid("indicator", f"{ioc['type']}:{ioc['value']}")
            if iid not in objects:
                objects[iid] = {
                    "type": "indicator", "spec_version": "2.1", "id": iid, "created": ts, "modified": ts,
                    "name": f"{ioc['type']}: {ioc['value']}", "pattern": pat, "pattern_type": "stix",
                    "valid_from": ts, "indicator_types": ["malicious-activity"],
                    "confidence": 85 if ioc["confidence"] == "high" else 50,
                    "created_by_ref": ident["id"],
                    "external_references": [{"source_name": item["source_name"], "url": item["url"]}],
                }
            refs.append(iid)
            if len(sets) == 1:
                rid = _sid("relationship", f"{iid}|{sets[0]}")
                objects.setdefault(rid, {
                    "type": "relationship", "spec_version": "2.1", "id": rid, "created": ts, "modified": ts,
                    "relationship_type": "indicates", "source_ref": iid, "target_ref": sets[0],
                    "created_by_ref": ident["id"],
                })
                refs.append(rid)
        rep_id = _sid("report", item["id"])
        objects[rep_id] = {
            "type": "report", "spec_version": "2.1", "id": rep_id, "created": ts, "modified": ts,
            "name": item["title"], "published": ts, "report_types": ["threat-report"],
            "description": item.get("summary", {}).get("executive_summary", ""),
            "labels": [f"prioritet:{item['priority']}", *(f"land:{c}" for c in item["attribution"]["countries"])],
            "object_refs": list(dict.fromkeys(refs)) or [ident["id"]],
            "created_by_ref": ident["id"],
            "external_references": [{"source_name": item["source_name"], "url": item["url"]}],
        }
    bundle_key = ",".join(sorted(i["id"] for i in items))
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, 'bundle:' + bundle_key)}", "objects": list(objects.values())}


def atom_feed(items: list[dict], site_url: str) -> str:
    updated = now_iso()
    out = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<feed xmlns="http://www.w3.org/2005/Atom">',
        "<title>Trusselradar – russiske og kinesiske statlige aktører</title>",
        "<id>urn:trusselradar:feed</id>",
        f"<updated>{updated}</updated>",
    ]
    if site_url:
        out.append(f'<link href="{escape(site_url)}"/>')
    for it in items:
        title = f"[{it['priority'].upper()}] {it['title']}"
        link = f"{site_url.rstrip('/')}/#item={it['id']}" if site_url else it["url"]
        summary = it.get("summary", {}).get("executive_summary", "")
        actors = ", ".join(a["name"] for a in it["attribution"]["actors"][:4])
        out += [
            "<entry>",
            f"<title>{escape(title)}</title>",
            f"<id>urn:trusselradar:item:{it['id']}</id>",
            f'<link href="{escape(link)}"/>',
            f'<link rel="related" href="{escape(it["url"])}"/>',
            f"<updated>{_sort_key(it) or updated}</updated>",
            f"<author><name>{escape(it['source_name'])}</name></author>",
            f"<summary>{escape(summary + (' Aktører: ' + actors if actors else ''))}</summary>",
            "</entry>",
        ]
    out.append("</feed>")
    return "\n".join(out) + "\n"


def export_all(cfg: Config, store: Store) -> dict:
    data = cfg.data_dir
    items = sorted(store.iter_items(), key=_sort_key, reverse=True)
    window_days = int(cfg.setting("exports", "window_days", default=180))
    recent = _window(items, window_days)

    # Dashboard index
    actors_cfg = [{"name": a["name"], "country": a["country"], "sponsor": a.get("sponsor", ""),
                   "telecom_focus": bool(a.get("telecom_focus")), "note": a.get("note", "")}
                  for a in cfg.actors.get("actors", [])]
    write_json(data / "index.json", {
        "generated_at": now_iso(),
        "item_count": len(items),
        "items": [_compact(i) for i in items],
    }, compact=True)
    write_json(data / "sources.json", {
        "generated_at": now_iso(),
        "sources": [s.to_public() | {"status": store.state["sources"].get(s.id, {})} for s in cfg.sources],
    })
    write_json(data / "actors.json", {"actors": actors_cfg})

    # IOC CSV (all confidence levels) + blocklists (high confidence only)
    exp = data / "exports"
    exp.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "confidence", "defanged", "origin", "item_id", "published", "priority",
                "countries", "actors", "source", "title", "url"])
    min_conf = cfg.setting("exports", "blocklist_min_confidence", default="high")
    block: dict[str, set[str]] = {t: set() for t in BLOCKLIST_TYPES + ["cve"]}
    for it in recent:
        actors = ";".join(a["name"] for a in it["attribution"]["actors"] if a["mentions"] >= 2 or a["in_title"])
        for ioc in it.get("iocs", []):
            w.writerow([ioc["type"], ioc["value"], ioc["confidence"], int(bool(ioc.get("defanged"))), ioc.get("origin", ""),
                        it["id"], it.get("published") or "", it["priority"], ";".join(it["attribution"]["countries"]),
                        actors, it["source_name"], it["title"], it["url"]])
            if ioc["type"] == "cve":
                block["cve"].add(ioc["value"])
            elif ioc["type"] in block and (min_conf == "medium" or ioc["confidence"] == "high"):
                block[ioc["type"]].add(ioc["value"])
    (exp / "iocs.csv").write_text(buf.getvalue(), encoding="utf-8")
    header = f"# Trusselradar – generert {now_iso()} – siste {window_days} dager – konfidens >= {min_conf}\n"
    header += "# Kontroller mot egen allowlist før automatisk blokkering.\n"
    for t, vals in block.items():
        (exp / f"{t}.txt").write_text(header + "".join(f"{v}\n" for v in sorted(vals)), encoding="utf-8")
    write_json(exp / "stix2-bundle.json", stix_bundle(recent))

    site_url = os.environ.get("TRUSSELRADAR_SITE_URL", cfg.setting("site_url", default="") or "")
    n = int(cfg.setting("exports", "atom_feed_items", default=60))
    (cfg.site_dir / "feed.xml").write_text(atom_feed(items[:n], site_url), encoding="utf-8")
    return {"items": len(items), "recent": len(recent), "blocklist": {k: len(v) for k, v in block.items()}}


def digest_markdown(cfg: Config, store: Store, days: int = 7) -> str:
    items = [i for i in _window(list(store.iter_items()), days)]
    items.sort(key=lambda i: (PRIORITY_ORDER.get(i["priority"], 9), -i["priority_score"]))
    lines = [f"# Trusselradar – sammendrag siste {days} dager", "", f"_Generert {now_iso()}. {len(items)} saker._", ""]
    for it in items:
        s = it.get("summary", {})
        actors = ", ".join(sorted({a["name"] for a in it["attribution"]["actors"] if a["mentions"] >= 2 or a["in_title"]}))
        lines += [
            f"## [{it['priority'].upper()}] {it['title']}",
            f"*{it['source_name']} · {(it.get('published') or '')[:10]} · {', '.join(it['attribution']['countries'])}"
            + (f" · {actors}" if actors else "") + f"* — [kilde]({it['url']})",
            "",
            s.get("executive_summary", ""),
            "",
        ]
        if s.get("recommended_actions"):
            lines += ["**Anbefalte tiltak:**", *[f"- {a}" for a in s["recommended_actions"]], ""]
        c = it.get("ioc_counts", {})
        if c:
            lines += ["IOC-er: " + ", ".join(f"{k}: {v}" for k, v in c.items()), ""]
    return "\n".join(lines)
