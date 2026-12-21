"""Command line interface.

    python -m trusselradar run                 # hent, analyser, lagre og eksporter
    python -m trusselradar run --source talos  # bare én kilde
    python -m trusselradar add-url URL         # analyser en enkeltartikkel manuelt
    python -m trusselradar validate-sources    # sjekk at alle kilder svarer
    python -m trusselradar export              # bygg eksporter og dashboard-data på nytt
    python -m trusselradar digest --days 7     # Markdown-sammendrag for ledelsen
    python -m trusselradar remove ITEM_ID      # fjern en sak (f.eks. falsk positiv)
    python -m trusselradar reset-excluded      # vurder forkastede saker på nytt etter katalogendringer
    python -m trusselradar reset-excluded --source crowdstrike  # bare én kilde (f.eks. etter rettet tekstuttrekk)
    python -m trusselradar rebuild             # utled hovedaktører/sammendrag på nytt + kvalitetskontroll
    python -m trusselradar requeue --all       # hent og analyser alle saker på nytt
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from . import fetch as F
from .config import load_config
from .export import digest_markdown, export_all
from .notify import notify
from .pipeline import Pipeline


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, format="%(message)s", stream=sys.stdout)
    for noisy in ("urllib3", "httpx", "anthropic", "charset_normalizer"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def cmd_run(cfg, args) -> int:
    p = Pipeline(cfg)
    stats = p.run(only=args.source or None, limit=args.limit)
    exp = export_all(cfg, p.store)
    sent = 0 if args.no_notify else notify(cfg, p.new_items)
    print(json.dumps({"run": stats, "export": exp, "notified": sent}, ensure_ascii=False))
    return 0


def cmd_add_url(cfg, args) -> int:
    p = Pipeline(cfg)
    src = cfg.source(args.source) if args.source else None
    if src is None:
        from .config import Source
        src = Source(id="manual", name=args.source_name or "Manuelt lagt til", org="", kind="vendor", tier=args.tier,
                     feed=None, html=args.url, link_pattern=".")
    entry = F.Entry(src.id, args.url, args.title or "", None)
    item = p.process(entry, src, force=args.force)
    p.store.save_state()
    export_all(cfg, p.store)
    if item is None:
        print("Artikkelen ble ikke tatt inn (under terskel eller for gammel). Bruk --force for å overstyre.")
        return 1
    print(json.dumps({k: item[k] for k in ("id", "title", "priority", "priority_score", "ioc_counts")}, ensure_ascii=False, indent=1))
    return 0


def cmd_validate(cfg, args) -> int:
    http = F.Http(cfg)
    bad = 0
    for src in cfg.sources:
        if not src.enabled:
            continue
        state: dict = {}
        entries, err = F.discover(http, src, state)
        ok = bool(entries)
        bad += 0 if ok else 1
        newest = max((e.published for e in entries if e.published), default="–")
        mark = "OK " if ok else "FEIL"
        print(f"[{mark}] {src.id:16s} {len(entries):3d} oppføringer  nyeste: {newest[:10]}  {err or ''}")
    print(f"\n{bad} kilde(r) svarte ikke." if bad else "\nAlle kilder svarte.")
    return 1 if bad and args.strict else 0


def cmd_export(cfg, args) -> int:
    p = Pipeline(cfg)
    print(json.dumps(export_all(cfg, p.store), ensure_ascii=False))
    return 0


def cmd_digest(cfg, args) -> int:
    p = Pipeline(cfg)
    md = digest_markdown(cfg, p.store, days=args.days)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"Skrev {args.out}")
    else:
        print(md)
    return 0


def cmd_remove(cfg, args) -> int:
    p = Pipeline(cfg)
    item = p.store.load_item(args.item_id)
    if not item or not p.store.delete_item(args.item_id):
        print("Fant ikke saken.")
        return 1
    p.store.mark_seen(F.canonical_url(item["url"]), "removed_manually", title=item["title"][:200])
    p.store.save_state()
    export_all(cfg, p.store)
    print(f"Fjernet {args.item_id}: {item['title']}")
    return 0


def cmd_rebuild(cfg, args) -> int:
    from .pipeline import rebuild_items
    p = Pipeline(cfg)
    stats = rebuild_items(p.store, p.matcher)
    stats["statlig_nyheter_fjernet"] = p.rebuild_state_news()
    stats["norge"] = p.rebuild_norway()
    export_all(cfg, p.store)
    print(json.dumps({"rebuild": stats}, ensure_ascii=False))
    for it in p.store.iter_items():
        for w in it.get("quality_warnings", []):
            print(f"  ⚠ {it['id']} {it['title'][:60]}: {w}")
    return 0


def cmd_requeue(cfg, args) -> int:
    p = Pipeline(cfg)
    items = list(p.store.iter_items())
    chosen = items if args.all else [i for i in items if i["id"] in set(args.item_ids)]
    for it in chosen:
        p.store.delete_item(it["id"])
        p.store.state["seen"].pop(F.canonical_url(it["url"]), None)
        # Without this, a 304 Not Modified from the feed would hide the article from the next run
        src = cfg.source(it["source_id"])
        for url in (src.feed_urls if src else []):
            p.store.state["http_cache"].pop(url, None)
    p.store.save_state()
    export_all(cfg, p.store)
    print(f"{len(chosen)} sak(er) hentes og analyseres på nytt ved neste kjøring.")
    return 0


def cmd_reset_excluded(cfg, args) -> int:
    p = Pipeline(cfg)
    seen = p.store.state["seen"]
    statuses = {"excluded"} | ({"excluded_by_llm"} if args.include_llm else set())
    keys = [k for k, v in seen.items() if v.get("status") in statuses
            and (not args.source or v.get("source") in args.source)]
    for k in keys:
        del seen[k]
    # A 304 Not Modified from the feed would otherwise hide the articles
    if not args.source:
        p.store.state["http_cache"] = {}
    else:
        for sid in args.source:
            src = cfg.source(sid)
            for url in (src.feed_urls if src else []):
                p.store.state.get("http_cache", {}).pop(url, None)
    p.store.save_state()
    print(f"{len(keys)} forkastede artikler vurderes på nytt ved neste kjøring.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trusselradar", description="Trusselradar – RU/CN statlige cyberaktører")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--config-dir", help="alternativ konfigurasjonsmappe")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="hent og analyser nye saker")
    r.add_argument("--source", action="append", help="kilde-id (kan gjentas)")
    r.add_argument("--limit", type=int, help="maks antall artikler å behandle")
    r.add_argument("--no-notify", action="store_true")
    r.set_defaults(func=cmd_run)

    a = sub.add_parser("add-url", help="analyser en enkelt URL")
    a.add_argument("url")
    a.add_argument("--source", help="kilde-id fra sources.yaml")
    a.add_argument("--source-name")
    a.add_argument("--title")
    a.add_argument("--tier", type=int, default=2)
    a.add_argument("--force", action="store_true", help="ta inn selv om terskelen ikke nås")
    a.set_defaults(func=cmd_add_url)

    v = sub.add_parser("validate-sources", help="sjekk at kildene svarer")
    v.add_argument("--strict", action="store_true", help="returner feilkode hvis noen kilde feiler")
    v.set_defaults(func=cmd_validate)

    e = sub.add_parser("export", help="bygg eksporter på nytt")
    e.set_defaults(func=cmd_export)

    d = sub.add_parser("digest", help="Markdown-sammendrag")
    d.add_argument("--days", type=int, default=7)
    d.add_argument("--out")
    d.set_defaults(func=cmd_digest)

    rm = sub.add_parser("remove", help="fjern en sak")
    rm.add_argument("item_id")
    rm.set_defaults(func=cmd_remove)

    rb = sub.add_parser("rebuild", help="utled hovedaktører og sammendrag på nytt for lagrede saker, og kjør kvalitetskontroll")
    rb.set_defaults(func=cmd_rebuild)

    rq = sub.add_parser("requeue", help="hent og analyser saker på nytt (f.eks. etter forbedret tekstuttrekk)")
    rq.add_argument("item_ids", nargs="*")
    rq.add_argument("--all", action="store_true")
    rq.set_defaults(func=cmd_requeue)

    rx = sub.add_parser("reset-excluded", help="vurder forkastede artikler på nytt (etter endringer i aktørkatalogen)")
    rx.add_argument("--include-llm", action="store_true", help="ta også med saker LLM-en forkastet")
    rx.add_argument("--source", action="append", help="bare forkastede artikler fra denne kilde-id-en (kan gjentas)")
    rx.set_defaults(func=cmd_reset_excluded)

    args = ap.parse_args(argv)
    _setup_logging(args.verbose)
    cfg = load_config(Path(args.config_dir) if args.config_dir else None)
    return args.func(cfg, args)


if __name__ == "__main__":
    sys.exit(main())
