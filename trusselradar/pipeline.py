"""The collection pipeline: discover → fetch → attribute → extract IOCs → summarise → store."""
from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import boilerplate
from . import fetch as F
from .classify import attribute, build_matcher, countries_for, priority, relevance, select_primary_actors
from .config import Config, Source
from .extract import extract_iocs, find_ioc_links, html_to_article, merge_iocs, registered_domain
from .store import Store, now_iso, parse_iso
from .quality import check_item, extraction_warnings
from .summarize import llm_available, llm_summary, rule_summary, safe_summary

log = logging.getLogger(__name__)
MAX_IOCS_PER_ITEM = 3000
_EXPLOIT_RE = re.compile(r"zero[- ]day|0-day|actively exploited|exploited in the wild|in-the-wild exploitation", re.I)


class Pipeline:
    def __init__(self, cfg: Config, store: Store | None = None, http: F.Http | None = None):
        self.cfg = cfg
        self.store = store or Store(cfg.data_dir)
        self.http = http or F.Http(cfg)
        self.matcher = build_matcher(cfg.actors)
        self.threshold = float(cfg.setting("state_score_threshold", default=5))
        self.max_age = int(cfg.setting("max_age_days", default=45))
        self.allow_sub = {d.lower() for d in cfg.setting("domain_allowlist", default=[]) or []}
        self.allow_exact = {d.lower() for d in cfg.setting("exact_allowlist", default=[]) or []}
        self.use_llm = llm_available(cfg)
        self.new_items: list[dict] = []
        self.extraction_log: list[tuple[str, str]] = []  # (source id, "ok" | "thin") per analysed article

    # ------------------------------------------------------------------ discovery
    def discover(self, only: list[str] | None = None) -> list[tuple[F.Entry, Source]]:
        cands: list[tuple[F.Entry, Source, int]] = []
        for src in self.cfg.sources:
            if not src.enabled or (only and src.id not in only):
                continue
            entries, err = F.discover(self.http, src, self.store.state)
            st = self.store.state["sources"].setdefault(src.id, {})
            st["last_checked"] = now_iso()
            st["entries"] = len(entries)
            if err and not entries:
                st["last_error"] = err[:300]
                st["ok"] = False
                log.warning("%s: %s", src.id, err)
            else:
                st["ok"] = True
                st["last_ok"] = now_iso()
                st.pop("last_error", None)
                if err:
                    st["note"] = f"brukte reserve: {err[:200]}"
            for e in F.iter_unique(entries):
                canon = F.canonical_url(e.url)
                if self.store.is_seen(canon):
                    continue
                pub = parse_iso(e.published)
                if pub and pub < datetime.now(timezone.utc) - timedelta(days=self.max_age):
                    self.store.mark_seen(canon, "old")
                    continue
                # Rank: quick hit on title/summary first, then newest
                quick = attribute(self.matcher, e.title, e.summary).score
                cands.append((e, src, int(quick)))
        cands.sort(key=lambda c: (-min(c[2], 10), -(parse_iso(c[0].published) or datetime(1970, 1, 1, tzinfo=timezone.utc)).timestamp()))
        return [(e, s) for e, s, _ in cands]

    # ------------------------------------------------------------------ processing
    def fetch_article(self, entry: F.Entry) -> dict:
        resp = self.http.get(entry.url)
        resp.raise_for_status()
        ctype = resp.headers.get("Content-Type", "").lower()
        if "pdf" in ctype or entry.url.lower().endswith(".pdf"):
            text = F.fetch_text_attachment(self.http, entry.url)
            return {"text": text, "title": entry.title, "links": [], "published": None, "final_url": entry.url}
        art = html_to_article(resp.text, resp.url)
        return {"text": art.text, "title": art.title, "links": art.links, "published": art.published,
                "final_url": resp.url, "alt_text": art.alt_text}

    def _article_text(self, src: Source, iid: str, fetched: dict) -> tuple[str, dict]:
        """Article text after template removal, plus a record of how well extraction went.

        If the DOM text is (almost) all page template, the JSON-LD article body is tried. If the
        text is still too thin, the item is marked so that relevance and priority are not
        silently computed from the title alone.
        """
        min_chars = int(self.cfg.setting("min_article_chars", default=600))
        raw = fetched["text"]
        text, removed = boilerplate.strip(self.store.boilerplate, src.id, iid, raw)
        method = "html"
        alt = fetched.get("alt_text") or ""
        if len(text) < min_chars and len(alt) > len(text):
            alt_clean, alt_removed = boilerplate.strip(self.store.boilerplate, src.id, iid, alt)
            if len(alt_clean) > len(text):
                text, removed, method = alt_clean, alt_removed, "json-ld"
        info = {"status": "ok" if len(text) >= min_chars else "thin", "method": method,
                "chars": len(text), "template_lines_removed": removed}
        if info["status"] == "thin":
            log.warning("  tynn artikkeltekst (%d tegn etter malfjerning, %d linjer fjernet): %s",
                        len(text), removed, fetched.get("final_url"))
        return text, info

    def process(self, entry: F.Entry, src: Source, *, force: bool = False, fetched: dict | None = None) -> dict | None:
        canon = F.canonical_url(entry.url)
        fetched = fetched or self.fetch_article(entry)
        iid = F.item_id(entry.url)
        boilerplate.register(self.store.boilerplate, src.id, iid, fetched["text"])
        text, extraction = self._article_text(src, iid, fetched)
        art_title, art_links, art_pub = fetched["title"], fetched["links"], fetched["published"]
        final_url = fetched["final_url"]
        # Listing pages often give generic anchor text ("Read more"); prefer the page title then
        title = entry.title if len(entry.title or "") >= 15 else (art_title or entry.title or entry.url)
        title = title.strip()
        published = entry.published or F._iso(art_pub)  # noqa: SLF001
        pub_dt = parse_iso(published)
        if not force and pub_dt and pub_dt < datetime.now(timezone.utc) - timedelta(days=self.max_age):
            self.store.mark_seen(canon, "old", title=title[:200])
            return None

        self.extraction_log.append((src.id, extraction["status"]))
        attr = attribute(self.matcher, title, text)
        if not force and attr.score < self.threshold:
            extra = {"thin": True} if extraction["status"] == "thin" else {}
            self.store.mark_seen(canon, "excluded", title=title[:200], score=round(attr.score, 1), source=src.id, **extra)
            log.info("  utenfor scope (%.1f): %s", attr.score, title)
            return None

        thin = extraction["status"] == "thin"
        # With no usable body, the feed excerpt is the only other text about the article
        rel = relevance(self.cfg.keywords, title, f"{text}\n{entry.summary or ''}" if thin else text, attr)

        # IOCs
        iocs, attachments = [], []
        if src.extract_iocs:
            allow_sub = self.allow_sub | {registered_domain(entry.url), registered_domain(final_url)}
            if src.feed:
                allow_sub.add(registered_domain(src.feed))
            iocs = extract_iocs(text, allow_sub=allow_sub, allow_exact=self.allow_exact)
            if self.cfg.setting("follow_ioc_links", default=True):
                from .extract import Article
                links = find_ioc_links(Article(title, text, art_links), int(self.cfg.setting("max_ioc_links_per_article", default=6)))
                for link in links:
                    try:
                        att_text = F.fetch_text_attachment(self.http, link)
                        found = extract_iocs(att_text, allow_sub=allow_sub, allow_exact=self.allow_exact,
                                             origin="attachment", with_context=False)
                        attachments.append({"url": link, "iocs": len(found)})
                        iocs = merge_iocs(iocs, found)
                    except Exception as exc:  # noqa: BLE001
                        attachments.append({"url": link, "error": str(exc)[:200]})
        ioc_dicts = [i.to_dict() for i in iocs][:MAX_IOCS_PER_ITEM]
        leaked = self._template_leakage(src.id, entry.url, ioc_dicts)
        if leaked:
            ioc_dicts = [i for i in ioc_dicts if (i["value"], i.get("context")) not in leaked]

        item = {
            "id": F.item_id(entry.url),
            "url": entry.url,
            "title": title,
            "source_id": src.id,
            "source_name": src.name,
            "source_kind": src.kind,
            "source_tier": src.tier,
            "published": published,
            "first_seen": now_iso(),
            "feed_excerpt": (entry.summary or "")[:280],
            "attribution": attr.to_dict(),
            "relevance": rel,
            "iocs": ioc_dicts,
            "attachments": attachments,
            "extraction": extraction,
        }
        item["ioc_counts"] = dict(Counter(i["type"] for i in ioc_dicts))

        # Summary
        summary = None
        if self.use_llm:
            try:
                summary = llm_summary(self.cfg, item=item, text=text, ioc_candidates=ioc_dicts)
            except Exception as exc:  # noqa: BLE001
                log.warning("  LLM feilet (%s) – bruker regelbasert oppsummering", exc)
                item["llm_error"] = str(exc)[:300]
        if summary is None:
            summary = rule_summary(item)
        item["summary"] = summary

        if (not force and summary.get("generated_by", "").startswith("llm")
                and summary.get("state_nexus") == "none"
                and self.cfg.setting("llm", "allow_llm_exclusion", default=True)):
            self.store.mark_seen(canon, "excluded_by_llm", title=title[:200], source=src.id,
                                 reason=summary.get("state_nexus_rationale", "")[:300])
            log.info("  LLM: ikke statlig RU/CN – hoppes over: %s", title)
            return None

        benign = set(summary.get("benign_iocs") or [])
        if benign:
            item["iocs_removed"] = [i for i in ioc_dicts if i["value"] in benign]
            item["iocs"] = [i for i in ioc_dicts if i["value"] not in benign]
            item["ioc_counts"] = dict(Counter(i["type"] for i in item["iocs"]))

        high = sum(1 for i in item["iocs"] if i["confidence"] == "high" and i["type"] not in ("cve", "mitre_attack"))
        level, score = priority(
            self.cfg.settings, state_score=attr.score, relevance_score=rel["score"], tier=src.tier,
            iocs_high=high, exploitation=bool(_EXPLOIT_RE.search(text)),
            llm_relevance=summary.get("telecom_tech_relevance"),
        )
        if thin:
            level, score = thin_priority_floor(self.cfg.settings, level, score, src.tier)
        item["priority"], item["priority_score"] = level, score

        finalize_quality(item, self.matcher)
        if leaked:
            item.setdefault("quality_warnings", []).append(
                f"Fjernet {len(leaked)} IOC-er som står med identisk kontekst i andre artikler fra samme kilde "
                "(sannsynlig sidemal, f.eks. «siste innlegg»).")

        old = self.store.load_item(item["id"])
        if old:
            item["first_seen"] = old.get("first_seen", item["first_seen"])
        self.store.save_item(item)
        self.store.mark_seen(canon, "included", id=item["id"])
        self.new_items.append(item)
        log.info("  ✔ [%s %d] %s – %d IOC-er", level, score, title, len(item["iocs"]))
        return item

    def _template_leakage(self, source_id: str, url: str, iocs: list[dict]) -> set[tuple[str, str]]:
        """(value, context) pairs that also occur in another stored item from the same source.
        Identical surrounding text across different articles means page-template content."""
        mine = {(i["value"], i.get("context")) for i in iocs if i.get("context")}
        if not mine:
            return set()
        shared: set[tuple[str, str]] = set()
        for other in self.store.iter_items():
            if other["source_id"] != source_id or other["url"] == url:
                continue
            shared |= mine & {(i["value"], i.get("context")) for i in other.get("iocs", [])}
        return shared

    def _record_extraction_health(self) -> None:
        """Per-source text extraction status in sources.json. A source whose articles keep
        coming out thin has changed its page layout; the feed itself may still look healthy."""
        per: dict[str, Counter] = {}
        for sid, status in self.extraction_log:
            per.setdefault(sid, Counter())[status] += 1
        for sid, c in per.items():
            st = self.store.state["sources"].setdefault(sid, {})
            total, thin = sum(c.values()), c.get("thin", 0)
            st["extraction"] = {"checked": now_iso(), "articles": total, "thin": thin}
            if thin:
                st["extraction_warning"] = (f"{thin} av {total} artikler ga for lite tekst etter fjerning av sidemal. "
                                            "Tekstuttrekket for kilden må sjekkes.")
                log.warning("%s: %s", sid, st["extraction_warning"])
            else:
                st.pop("extraction_warning", None)

    def run(self, *, only: list[str] | None = None, limit: int | None = None) -> dict:
        limit = limit or int(self.cfg.setting("max_new_items_per_run", default=40))
        cands = self.discover(only)
        log.info("%d nye kandidater, behandler inntil %d (LLM: %s)", len(cands), limit, "på" if self.use_llm else "av")
        stats = Counter()
        # Phase 1: fetch all articles and register their lines, so that page-template lines shared
        # between articles from the same source are known before any article is analysed.
        fetched: list[tuple[F.Entry, Source, dict]] = []
        for entry, src in cands[:limit]:
            try:
                doc = self.fetch_article(entry)
                boilerplate.register(self.store.boilerplate, src.id, F.item_id(entry.url), doc["text"])
                fetched.append((entry, src, doc))
            except Exception as exc:  # noqa: BLE001
                stats["errors"] += 1
                log.warning("  feil ved henting av %s: %s", entry.url, exc)
                self.store.mark_seen(F.canonical_url(entry.url), "error", error=str(exc)[:200])
        # Phase 2: analyse
        for entry, src, doc in fetched:
            log.info("→ %s: %s", src.id, entry.title or entry.url)
            try:
                res = self.process(entry, src, fetched=doc)
                stats["included" if res else "skipped"] += 1
            except Exception as exc:  # noqa: BLE001
                stats["errors"] += 1
                log.warning("  feil: %s", exc)
                self.store.mark_seen(F.canonical_url(entry.url), "error", error=str(exc)[:200])
        stats["remaining"] = max(0, len(cands) - limit)
        self._record_extraction_health()
        self.store.prune_seen()
        self.store.save_state()
        return dict(stats)


_LEVELS = ["lav", "middels", "høy", "kritisk"]


def thin_priority_floor(settings: dict, level: str, score: int, tier: int) -> tuple[str, int]:
    """Minimum priority for an in-scope item whose text could not be extracted.

    Relevance, IOCs and exploitation signals all come from the body text. Without it the
    computed priority says nothing about the article, so it must not bury the item: tier 1
    sources get at least "høy" (the daily brief then reads the primary source), others
    at least "middels".
    """
    floor = "høy" if tier == 1 else "middels"
    if _LEVELS.index(level) >= _LEVELS.index(floor):
        return level, score
    th = settings.get("priority_thresholds", {})
    return floor, max(score, int(th.get(floor, {"høy": 52, "middels": 32}[floor])))


def finalize_quality(item: dict, matcher) -> None:
    """Run consistency checks. A failing rule-based summary is never published as-is."""
    problems = check_item(item, matcher)
    if problems and item["summary"].get("generated_by") == "regelbasert":
        log.error("  KVALITETSFEIL i regelbasert sammendrag (%s): %s", item["id"], problems)
        item["summary"] = safe_summary(item, problems)
        problems = check_item(item, matcher) + [f"Erstattet sammendrag: {p}" for p in problems]
    problems = extraction_warnings(item) + problems
    if problems:
        item["quality_warnings"] = problems
    else:
        item.pop("quality_warnings", None)


def rebuild_items(store: Store, matcher) -> dict:
    """Re-derive primary actors, countries and rule-based summaries for stored items.

    Uses only stored attribution counts (full text is never stored), so it is safe to run at
    any time, e.g. after changes to the attribution logic or the actor catalogue.
    """
    stats = Counter()
    for item in list(store.iter_items()):
        attr = item["attribution"]
        for u in attr.get("other_actor_names", []):
            u.setdefault("in_title", u["name"] in item["title"])
        primary = select_primary_actors(attr.get("actors", []), attr.get("other_actor_names", []))
        attr["primary_actors"] = primary
        if primary:
            attr["countries"] = countries_for(primary, {})
        item["relevance"]["telecom_actor"] = any(p["telecom_focus"] for p in primary)
        if item.get("summary", {}).get("generated_by") == "regelbasert":
            item["summary"] = rule_summary(item)
        finalize_quality(item, matcher)
        stats["warnings" if item.get("quality_warnings") else "ok"] += 1
        store.save_item(item)
    return dict(stats)
