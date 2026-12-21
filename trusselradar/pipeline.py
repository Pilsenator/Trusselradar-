"""The collection pipeline: discover → fetch → attribute → extract IOCs → summarise → store."""
from __future__ import annotations

import logging
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import boilerplate
from . import fetch as F
from .classify import attribute, build_matcher, countries_for, priority, qualifies, relevance, select_primary_actors
from .norway import build_norway_matcher, classify_incident, in_scope, incident_kind, is_cyber, sector_from_activity
from .config import Config, Source
from .extract import extract_iocs, find_ioc_links, html_to_article, merge_iocs, registered_domain
from .store import Store, now_iso, parse_iso
from .quality import check_item, extraction_warnings
from .summarize import llm_available, llm_summary, rule_summary, safe_summary

log = logging.getLogger(__name__)
MAX_IOCS_PER_ITEM = 3000
_JUNK_TITLE = re.compile(r"^\s*(?:for\s+)?\d+\s*(?:min|minutter|t|timer|sek|sekunder)\b|^\s*\d{1,2}[:.]\d{2}\s*$|"
                         r"^\s*(?:oppdatert|siste nytt|nyhetsvarsel)\b", re.IGNORECASE)
_EXPLOIT_RE = re.compile(r"zero[- ]day|0-day|actively exploited|exploited in the wild|in-the-wild exploitation", re.I)


class Pipeline:
    def __init__(self, cfg: Config, store: Store | None = None, http: F.Http | None = None):
        self.cfg = cfg
        self.store = store or Store(cfg.data_dir)
        self.http = http or F.Http(cfg)
        self.matcher = build_matcher(cfg.actors)
        self.threshold = float(cfg.setting("state_score_threshold", default=3))
        self.nm = build_norway_matcher(cfg.norway, self._known_ransomware_groups())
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
    def _known_ransomware_groups(self) -> list[str]:
        groups = set()
        for it in self.store.iter_items():
            g = (it.get("norway") or {}).get("victim", {}).get("group")
            if g:
                groups.add(g)
        return sorted(groups)

    def fetch_article(self, entry: F.Entry) -> dict:
        if entry.data is not None:  # structured record (ransomware.live): nothing to fetch
            d = entry.data
            text = "\n".join(x for x in [
                entry.title,
                f"Gruppe: {d.get('group_name', '')}. Offer: {d.get('post_title', '')}. Nettsted: {d.get('website', '')}.",
                f"Bransje: {d.get('activity', '')}." if d.get("activity") else "",
                d.get("description") or "",
            ] if x)
            return {"text": text, "title": entry.title, "links": [], "published": None, "final_url": entry.url}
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
        if src.kind == "news":  # news articles are short, and many Norwegian ones are paywalled after the lead
            min_chars = min(min_chars, 250)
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
        if entry.data is not None:  # structured API record: there is no article body to extract
            text, extraction = fetched["text"], {"status": "ok", "method": "api", "chars": len(fetched["text"]),
                                                 "template_lines_removed": 0}
        else:
            text, extraction = self._article_text(src, iid, fetched)
        art_title, art_links, art_pub = fetched["title"], fetched["links"], fetched["published"]
        final_url = fetched["final_url"]
        # Listing pages often give generic anchor text ("Read more"); prefer the page title then
        title = entry.title if len(entry.title or "") >= 15 and not _JUNK_TITLE.match(entry.title) \
            else (art_title or entry.title or entry.url)
        title = title.strip()
        published = entry.published or F._iso(art_pub)  # noqa: SLF001
        pub_dt = parse_iso(published)
        if not force and pub_dt and pub_dt < datetime.now(timezone.utc) - timedelta(days=self.max_age):
            self.store.mark_seen(canon, "old", title=title[:200])
            return None

        self.extraction_log.append((src.id, extraction["status"]))
        lead = entry.summary or ""
        attr = attribute(self.matcher, title, f"{text}\n{lead}")
        state_ok = qualifies(attr, self.threshold)
        if state_ok and src.kind == "news" and not is_cyber(self.nm, f"{title}\n{lead}\n{text[:4000]}"):
            state_ok = False  # news about e.g. chip exports that mentions «Chinese intelligence» is not a cyber case
        if entry.data is not None:
            scope = {"basis": "ransomware.live: norsk offer på lekkasjeside", "attack_terms": ["ransomware"], "norway_terms": ["NO"]}
        else:
            scope = in_scope(self.nm, title, lead, text, src.lang)
        tracks = (["statlig"] if state_ok else []) + (["norge"] if scope else [])
        if force and not tracks:
            tracks = ["statlig"]
        if not tracks:
            extra = {"thin": True} if extraction["status"] == "thin" else {}
            self.store.mark_seen(canon, "excluded", title=title[:200], score=round(attr.score, 1), source=src.id, **extra)
            log.info("  utenfor scope (%.1f): %s", attr.score, title)
            return None
        if "statlig" not in tracks:
            attr.countries = []  # Norway-only item: no state attribution beyond what the text names

        thin = extraction["status"] == "thin"
        # With no usable body, the feed excerpt is the only other text about the article
        rel = relevance(self.cfg.keywords, title, f"{text}\n{entry.summary or ''}" if thin else text, attr)

        # IOCs
        iocs, attachments = [], []
        if src.extract_iocs:
            allow_sub = self.allow_sub | {registered_domain(entry.url), registered_domain(final_url)}
            for furl in src.feed_urls:
                allow_sub.add(registered_domain(furl))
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
            "tracks": tracks,
        }
        if scope:
            incident = self._incident(entry, title, f"{text}\n{lead}", attr)
            incident["scope"] = scope
            incident["kind"] = "hendelse" if entry.data is not None else incident_kind(self.nm, title, lead or text[:400])
            item["norway"] = incident
            dup = None if force else self._find_duplicate(item)
            if dup:
                dup.setdefault("also_reported", []).append(
                    {"source": src.name, "title": title, "url": entry.url, "published": published})
                self.store.save_item(dup)
                self.store.mark_seen(canon, "duplicate", id=dup["id"], title=title[:200], source=src.id)
                log.info("  samme hendelse som %s: %s", dup["id"], title)
                return None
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
                and tracks == ["statlig"]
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
        if "statlig" in tracks and not attr.primary:
            item["weak_attribution"] = True  # only a phrase, no named actor: capped and flagged
            level, score = cap_priority(self.cfg.settings, level, score, "middels")
        if "statlig" not in tracks:
            level, score = norway_priority(self.cfg.settings, item["norway"], rel["score"])
        elif "norge" in tracks:
            n_level, n_score = norway_priority(self.cfg.settings, item["norway"], rel["score"])
            if n_score > score:
                level, score = n_level, n_score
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

    def _incident(self, entry: F.Entry, title: str, text: str, attr) -> dict:
        if entry.data is None:
            return classify_incident(self.nm, title, text, attr)
        d = entry.data
        inc = classify_incident(self.nm, title, text, attr)
        inc.update({
            "actor_type": "kriminell", "actor_type_label": "Kriminell",
            "actor_type_basis": f"løsepengegruppe på egen lekkasjeside: {d.get('group_name')}",
            "claimed": True, "groups": [d.get("group_name")],
            "methods": sorted(set(inc["methods"]) | {"Løsepengevirus", "Datatyveri/lekkasje"}),
            "sectors": sorted(set(inc["sectors"]) | set(sector_from_activity(self.cfg.norway, d.get("activity")))),
            "victim": {"name": d.get("post_title"), "website": d.get("website"), "group": d.get("group_name"),
                       "activity": d.get("activity"), "data_size": d.get("data_size")},
        })
        return inc

    def _find_duplicate(self, item: dict) -> dict | None:
        """Same Norwegian incident reported by another outlet within 4 days → merge into the first item."""
        mine = _title_tokens(item["title"])
        my_dt = parse_iso(item.get("published")) or datetime.now(timezone.utc)
        my_site = ((item["norway"].get("victim") or {}).get("website") or "").lower()
        if not mine and not my_site:
            return None
        for other in self.store.iter_items():
            if not other.get("norway") or other["id"] == item["id"]:
                continue
            o_dt = parse_iso(other.get("published")) or my_dt
            if abs((o_dt - my_dt).days) > 4:
                continue
            o_site = ((other["norway"].get("victim") or {}).get("website") or "").lower()
            if my_site and my_site == o_site:
                return other
            if _same_entity(item["title"], other["title"]):
                return other  # same named victim (e.g. «Equinor») within 4 days, any language
            theirs = _title_tokens(other["title"])
            shared = mine & theirs
            if shared and len(shared) / min(len(mine), len(theirs)) >= 0.5 and (len(shared) >= 2 or min(len(mine), len(theirs)) <= 2):
                return other
        return None

    def rebuild_state_news(self) -> int:
        """Remove the state track from news items that are not about cyber at all."""
        removed = 0
        for it in list(self.store.iter_items()):
            src = self.cfg.source(it["source_id"])
            if src is None or src.kind != "news" or "statlig" not in it.get("tracks", ["statlig"]):
                continue
            if is_cyber(self.nm, f"{it['title']}\n{it.get('feed_excerpt') or ''}"):
                continue
            canon = F.canonical_url(it["url"])
            if it.get("tracks") == ["statlig"] or "tracks" not in it:
                self.store.delete_item(it["id"])
                self.store.mark_seen(canon, "excluded", title=it["title"][:200], source=it["source_id"])
            else:
                it["tracks"] = [t for t in it["tracks"] if t != "statlig"]
                it["attribution"]["countries"] = []
                self.store.save_item(it)
            removed += 1
        return removed

    def rebuild_norway(self) -> dict:
        """Apply the current Norway rules to stored items, using title and feed excerpt only:
        incident/context, negations, foreign incidents, junk titles and duplicates."""
        from .norway import _any, _hits
        stats = Counter()
        items = sorted((i for i in self.store.iter_items() if i.get("norway")), key=lambda i: i.get("first_seen") or "")
        kept: list[dict] = []
        for it in items:
            n = it["norway"]
            src = self.cfg.source(it["source_id"])
            lead = it.get("feed_excerpt") or ""
            head = f"{it['title']}\n{lead}"
            canon = F.canonical_url(it["url"])
            if _JUNK_TITLE.match(it["title"]):  # title unusable: fetch and analyse again next run
                self.store.delete_item(it["id"])
                self.store.state["seen"].pop(canon, None)
                stats["requeued_junk_title"] += 1
                continue
            foreign = src is not None and src.lang == "nb" and _hits(self.nm.foreign, it["title"]) and not _hits(self.nm.norway, head)
            if foreign and "statlig" in it.get("tracks", []):  # foreign state incident: keep, but not as Norwegian
                it["tracks"] = ["statlig"]
                it.pop("norway", None)
                it.pop("also_reported", None)
                if it.get("summary", {}).get("generated_by") == "regelbasert":
                    it["summary"] = rule_summary(it)
                finalize_quality(it, self.matcher)
                self.store.save_item(it)
                stats["moved_to_state_only"] += 1
                continue
            if _any(self.nm.negation, head) or (foreign and it.get("tracks") == ["norge"]):
                self.store.delete_item(it["id"])
                self.store.mark_seen(canon, "excluded", title=it["title"][:200], source=it["source_id"])
                stats["removed"] += 1
                continue
            no_link = not _hits(self.nm.norway, head) and not any(rx.search(head) for rx in self.nm.org_markers)
            sc = n.get("scope") or {}
            # accepted without any Norwegian term in the text (older, looser rule) or under the removed fallback
            assumed = "antatt norsk" in sc.get("basis", "") or (sc.get("basis") == "norsk kilde" and not sc.get("norway_terms"))
            if (not n.get("victim") and it.get("tracks") == ["norge"]
                    and ((no_link and not _any(self.nm.incident, it["title"])) or (assumed and no_link))):
                self.store.delete_item(it["id"])
                self.store.mark_seen(canon, "excluded", title=it["title"][:200], source=it["source_id"])
                stats["removed_no_norwegian_link"] += 1
                continue
            if not n.get("victim"):
                n["kind"] = incident_kind(self.nm, it["title"], lead)
                n["sectors"] = [label for _, (label, pairs) in self.nm.sectors.items() if _hits(pairs, head)]
            else:
                n["kind"] = "hendelse"
            it["norway"] = n
            dup = None
            for other in kept:
                self_tokens, o_tokens = _title_tokens(it["title"]), _title_tokens(other["title"])
                shared = self_tokens & o_tokens
                d1 = parse_iso(it.get("published")) or datetime.now(timezone.utc)
                d2 = parse_iso(other.get("published")) or d1
                if abs((d1 - d2).days) <= 4 and _same_entity(it["title"], other["title"]):
                    dup = other
                    break
                if (abs((d1 - d2).days) <= 4 and shared and self_tokens and o_tokens
                        and len(shared) / min(len(self_tokens), len(o_tokens)) >= 0.5
                        and (len(shared) >= 2 or min(len(self_tokens), len(o_tokens)) <= 2)):
                    dup = other
                    break
            if dup:
                dup.setdefault("also_reported", []).append(
                    {"source": it["source_name"], "title": it["title"], "url": it["url"], "published": it.get("published")})
                self.store.save_item(dup)
                self.store.delete_item(it["id"])
                self.store.mark_seen(canon, "duplicate", id=dup["id"], title=it["title"][:200], source=it["source_id"])
                stats["merged"] += 1
                continue
            if it.get("tracks") == ["norge"] or (n["kind"] == "kontekst" and it.get("weak_attribution")):
                it["priority"], it["priority_score"] = norway_priority(self.cfg.settings, n, it["relevance"]["score"])
            elif it.get("weak_attribution"):
                it["priority"], it["priority_score"] = cap_priority(self.cfg.settings, it["priority"], it["priority_score"], "middels")
            if it.get("summary", {}).get("generated_by") == "regelbasert":
                it["summary"] = rule_summary(it)
            finalize_quality(it, self.matcher)
            self.store.save_item(it)
            kept.append(it)
            stats["kept"] += 1
        self.store.save_state()
        return dict(stats)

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
            src = self.cfg.source(sid)
            if thin and src is not None and src.kind == "news":
                st.pop("extraction_warning", None)  # paywalls and short news items: expected, not a fault
            elif thin:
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


PRIORITY_ORDER = ["lav", "middels", "høy", "kritisk"]


def _level(settings: dict, score: int) -> str:
    th = settings.get("priority_thresholds", {})
    if score >= th.get("kritisk", 72):
        return "kritisk"
    if score >= th.get("høy", 52):
        return "høy"
    if score >= th.get("middels", 32):
        return "middels"
    return "lav"


def cap_priority(settings: dict, level: str, score: int, max_level: str) -> tuple[str, int]:
    if PRIORITY_ORDER.index(level) <= PRIORITY_ORDER.index(max_level):
        return level, score
    th = settings.get("priority_thresholds", {})
    ceiling = {"middels": th.get("høy", 52) - 1, "høy": th.get("kritisk", 72) - 1, "lav": th.get("middels", 32) - 1}[max_level]
    return max_level, min(score, ceiling)


CRITICAL_SECTORS = {"Telekom og IT", "Energi og kraft", "Forsvar og justis", "Helse", "Offentlig forvaltning"}


def norway_priority(settings: dict, incident: dict, relevance_score: int) -> tuple[str, int]:
    """Norwegian incidents: who is behind it, which sector is hit, and how damaging the method is.
    Context items (trends, advice, police actions) are kept but always «lav»."""
    if incident.get("kind") == "kontekst":
        return "lav", min(30, int(20 + 0.1 * relevance_score))
    base = {"statlig": 62, "kriminell": 46, "hacktivist": 40, "ukjent": 38}.get(incident.get("actor_type"), 38)
    if set(incident.get("sectors", [])) & CRITICAL_SECTORS:
        base += 12
    if set(incident.get("methods", [])) & {"Sabotasje/destruktivt", "Løsepengevirus", "Spionasje"}:
        base += 8
    if incident.get("victim"):  # leak-site claim only, not yet confirmed
        base -= 6
    score = int(min(100, round(base + 0.15 * relevance_score)))
    return _level(settings, score), score


_GENERIC_TITLE_WORDS = {
    "dataan", "cybera", "hacker", "datain", "datale", "løsepe", "rammet", "utsatt", "etter", "norske", "norsk",
    "norge", "nordme", "angrep", "angrepe", "hevder", "sier", "mener", "kommun", "svært", "alvorl", "advare",
    "nytt", "flere", "over", "mot", "med", "for", "fra", "kunder", "varsle", "attack", "cybera", "norway",
    "norweg", "hackers", "breach",
}


_NOT_ENTITIES = {
    "update", "oppdatert", "norway", "norways", "norwegian", "norge", "norges", "norsk", "norske", "nytt", "flere",
    "over", "hackere", "hackers", "datainnbrudd", "dataangrep", "cyberangrep", "hackerangrep", "microsoft", "google",
    "apple", "amazon", "meta", "nvidia", "anthropic", "openai", "nsm", "pst", "politiet", "kripos", "nrk", "e24",
    "reuters", "europe", "europes", "european", "advarer", "stor", "store", "slik", "kunder", "kraftselskap",
    "løsepengegruppen", "the", "this", "cyberattack", "cyber", "data", "breach", "energy", "giant", "attack",
    "says", "said", "hit", "hits", "with", "from", "after", "amid", "over", "detect", "operation", "system",
    "pågår", "pågående", "rammet", "utsatt", "angrep", "nasjonal", "ransomware", "russian", "russia", "chinese",
    "china", "government", "hospital", "largest", "biggest", "major", "global", "ongoing", "stopped", "warn",
    "warns", "report", "reports", "security", "agency", "company", "giants", "firm", "firms", "users", "customers",
    "hacker", "attacks", "cyberattacks",
}


def _title_entities(title: str) -> tuple[set[str], set[str], bool]:
    """Capitalised names in a title: (all candidates, mid-title candidates, title_case).

    Norwegian titles are in sentence case, so a capitalised word after the first is a name, and
    a capitalised first word is only a name if the other title confirms it. English titles are
    often in Title Case, where every word is capitalised; matches there need a distinctive word.
    """
    words = re.findall(r"[\wæøåÆØÅ][\wæøåÆØÅ-]*", title)
    caps = [i for i, w in enumerate(words) if w[0].isupper()]
    title_case = len(words) >= 4 and len(caps) / len(words) >= 0.6

    def norm(w):
        return w.lower().split("-")[0].rstrip("s")

    all_ = {norm(w) for w in words if w[0].isupper() and len(w) >= 4} - _NOT_ENTITIES - {""}
    mid = {norm(w) for i, w in enumerate(words) if i > 0 and w[0].isupper() and len(w) >= 4} - _NOT_ENTITIES - {""}
    return all_, mid, title_case


def _same_entity(t1: str, t2: str) -> bool:
    a1, m1, tc1 = _title_entities(t1)
    a2, m2, tc2 = _title_entities(t2)
    if tc1 and tc2:
        return any(len(w) >= 6 for w in a1 & a2)
    sure1 = a1 if tc1 else m1
    sure2 = a2 if tc2 else m2
    return bool((sure1 & a2) | (a1 & sure2))


def _title_tokens(title: str) -> set[str]:
    """Distinctive title words, truncated to 6 letters so «gavekort»/«gavekortsalg» match."""
    words = re.findall(r"[a-zæøå0-9]{4,}", title.lower())
    return {w[:6] for w in words if w[:6] not in _GENERIC_TITLE_WORDS}
