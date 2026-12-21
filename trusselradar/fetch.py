"""HTTP fetching: feeds, HTML listing pages, articles and IOC attachments."""
from __future__ import annotations

import hashlib
import warnings
import html as htmllib
import io
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable
from urllib.parse import parse_qs, quote, urljoin, urlparse, urlunparse, parse_qsl, urlencode

import feedparser
import requests
from bs4 import BeautifulSoup
from dateutil import parser as dateparser

from .config import Config, Source

log = logging.getLogger(__name__)

_TRACKING_PARAMS = re.compile(r"^(utm_|mc_|fbclid|gclid|ref$|source$|cmp$|linkId$|e$)", re.IGNORECASE)


@dataclass
class Entry:
    source_id: str
    url: str
    title: str
    published: str | None  # ISO 8601 UTC
    summary: str = ""
    data: dict | None = None  # structured record (e.g. ransomware.live) – no article fetch needed


def canonical_url(url: str) -> str:
    p = urlparse(url.strip())
    query = urlencode([(k, v) for k, v in parse_qsl(p.query) if not _TRACKING_PARAMS.match(k)])
    path = p.path or "/"
    return urlunparse((p.scheme.lower(), p.netloc.lower(), path, "", query, ""))


def item_id(url: str) -> str:
    return hashlib.sha1(canonical_url(url).encode()).hexdigest()[:12]


def _iso(value) -> str | None:
    if not value:
        return None
    try:
        if isinstance(value, time.struct_time):
            dt = datetime(*value[:6], tzinfo=timezone.utc)
        else:
            dt = dateparser.parse(str(value))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, TypeError):
        return None


class Http:
    def __init__(self, cfg: Config):
        h = cfg.settings.get("http", {})
        self.timeout = h.get("timeout_seconds", 25)
        self.max_article = h.get("max_article_bytes", 6_000_000)
        self.max_attachment = h.get("max_attachment_bytes", 15_000_000)
        self.max_feed = h.get("max_feed_bytes", 25_000_000)
        self.delay = h.get("delay_between_requests_seconds", 1.0)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": h.get("user_agent", "Trusselradar/1.0"),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/rss+xml,*/*;q=0.8",
            "Accept-Language": "en,nb;q=0.8",
        })
        self._last: dict[str, float] = {}

    def _polite(self, url: str) -> None:
        host = urlparse(url).netloc
        wait = self.delay - (time.time() - self._last.get(host, 0))
        if wait > 0:
            time.sleep(wait)
        self._last[host] = time.time()

    def get(self, url: str, *, max_bytes: int | None = None, headers: dict | None = None) -> requests.Response:
        self._polite(url)
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                resp = self.session.get(url, timeout=self.timeout, headers=headers or {}, stream=True)
                if resp.status_code in (429, 502, 503, 504) and attempt < 2:
                    time.sleep(3 * (attempt + 1))
                    continue
                limit = max_bytes or self.max_article
                chunks, size = [], 0
                for chunk in resp.iter_content(65536):
                    size += len(chunk)
                    if size > limit:
                        raise ValueError(f"respons større enn {limit} byte: {url}")
                    chunks.append(chunk)
                resp._content = b"".join(chunks)  # noqa: SLF001 – materialise streamed body
                return resp
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_exc = exc
                time.sleep(2 * (attempt + 1))
        raise last_exc or RuntimeError(f"kunne ikke hente {url}")


def unwrap_link(link: str) -> str:
    """News aggregators wrap article links; return the publisher's own URL."""
    p = urlparse(link)
    if p.netloc.endswith("bing.com") and p.path.lower().endswith("apiclick.aspx"):
        target = parse_qs(p.query).get("url", [""])[0]
        if target.startswith("http"):
            return target
    return link


def fetch_feed(http: Http, src: Source, state: dict) -> list[Entry]:
    out: list[Entry] = []
    errors = []
    for url in src.feed_urls:
        try:
            out += _fetch_one_feed(http, src, url, state)
        except Exception as exc:  # noqa: BLE001 – one failing query must not hide the others
            errors.append(f"{url[:60]}: {exc}")
    if errors and not out and len(errors) == len(src.feed_urls):
        raise RuntimeError("; ".join(errors)[:400])
    return out


def _fetch_one_feed(http: Http, src: Source, feed_url: str, state: dict) -> list[Entry]:
    headers = {}
    cache = state.setdefault("http_cache", {}).get(feed_url, {})
    if cache.get("etag"):
        headers["If-None-Match"] = cache["etag"]
    if cache.get("last_modified"):
        headers["If-Modified-Since"] = cache["last_modified"]
    resp = http.get(feed_url, headers=headers, max_bytes=getattr(http, "max_feed", None))
    if resp.status_code == 304:
        log.info("%s: uendret (304)", src.id)
        return []
    resp.raise_for_status()
    parsed = feedparser.parse(resp.content)
    if parsed.bozo and not parsed.entries:
        lenient = _lenient_rss(resp.content)
        if not lenient:
            raise ValueError(f"ugyldig feed: {parsed.bozo_exception}")
        parsed = feedparser.FeedParserDict(entries=lenient)
    state["http_cache"][feed_url] = {
        "etag": resp.headers.get("ETag"),
        "last_modified": resp.headers.get("Last-Modified"),
    }
    out = []
    for e in parsed.entries:
        link = unwrap_link(e.get("link") or "")
        if not link.startswith("http"):
            continue
        published = _iso(e.get("published_parsed") or e.get("updated_parsed")) or _iso(e.get("published") or e.get("updated"))
        summary = BeautifulSoup(e.get("summary", "") or "", "lxml").get_text(" ", strip=True)
        title = htmllib.unescape(htmllib.unescape(e.get("title") or "")).strip()
        out.append(Entry(src.id, link, title, published, summary[:600]))
    return out


def _lenient_rss(content: bytes) -> list[dict]:
    """Fallback for feeds that are not well-formed XML (e.g. a stray control character):
    parse <item> elements with a forgiving HTML parser instead of failing the whole source."""
    from bs4 import XMLParsedAsHTMLWarning

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", XMLParsedAsHTMLWarning)
        soup = BeautifulSoup(content, "lxml")
    out = []
    for it in soup.find_all("item"):
        def txt(tag):
            el = it.find(tag)
            return el.get_text(" ", strip=True) if el else ""
        link = txt("link")
        tag = it.find("link")
        if not link and tag is not None and isinstance(tag.next_sibling, str):
            link = tag.next_sibling.strip()  # the HTML parser treats <link> as a void element
        if not link:
            guid = txt("guid")
            link = guid if guid.startswith("http") else ""
        out.append({"title": txt("title"), "link": link, "published": txt("pubdate"), "summary": txt("description")})
    return out


def fetch_ransomware_live(http: Http, src: Source) -> list[Entry]:
    """Victims claimed on ransomware leak sites, as tracked by ransomware.live (JSON API)."""
    out = []
    for url in src.feed_urls:
        resp = http.get(url, headers={"Accept": "application/json"})
        resp.raise_for_status()
        records = resp.json()
        if isinstance(records, dict):
            records = records.get("victims") or records.get("data") or []
        for r in records:
            victim = (r.get("post_title") or r.get("website") or "").strip()
            group = (r.get("group_name") or "").strip()
            if not victim or not group:
                continue
            link = f"https://www.ransomware.live/group/{quote(group)}?victim={quote(victim)}"
            published = _iso(r.get("published") or r.get("discovered"))
            title = f"Løsepengegruppen {group} hevder angrep på {victim}"
            out.append(Entry(src.id, link, title, published, (r.get("description") or "")[:600], data=r))
    return out


def fetch_listing(http: Http, src: Source) -> list[Entry]:
    resp = http.get(src.html)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "lxml")
    rx = re.compile(src.link_pattern)
    seen, out = set(), []
    for a in soup.find_all("a", href=True):
        url = urljoin(src.html, a["href"].strip()).split("#")[0]
        if not rx.search(urlparse(url).path) or url in seen:
            continue
        seen.add(url)
        title = a.get_text(" ", strip=True) or a.get("title", "") or a.get("aria-label", "")
        out.append(Entry(src.id, url, title[:300], None))
    return out[:40]


def discover(http: Http, src: Source, state: dict) -> tuple[list[Entry], str | None]:
    """Return entries for a source, trying the feed first and the HTML listing second."""
    errors = []
    if src.type == "ransomware_live":
        try:
            return fetch_ransomware_live(http, src), None
        except Exception as exc:  # noqa: BLE001
            return [], f"ransomware.live: {exc}"
    if src.feed:
        try:
            entries = fetch_feed(http, src, state)
            if entries or not src.html:
                return entries, None
        except Exception as exc:  # noqa: BLE001 – one source must never stop the run
            errors.append(f"feed: {exc}")
    if src.html:
        try:
            return fetch_listing(http, src), ("; ".join(errors) or None)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"html: {exc}")
    return [], "; ".join(errors)


def fetch_text_attachment(http: Http, url: str) -> str:
    resp = http.get(url, max_bytes=http.max_attachment)
    resp.raise_for_status()
    ctype = resp.headers.get("Content-Type", "").lower()
    if url.lower().split("?")[0].endswith(".pdf") or "application/pdf" in ctype:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(resp.content))
        pages = reader.pages[:120]
        return "\n".join((p.extract_text() or "") for p in pages)
    if "html" in ctype:
        return BeautifulSoup(resp.text, "lxml").get_text("\n", strip=True)
    return resp.text


def iter_unique(entries: Iterable[Entry]) -> list[Entry]:
    seen, out = set(), []
    for e in entries:
        k = canonical_url(e.url)
        if k not in seen:
            seen.add(k)
            out.append(e)
    return out
