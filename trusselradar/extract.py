"""Article text extraction and IOC extraction.

Design choices:
* IOC values that are *defanged* in the source text (``evil[.]com``, ``hxxp://``) are
  always kept and marked high confidence: authors defang exactly the values they mean as
  indicators.
* Values found after an "Indicators of Compromise" heading, or in linked IOC files, are
  also high confidence. Everything else is medium confidence.
* Plain (non-defanged) values are filtered through allowlists, TLD validation and
  heuristics for file names that look like domains (``update.zip``, ``libc.so``).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import tldextract
from bs4 import BeautifulSoup

_TLD = tldextract.TLDExtract(suffix_list_urls=())  # bundled public suffix list, no network

IOC_TYPES = ["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "sha512", "cve", "mitre_attack"]

# TLDs that collide with file extensions or code identifiers; only accepted when defanged
# or seen inside an URL.
AMBIGUOUS_TLDS = {
    "zip", "mov", "sh", "py", "rs", "md", "ps", "pl", "so", "name", "ai", "pm", "cc", "ws",
    "ms", "cs", "sc", "im",
}
# Common identifier-like "domains" in code/prose that are never IOCs.
NOT_DOMAINS = {"e.g", "i.e", "u.s", "node.js", "next.js", "vue.js", "asp.net", "vb.net", "ado.net"}

_HEX_RE = re.compile(r"(?<![A-Za-z0-9])[A-Fa-f0-9]{32,128}(?![A-Za-z0-9])")
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)(?!\.\d)"
)
_IPV6_CAND_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_DOMAIN_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?![\w-]|\.[a-z0-9])",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\]\[)(}{|\\^]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b")
_CVE_RE = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.IGNORECASE)
_ATTACK_RE = re.compile(r"(?<![\w-])T1\d{3}(?:\.\d{3})?(?![\w])")
_IOC_HEADING_RE = re.compile(
    r"^\s*(?:appendix[^\n]{0,20})?(?:indicators? of compromise|iocs?|network indicators|file indicators|"
    r"host[- ]based indicators|indikatorer)\b",
    re.IGNORECASE | re.MULTILINE,
)
_DEFANG_TOKEN_RE = re.compile(
    r"\S*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|hxxps?|hXXps?|fxp|\[:\]|\[@\]|\[at\]|\[://\])\S*",
    re.IGNORECASE,
)
_TRAILING = ".,;:!?'\")]}>"


def refang(text: str) -> str:
    """Turn common defanged notations back into their real form."""
    t = text.replace("​", "").replace("․", ".")
    t = re.sub(r"\bh(?:xx|XX|tt)p(s?)\[://\]", r"http\1://", t)
    t = re.sub(r"\bh(?:xx|XX|\*\*|tt)p(s?)\s*\[?\s*:\s*\]?\s*//", r"http\1://", t)
    t = re.sub(r"\[://\]", "://", t)
    t = re.sub(r"\bfxp://", "ftp://", t, flags=re.IGNORECASE)
    t = re.sub(r"\s*(?:\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)|\{dot\})\s*", ".", t, flags=re.IGNORECASE)
    t = re.sub(r"\[\s*:\s*\]", ":", t)
    t = re.sub(r"\s*(?:\[\s*@\s*\]|\[at\]|\(at\))\s*", "@", t, flags=re.IGNORECASE)
    t = re.sub(r"\[\s*/\s*\]", "/", t)
    return t


# --------------------------------------------------------------------------- HTML
_NOISE_TAGS = ["script", "style", "noscript", "nav", "header", "footer", "aside", "form", "svg", "iframe", "button"]
_NOISE_CLASS_RE = re.compile(
    r"(^|[-_ ])(related|share|sharing|social|comments?|newsletter|sidebar|breadcrumbs?|cookie|"
    r"subscribe|promo|navbar|menu|site-header|site-footer|author-bio|tags?-list)($|[-_ ])",
    re.IGNORECASE,
)


@dataclass
class Article:
    title: str
    text: str
    links: list[tuple[str, str]] = field(default_factory=list)  # (absolute url, link text)
    published: str | None = None  # raw date string from page metadata
    # Article body from schema.org JSON-LD (``articleBody``), if the page has one. Used as a
    # fallback when the DOM text turns out to be page template only (see pipeline).
    alt_text: str = ""


# Paragraph text below this length is navigation, captions or teasers rather than body text.
_MIN_PARA_CHARS = 40


def _para_text_len(tag) -> int:
    """Characters of real paragraph text inside a tag."""
    total = 0
    for p in tag.find_all("p"):
        n = len(p.get_text(" ", strip=True))
        if n >= _MIN_PARA_CHARS:
            total += n
    return total


def _densest_container(soup):
    """The element that directly holds the most paragraph text (a light readability heuristic).

    Body text sits in sibling ``<p>`` elements under one container. Teaser cards and "recent
    posts" lists hold at most a short paragraph each, so they never win against a real article.
    """
    scores: dict[int, list] = {}
    for p in soup.find_all("p"):
        n = len(p.get_text(" ", strip=True))
        parent = p.parent
        if n < _MIN_PARA_CHARS or parent is None:
            continue
        entry = scores.setdefault(id(parent), [parent, 0])
        entry[1] += n
        grand = parent.parent
        if grand is not None and grand.name not in ("body", "html", "[document]"):
            g = scores.setdefault(id(grand), [grand, 0])
            g[1] += n // 2
    if not scores:
        return None
    return max(scores.values(), key=lambda e: e[1])[0]


def _ld_article_body(soup) -> str:
    """Longest ``articleBody`` found in schema.org JSON-LD blocks (incl. ``@graph``)."""
    import json

    best = ""

    def walk(node):
        nonlocal best
        if isinstance(node, dict):
            body = node.get("articleBody")
            if isinstance(body, str) and len(body) > len(best):
                best = body
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for tag in soup.find_all("script", attrs={"type": "application/ld+json"}):
        raw = tag.string or tag.get_text() or ""
        try:
            walk(json.loads(raw))
        except (ValueError, TypeError):
            continue
    if not best:
        return ""
    # articleBody is sometimes HTML-escaped markup rather than plain text
    if "<" in best and ">" in best:
        best = BeautifulSoup(best, "lxml").get_text("\n", strip=True)
    return re.sub(r"\n{3,}", "\n\n", best).strip()


def _page_published(soup) -> str | None:
    for attrs in (
        {"property": "article:published_time"},
        {"property": "og:published_time"},
        {"name": "article:published_time"},
        {"itemprop": "datePublished"},
        {"name": "date"},
        {"name": "publish-date"},
        {"name": "dc.date"},
    ):
        tag = soup.find("meta", attrs=attrs)
        if tag and tag.get("content"):
            return tag["content"].strip()
    t = soup.find("time", attrs={"datetime": True})
    return t["datetime"].strip() if t else None


def html_to_article(html: str, base_url: str) -> Article:
    soup = BeautifulSoup(html, "lxml")
    title = ""
    og = soup.find("meta", attrs={"property": "og:title"})
    if og and og.get("content"):
        title = og["content"].strip()
    elif soup.title and soup.title.string:
        title = soup.title.string.strip()

    published = _page_published(soup)
    alt_text = _ld_article_body(soup)  # before <script> tags are removed
    for tag in soup(_NOISE_TAGS):
        tag.decompose()
    total_para = _para_text_len(soup)
    for tag in soup.find_all(True):
        if tag.attrs is None:
            continue
        cls = " ".join(tag.get("class", []) or []) + " " + (tag.get("id") or "")
        if cls.strip() and _NOISE_CLASS_RE.search(cls) and tag.name not in ("body", "main", "article"):
            # Compound class names such as "content-with-sidebar" or "post-share-wrapper" can
            # sit on the element that wraps the whole article. A real share/related widget
            # never holds most of the page's paragraph text, so such an element is kept.
            para = _para_text_len(tag)
            if para >= 600 and para >= 0.5 * total_para:
                continue
            tag.decompose()

    candidates = soup.find_all("article") or soup.find_all("main")
    root = max(candidates, key=lambda t: len(t.get_text(" ", strip=True))) if candidates else (soup.body or soup)
    # Some sites render the body outside <article> and use <article> only for "recent posts"
    # cards. Prefer the element that actually holds the paragraphs when it has clearly more
    # body text than the chosen root.
    dense = _densest_container(soup)
    if dense is not None and dense is not root:
        dense_para, root_para = _para_text_len(dense), _para_text_len(root)
        if dense_para >= 600 and dense_para > 2 * root_para:
            root = dense

    links = []
    for a in root.find_all("a", href=True):
        href = urljoin(base_url, a["href"].strip())
        if href.startswith(("http://", "https://")):
            links.append((href, a.get_text(" ", strip=True)[:200]))

    _strip_link_lists(root)

    # Keep block structure so that headings ("Indicators of compromise") stay on own lines.
    for br in root.find_all("br"):
        br.replace_with("\n")
    text = root.get_text("\n", strip=True)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return Article(title=title, text=text, links=links, published=published, alt_text=alt_text)


_IOC_LIKE_RE = re.compile(r"\[\.\]|\(\.\)|hxxp|\b[a-fA-F0-9]{32,}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b")


_DATE_RE = re.compile(
    r"\b\d{1,2}/\d{1,2}/\d{2,4}\b|\b\d{4}-\d{2}-\d{2}\b|"
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.? \d{1,2},? \d{4}\b|"
    r"\b\d{1,2}\.? (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{4}\b",
    re.IGNORECASE,
)


def _strip_link_lists(root) -> None:
    """Remove link-dense blocks inside the article (\"latest posts\", \"related reading\",
    tag clouds). Such page-template content otherwise leaks actor names and CVEs from *other*
    articles into this one. Blocks that look like IOC tables (hashes, IPs, defanged values)
    are kept even if every value is hyperlinked.
    """
    for el in reversed(root.find_all(["ul", "ol", "div", "section", "table", "p"])):
        if el is root or el.parent is None:
            continue
        text = el.get_text(" ", strip=True)
        if not text or len(text) > 4000 or _IOC_LIKE_RE.search(text):
            continue
        anchors = el.find_all("a")
        link_dense = len(anchors) >= 3 and sum(len(a.get_text(" ", strip=True)) for a in anchors) / len(text) >= 0.55
        # Lists of other posts with a date per entry ("12/10/26 New details on …")
        n_dates = len(_DATE_RE.findall(text))
        # Require card-like structure (links or headings) so real timelines in the article survive
        cardlike = len(anchors) >= 2 or len(el.find_all(["h2", "h3", "h4", "h5"])) >= 3
        date_dense = cardlike and n_dates >= 3 and len(text) / n_dates < 220
        if link_dense or date_dense:
            el.decompose()


def find_ioc_links(article: Article, max_links: int = 6) -> list[str]:
    """Links that likely point to machine-readable IOC lists or full PDF reports."""
    picked: list[str] = []
    for href, label in article.links:
        p = urlparse(href)
        path = p.path.lower()
        lbl = label.lower()
        is_file = path.endswith((".csv", ".txt", ".json", ".stix", ".stix2", ".xml", ".yar", ".yara", ".rules", ".misp"))
        mentions_ioc = bool(re.search(r"\bioc|indicator|stix|yara", lbl + " " + path))
        is_pdf = path.endswith(".pdf") and bool(re.search(r"ioc|indicator|mar|malware|analysis|report|advisory|rapport", lbl + " " + path))
        github_file = (p.netloc == "github.com" and "/blob/" in p.path) or p.netloc == "raw.githubusercontent.com"
        github_ioc = github_file and mentions_ioc
        if (is_file and mentions_ioc) or is_pdf or github_ioc:
            if href not in picked:
                picked.append(github_raw_url(href))
        if len(picked) >= max_links:
            break
    return picked


def github_raw_url(url: str) -> str:
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)/blob/(.+)$", url)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    return url


# --------------------------------------------------------------------------- IOCs
@dataclass
class IOC:
    type: str
    value: str
    confidence: str  # high | medium
    defanged: bool = False
    origin: str = "article"  # article | attachment
    context: str = ""

    def key(self) -> tuple[str, str]:
        return (self.type, self.value)

    def to_dict(self) -> dict:
        d = {"type": self.type, "value": self.value, "confidence": self.confidence, "origin": self.origin}
        if self.defanged:
            d["defanged"] = True
        if self.context:
            d["context"] = self.context
        return d


def _registered_domain(host: str) -> str:
    ext = _TLD(host)
    return f"{ext.domain}.{ext.suffix}" if ext.suffix and ext.domain else host


def _allowlisted(host: str, allow_sub: set[str], allow_exact: set[str]) -> bool:
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if host in allow_exact:
        return True
    parts = host.split(".")
    return any(".".join(parts[i:]) in allow_sub for i in range(len(parts)))


def _valid_domain(cand: str) -> bool:
    if cand in NOT_DOMAINS or len(cand) > 253:
        return False
    ext = _TLD(cand)
    if not ext.suffix or not ext.domain:
        return False
    if not re.search(r"[a-z]", ext.domain):
        return False
    return True


def _context(text: str, start: int, end: int, width: int = 70) -> str:
    s = text[max(0, start - width):min(len(text), end + width)]
    return " ".join(s.split())


def extract_iocs(
    text: str,
    *,
    allow_sub: set[str] | None = None,
    allow_exact: set[str] | None = None,
    origin: str = "article",
    with_context: bool = True,
) -> list[IOC]:
    allow_sub = allow_sub or set()
    allow_exact = allow_exact or set()

    # Which values were written defanged in the original?
    defanged_values: set[str] = set()
    for m in _DEFANG_TOKEN_RE.finditer(text):
        tok = refang(m.group(0)).strip(_TRAILING).lower()
        defanged_values.add(tok)
        host = urlparse(tok).hostname if "://" in tok else None
        if host:
            defanged_values.add(host)
        if "@" in tok:
            defanged_values.add(tok.split("@", 1)[1])

    t = refang(text)
    # IOC section: the first "Indicators of compromise"-style heading that is not part of a
    # table of contents at the top of the article.
    ioc_section_start = None
    for hm in _IOC_HEADING_RE.finditer(t):
        if hm.start() > len(t) * 0.2:
            ioc_section_start = hm.start()
            break

    found: dict[tuple[str, str], IOC] = {}

    def is_defanged(value: str) -> bool:
        v = value.lower()
        return v in defanged_values or any(v in d for d in defanged_values if len(v) > 6)

    def add(typ: str, value: str, start: int, end: int) -> None:
        key = (typ, value)
        defanged = is_defanged(value) if typ in ("ipv4", "ipv6", "domain", "url", "email") else False
        in_section = ioc_section_start is not None and start >= ioc_section_start
        conf = "high" if (defanged or in_section or origin == "attachment") else "medium"
        if key in found:
            if conf == "high":
                found[key].confidence = "high"
            found[key].defanged = found[key].defanged or defanged
            return
        found[key] = IOC(typ, value, conf, defanged, origin, _context(t, start, end) if with_context else "")

    # URLs first; remove them from the text used for hash scanning (commit ids in links).
    url_spans = []
    url_hosts: set[str] = set()
    for m in _URL_RE.finditer(t):
        url = m.group(0).rstrip(_TRAILING)
        url_spans.append((m.start(), m.end()))
        host = (urlparse(url).hostname or "").lower()
        if not host:
            continue
        if not is_defanged(url) and _allowlisted(host, allow_sub, allow_exact):
            continue
        add("url", url, m.start(), m.end())
        url_hosts.add(host)

    masked = list(t)
    for s, e in url_spans:
        masked[s:e] = " " * (e - s)
    masked_text = "".join(masked)

    for m in _EMAIL_RE.finditer(masked_text):
        email = m.group(0).lower()
        dom = email.split("@", 1)[1]
        if not is_defanged(email) and not is_defanged(dom) and _allowlisted(dom, allow_sub, allow_exact):
            continue
        if not _valid_domain(dom):
            continue
        add("email", email, m.start(), m.end())

    for m in _IPV4_RE.finditer(masked_text):
        ip = m.group(0)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not addr.is_global or addr.is_multicast:
            continue
        # Skip version-like numbers such as "1.0.0.1" preceded by "version"/"v"
        before = masked_text[max(0, m.start() - 10):m.start()].lower()
        if re.search(r"(version|ver\.?|v)\s*$", before):
            continue
        add("ipv4", ip, m.start(), m.end())

    for m in _IPV6_CAND_RE.finditer(masked_text):
        cand = m.group(0)
        if cand.count(":") < 2 or len(cand) < 6:
            continue
        try:
            addr = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if addr.version != 6 or not addr.is_global or addr.is_multicast:
            continue
        add("ipv6", addr.compressed, m.start(), m.end())

    # Domains: scan text without emails too
    for m in _DOMAIN_RE.finditer(masked_text):
        cand = m.group(0).lower().strip(".")
        if "@" in masked_text[max(0, m.start() - 1):m.start()]:
            continue
        if not _valid_domain(cand):
            continue
        defanged = is_defanged(cand)
        suffix = _TLD(cand).suffix.split(".")[-1]
        if not defanged:
            if _allowlisted(cand, allow_sub, allow_exact):
                continue
            if suffix in AMBIGUOUS_TLDS and cand not in url_hosts:
                continue
            # Looks like Class.Method or file name in code: Capitalised segments
            raw = m.group(0)
            if re.search(r"[A-Z]", raw) and not raw.isupper() and not raw.islower() and "-" not in raw:
                if re.match(r"^[A-Z][a-z]+(\.[A-Z][a-zA-Z]+)+$", raw):
                    continue
        add("domain", cand, m.start(), m.end())

    # Domains behind extracted URLs are also network indicators
    for host in url_hosts:
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        if _valid_domain(host) and ("domain", host) not in found:
            url_ioc = next(i for i in found.values() if i.type == "url" and (urlparse(i.value).hostname or "").lower() == host)
            found[("domain", host)] = IOC("domain", host, url_ioc.confidence, url_ioc.defanged, origin, url_ioc.context)

    for m in _HEX_RE.finditer(masked_text):
        h = m.group(0)
        n = len(h)
        typ = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(n)
        if not typ:
            continue
        if h.isdigit() or len(set(h.lower())) < 6:
            continue
        add(typ, h.lower(), m.start(), m.end())

    for m in _CVE_RE.finditer(t):
        add("cve", m.group(0).upper(), m.start(), m.end())
    for m in _ATTACK_RE.finditer(t):
        add("mitre_attack", m.group(0), m.start(), m.end())

    # CVE / ATT&CK are reference data, not detection IOCs: always "high" (they're unambiguous)
    for ioc in found.values():
        if ioc.type in ("cve", "mitre_attack"):
            ioc.confidence = "high"
    order = {t: i for i, t in enumerate(IOC_TYPES)}
    return sorted(found.values(), key=lambda i: (order.get(i.type, 99), i.value))


def merge_iocs(*lists: list[IOC]) -> list[IOC]:
    merged: dict[tuple[str, str], IOC] = {}
    for lst in lists:
        for ioc in lst:
            k = ioc.key()
            if k not in merged:
                merged[k] = ioc
            elif ioc.confidence == "high":
                merged[k].confidence = "high"
    order = {t: i for i, t in enumerate(IOC_TYPES)}
    return sorted(merged.values(), key=lambda i: (order.get(i.type, 99), i.value))


def registered_domain(url: str) -> str:
    host = urlparse(url).hostname or ""
    return _registered_domain(host.lower())
