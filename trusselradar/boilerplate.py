"""Cross-article boilerplate removal.

Vendor pages often embed "latest posts", teasers or promo blocks *inside* the article element.
Their structure varies too much for HTML heuristics alone. A line of text that appears in two
or more different articles from the same source is page template, not article content, and is
removed before attribution and IOC extraction.

Lines that look like indicators (hashes, IP addresses, defanged values) are never removed, so a
C2 address reported in two articles from the same vendor is kept in both.

Storage: for each source, the line fingerprints of the most recent articles (compact, bounded).
"""
from __future__ import annotations

import hashlib

from .extract import _IOC_LIKE_RE

MIN_LINE_CHARS = 25
ARTICLES_PER_SOURCE = 12


def _key(line: str) -> str | None:
    norm = " ".join(line.split()).lower()
    if len(norm) < MIN_LINE_CHARS or _IOC_LIKE_RE.search(line):
        return None
    return hashlib.sha1(norm.encode()).hexdigest()[:12]


def _keys(text: str) -> list[str]:
    return sorted({k for k in (_key(line) for line in text.splitlines()) if k})


def register(book: dict, source_id: str, article_id: str, text: str) -> None:
    arts = [a for a in book.setdefault(source_id, []) if a[0] != article_id]
    arts.append([article_id, _keys(text)])
    book[source_id] = arts[-ARTICLES_PER_SOURCE:]


def strip(book: dict, source_id: str, article_id: str, text: str) -> tuple[str, int]:
    shared: set[str] = set()
    for aid, keys in book.get(source_id, []):
        if aid != article_id:
            shared.update(keys)
    out, removed = [], 0
    for line in text.splitlines():
        k = _key(line)
        if k and k in shared:
            removed += 1
            continue
        out.append(line)
    return "\n".join(out), removed
