"""Optional webhook notifications (Slack incoming webhook or Teams/Power Automate workflow)."""
from __future__ import annotations

import logging
import os

import requests

log = logging.getLogger(__name__)
COUNTRY_NO = {"russia": "RU", "china": "CN"}


def notify(cfg, items: list[dict]) -> int:
    url = os.environ.get("NOTIFY_WEBHOOK_URL")
    if not url or not items:
        return 0
    wanted = set(cfg.setting("notify", "priorities", default=["kritisk", "høy"]))
    sent = 0
    for it in items:
        if it["priority"] not in wanted:
            continue
        countries = "/".join(COUNTRY_NO.get(c, c) for c in it["attribution"]["countries"])
        actors = ", ".join(a["name"] for a in it["attribution"].get("primary_actors", [])[:3])
        counts = it.get("ioc_counts", {})
        text = (
            f"*[{it['priority'].upper()}]* {it['title']}\n"
            f"{it['source_name']} · {countries}{' · ' + actors if actors else ''}\n"
            f"{it.get('summary', {}).get('executive_summary', '')}\n"
            f"IOC-er: {sum(v for k, v in counts.items() if k not in ('cve', 'mitre_attack'))} · {it['url']}"
        )
        try:
            r = requests.post(url, json={"text": text}, timeout=15)
            r.raise_for_status()
            sent += 1
        except requests.RequestException as exc:
            log.warning("varsling feilet: %s", exc)
    return sent
