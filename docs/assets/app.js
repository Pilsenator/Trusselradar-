/* Trusselradar dashboard – plain JS, no dependencies.
 * All content from feeds is treated as untrusted: the DOM is built with textContent only. */
(() => {
  "use strict";
  const DATA = "data/";
  const COUNTRY = { russia: "RU", china: "CN" };
  const COUNTRY_NAME = { russia: "Russland", china: "Kina" };
  const PRIO_RANK = { kritisk: 0, "høy": 1, middels: 2, lav: 3 };
  const TYPE_NAME = {
    ipv4: "IPv4", ipv6: "IPv6", domain: "Domener", url: "URL-er", email: "E-post", md5: "MD5", sha1: "SHA1",
    sha256: "SHA256", sha512: "SHA512", cve: "CVE", mitre_attack: "MITRE ATT&CK",
  };
  const TIER_NAME = { 1: "Nivå 1", 2: "Nivå 2", 3: "Nivå 3" };
  const KIND_NAME = { gov: "Myndighet", vendor: "Leverandør", news: "Nyheter" };

  const state = { items: [], sources: [], selected: null, iocRows: null, cache: new Map() };
  const $ = (s) => document.querySelector(s);

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "href") el.setAttribute("href", safeUrl(v));
      else if (k === "style") el.style.cssText = v; // CSSOM: allowed under the strict CSP
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  function safeUrl(u) {
    try {
      const x = new URL(u, location.href);
      return ["http:", "https:"].includes(x.protocol) || x.origin === location.origin ? x.href : "#";
    } catch { return "#"; }
  }
  const fmtDate = (iso) => (iso ? new Date(iso).toLocaleDateString("nb-NO", { day: "numeric", month: "short", year: "numeric" }) : "–");
  const daysAgo = (iso) => (iso ? (Date.now() - new Date(iso).getTime()) / 864e5 : 9999);
  const when = (it) => it.published || it.first_seen;
  const netIocs = (c) => Object.entries(c || {}).filter(([k]) => !["cve", "mitre_attack"].includes(k)).reduce((a, [, v]) => a + v, 0);
  async function getJSON(path) {
    const r = await fetch(DATA + path, { cache: "no-cache" });
    if (!r.ok) throw new Error(path + ": " + r.status);
    return r.json();
  }
  function copy(text, btn) {
    navigator.clipboard.writeText(text).then(() => {
      const old = btn.textContent; btn.textContent = "Kopiert ✓"; setTimeout(() => (btn.textContent = old), 1400);
    });
  }
  const pill = (p) => h("span", { class: "pill " + p }, p);
  const cc = (c) => h("span", { class: "cc " + c, title: COUNTRY_NAME[c] || c }, COUNTRY[c] || c);

  // ------------------------------------------------------------------ tabs + routing
  function showTab(name) {
    document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
    document.querySelectorAll(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + name));
    if (name === "iocs") loadIocs();
    if (name === "stats") loadStats();
  }
  document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => {
    history.replaceState(null, "", b.dataset.tab === "items" ? location.pathname : "#tab=" + b.dataset.tab);
    showTab(b.dataset.tab);
  }));
  function route() {
    const p = new URLSearchParams(location.hash.slice(1));
    if (p.get("item")) { showTab("items"); select(p.get("item")); }
    else showTab(p.get("tab") || "items");
  }

  // ------------------------------------------------------------------ items
  function filtered() {
    const q = $("#q").value.trim().toLowerCase();
    const country = $("#f-country").value, prio = $("#f-priority").value, src = $("#f-source").value;
    const actor = $("#f-actor").value, days = +$("#f-days").value, track = $("#f-track").value;
    return state.items.filter((it) => {
      if (track && !(it.tracks || ["statlig"]).includes(track)) return false;
      if (days && daysAgo(when(it)) > days) return false;
      if (country && !it.countries.includes(country)) return false;
      if (prio && PRIO_RANK[it.priority] > PRIO_RANK[prio]) return false;
      if (src && it.source_id !== src) return false;
      if (actor && !it.actors.includes(actor)) return false;
      if (q) {
        const n = it.norway || {};
        const hay = [it.title, it.source_name, it.executive_summary, ...it.actors, ...it.cves, n.victim || "",
          ...(n.groups || []), ...(n.methods || []), ...(n.sectors || [])].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).sort((a, b) => (when(b) || "").localeCompare(when(a) || ""));
  }

  function renderKpis() {
    const in7 = state.items.filter((i) => daysAgo(when(i)) <= 7);
    const in30 = state.items.filter((i) => daysAgo(when(i)) <= 30);
    const hi30 = in30.filter((i) => PRIO_RANK[i.priority] <= 1);
    const ioc30 = in30.reduce((a, i) => a + netIocs(i.ioc_counts), 0);
    const ok = state.sources.filter((s) => s.enabled && s.status && s.status.ok).length;
    const en = state.sources.filter((s) => s.enabled).length;
    const ru = in30.filter((i) => i.countries.includes("russia")).length, cn = in30.filter((i) => i.countries.includes("china")).length;
    const no7 = in7.filter((i) => (i.tracks || []).includes("norge")).length, no30 = in30.filter((i) => (i.tracks || []).includes("norge")).length;
    const kpi = (v, l, s) => h("div", { class: "kpi" }, h("div", { class: "v" }, v), h("div", { class: "l" }, l), s ? h("div", { class: "s" }, s) : null);
    $("#kpis").replaceChildren(
      kpi(in7.length, "Saker siste 7 dager", `${in30.length} siste 30 dager`),
      kpi(hi30.length, "Kritisk/høy siste 30 dager", `RU ${ru} · CN ${cn}`),
      kpi(no7, "Angrep mot norske virksomheter, 7 dager", `${no30} siste 30 dager`),
      kpi(ioc30.toLocaleString("nb-NO"), "Nettverks- og filindikatorer, 30 dager", "IP, domene, URL, hash"),
      kpi(`${ok}/${en}`, "Kilder som svarte ved siste kjøring", ok < en ? "Se fanen Kilder" : "Alle kilder OK"),
    );
  }

  function renderList() {
    const rows = filtered();
    const list = $("#list");
    if (!state.items.length) {
      list.replaceChildren(h("div", { class: "empty" }, "Ingen saker ennå. Første kjøring i GitHub Actions fyller datasettet."));
      return;
    }
    if (!rows.length) { list.replaceChildren(h("div", { class: "empty" }, "Ingen saker passer filteret.")); return; }
    list.replaceChildren(...rows.map((it) => h("article", {
      class: `card p-${it.priority}${state.selected === it.id ? " sel" : ""}`, tabindex: "0", "data-id": it.id,
      onclick: () => select(it.id), onkeydown: (e) => { if (e.key === "Enter") select(it.id); },
    },
      h("div", { class: "meta" }, pill(it.priority), ...it.countries.map(cc),
        (it.tracks || []).includes("norge") ? h("span", { class: "cc no", title: "Angrep mot norsk virksomhet" }, "NO") : null,
        it.weak_attribution ? h("span", { class: "tier", title: "Bare attribusjonsfrase, ingen navngitt aktør" }, "svak tilknytning") : null,
        it.quality_warnings ? h("span", { class: "warn", title: "Kvalitetsavvik – se detaljer" }, "⚠ kontroller") : null,
        h("span", {}, fmtDate(when(it))), "·",
        h("span", {}, it.source_name), h("span", { class: "tier" }, TIER_NAME[it.source_tier] || "")),
      h("h3", {}, it.title),
      it.actors.length ? h("div", {}, ...it.actors.map((a) => h("span", { class: "chip" }, a))) : null,
      it.norway ? h("div", {},
        it.norway.kind === "kontekst" ? h("span", { class: "chip", title: "Trend, råd, statistikk eller politiaksjon – ikke en enkelt hendelse" }, "Kontekst") :
        h("span", { class: "chip at-" + it.norway.actor_type }, it.norway.actor_type_label + (it.norway.claimed ? " (påstand)" : "")),
        ...(it.norway.groups || []).filter((g) => !it.actors.includes(g)).map((g) => h("span", { class: "chip" }, g)),
        ...(it.norway.methods || []).slice(0, 2).map((m) => h("span", { class: "chip m" }, m))) : null,
      h("p", { class: "sum" }, it.executive_summary),
      h("div", { class: "foot-row" },
        h("span", { title: "Relevans for teknologi og telekom" }, "Relevans ", h("span", { class: "bar" }, h("i", { style: `width:${it.relevance_score}%` })), " ", it.relevance_score),
        h("span", {}, `${netIocs(it.ioc_counts)} IOC-er`),
        it.also_reported ? h("span", {}, `omtalt av ${it.also_reported + 1} kilder`) : null,
        it.cves.length ? h("span", {}, it.cves.slice(0, 3).join(", ") + (it.cves.length > 3 ? " …" : "")) : null),
    )));
  }

  async function select(id) {
    state.selected = id;
    document.querySelectorAll(".card").forEach((c) => c.classList.toggle("sel", c.dataset.id === id));
    history.replaceState(null, "", "#item=" + id);
    const box = $("#detail");
    box.replaceChildren(h("div", { class: "empty" }, "Laster …"));
    let it = state.cache.get(id);
    try {
      if (!it) { it = await getJSON(`items/${encodeURIComponent(id)}.json`); state.cache.set(id, it); }
    } catch (e) { box.replaceChildren(h("div", { class: "empty" }, "Fant ikke saken.")); return; }
    if (state.selected !== id) return;
    box.replaceChildren(...renderDetail(it));
    box.scrollTop = 0;
    if (window.matchMedia("(max-width: 1000px)").matches) box.scrollIntoView({ behavior: "smooth" });
  }

  function renderDetail(it) {
    const s = it.summary || {};
    const a = it.attribution || {};
    const rel = it.relevance || {};
    const out = [];
    out.push(h("div", { class: "meta" }, pill(it.priority), h("span", {}, `score ${it.priority_score}`), ...a.countries.map(cc),
      h("span", {}, fmtDate(it.published || it.first_seen)), "·", h("span", {}, it.source_name),
      h("span", { class: "tier" }, TIER_NAME[it.source_tier] || "")));
    out.push(h("h2", {}, it.title));
    out.push(h("a", { href: it.url, target: "_blank", rel: "noopener noreferrer" }, "Les primærkilden ↗"));
    out.push(h("p", { class: "lead" }, s.executive_summary || ""));
    out.push(h("div", { class: "note" }, s.generated_by && s.generated_by.startsWith("llm")
      ? `Sammendrag generert av ${s.generated_by.replace("llm:", "")} · konfidens ${s.confidence || "–"}`
      : "Regelbasert sammendrag (ingen LLM-nøkkel konfigurert). Les primærkilden for detaljer."));

    if (s.key_points && s.key_points.length) { out.push(h("h4", {}, "Nøkkelpunkter")); out.push(h("ul", {}, s.key_points.map((p) => h("li", {}, p)))); }

    if (it.norway) {
      const n = it.norway, inc = s.incident || {};
      const v = n.victim || {};
      out.push(h("h4", {}, n.kind === "kontekst" ? "Norsk kontekst (trend, råd eller politiaksjon)" : "Norsk hendelse"));
      const row = (k, val) => val ? h("tr", {}, h("th", {}, k), h("td", {}, val)) : null;
      out.push(h("table", { class: "kv" }, h("tbody", {},
        row("Offer", inc.victim || v.name ? `${inc.victim || v.name}${v.website ? " (" + v.website + ")" : ""}` : "Ikke navngitt i kilden"),
        row("Bransje", (n.sectors || []).join(", ") || v.activity || "Ikke fastslått"),
        row("Hvem står bak", `${n.actor_type_label}${n.claimed ? " – aktøren har selv tatt på seg angrepet (påstand)" : ""}`),
        row("Grunnlag", inc.actor_type_rationale || n.actor_type_basis),
        row("Grupper", (n.groups || []).join(", ")),
        row("Angrepsmetode", inc.attack_method || (n.methods || []).join(", ") || "Ikke oppgitt"),
        row("Inngangsvektor", inc.initial_access || (n.vectors || []).join(", ")),
        row("Datamengde (påstått)", v.data_size),
      )));
      if ((it.also_reported || []).length) {
        out.push(h("div", { class: "note" }, "Også omtalt av: "));
        out.push(h("ul", {}, it.also_reported.map((r) => h("li", {}, h("a", { href: r.url, target: "_blank", rel: "noopener noreferrer" }, r.title), ` – ${r.source}`))));
      }
      out.push(h("div", { class: "note" }, s.generated_by && s.generated_by.startsWith("llm")
        ? "Vurdert av språkmodell ut fra primærkilden."
        : "Klassifisert automatisk ut fra stikkord i kilden. Den daglige briefen gir en manuell vurdering."));
    }

    out.push(h("h4", {}, "Relevans for teknologi og telekom"));
    out.push(h("div", {}, h("span", { class: "bar" }, h("i", { style: `width:${rel.score}%` })), ` ${rel.score}/100`,
      s.telecom_tech_relevance ? ` · modellens vurdering ${s.telecom_tech_relevance}/5` : ""));
    if (s.relevance_rationale) out.push(h("p", {}, s.relevance_rationale));
    const cats = Object.values(rel.categories || {});
    if (cats.length) out.push(h("div", {}, cats.map((c) => h("span", { class: "chip", title: (c.keywords || []).join(", ") }, c.label))));
    if (s.targeted_sectors && s.targeted_sectors.length) out.push(h("div", { class: "note" }, "Rammede sektorer/regioner: " + s.targeted_sectors.join(", ")));

    if (s.recommended_actions && s.recommended_actions.length) {
      out.push(h("h4", {}, "Anbefalte tiltak"));
      out.push(h("ul", {}, s.recommended_actions.map((p) => h("li", {}, p))));
    }

    if ((it.quality_warnings || []).length) {
      out.push(h("div", { class: "warnbox" }, h("strong", {}, "Kvalitetsavvik – kontroller mot primærkilden"),
        h("ul", {}, it.quality_warnings.map((w) => h("li", {}, w)))));
    }
    out.push(h("h4", {}, "Attribusjon"));
    const primary = a.primary_actors || [];
    if (primary.length) {
      out.push(h("div", { class: "note" }, "Hovedaktør(er) – navngitt i tittelen eller sentralt i teksten:"));
      out.push(h("ul", {}, primary.map((x) => h("li", {}, h("strong", {}, x.name),
        ` – ${COUNTRY_NAME[x.country] || x.country}${x.sponsor ? ", " + x.sponsor : ""}. `,
        h("span", { class: "muted" }, `${x.mentions} omtaler${x.in_title ? ", i tittelen" : ""}${x.matched && x.matched.length > 1 ? "; også kalt " + x.matched.filter((m) => m !== x.name).join(", ") : ""}`)))));
    } else {
      out.push(h("div", { class: "note" }, "Ingen enkeltaktør står sentralt i teksten. Landtilknytningen bygger på attribusjonsfraser."));
    }
    const pnames = new Set(primary.map((x) => x.name));
    const passing = [...(a.actors || []).map((x) => ({ n: x.name, c: x.country, m: x.mentions })),
      ...(a.other_actor_names || []).map((u) => ({ n: u.name, c: u.country, m: u.mentions }))].filter((x) => !pnames.has(x.n));
    if (passing.length) out.push(h("div", { class: "note" }, "Nevnt i forbifarten (ikke hovedaktør): " +
      passing.map((x) => `${x.n} (${COUNTRY[x.c] || x.c}, ${x.m}×)`).join(", ")));
    if ((a.attribution_phrases || []).length) out.push(h("div", { class: "note" }, "Attribusjonsfraser: " + a.attribution_phrases.join(", ")));
    if (s.state_nexus_rationale) out.push(h("div", { class: "note" }, "Vurdering: " + s.state_nexus_rationale));

    // IOCs
    const iocs = it.iocs || [];
    out.push(h("h4", {}, `IOC-er (${iocs.length})`));
    if (!iocs.length) out.push(h("div", { class: "note" }, "Ingen indikatorer funnet i artikkelen eller lenkede vedlegg."));
    else {
      out.push(h("div", {}, h("button", { class: "btn small", onclick: () => downloadItemCsv(it) }, "Last ned CSV for saken")));
      const groups = {};
      iocs.forEach((i) => (groups[i.type] = groups[i.type] || []).push(i));
      for (const [type, list] of Object.entries(groups)) {
        const btn = h("button", { class: "btn small" }, "Kopier");
        btn.addEventListener("click", () => copy(list.map((i) => i.value).join("\n"), btn));
        out.push(h("section", { class: "ioc-group" },
          h("header", {}, `${TYPE_NAME[type] || type} (${list.length})`, btn),
          h("ul", {}, list.map((i) => h("li", { title: i.context || "" }, h("span", {}, i.value),
            h("span", { class: "conf " + i.confidence }, (i.confidence === "high" ? "høy" : "middels") + (i.defanged ? " · defanget" : "") + (i.origin === "attachment" ? " · vedlegg" : "")))))));
      }
    }
    if ((it.iocs_removed || []).length) {
      out.push(h("details", {}, h("summary", {}, `${it.iocs_removed.length} kandidater fjernet som sannsynlig falske positiver`),
        h("ul", {}, it.iocs_removed.map((i) => h("li", {}, `${i.type}: ${i.value}`)))));
    }
    if ((it.attachments || []).length) {
      out.push(h("h4", {}, "Vedlegg som ble analysert"));
      out.push(h("ul", {}, it.attachments.map((x) => h("li", {}, h("a", { href: x.url, target: "_blank", rel: "noopener noreferrer" }, x.url.split("/").pop() || x.url),
        x.error ? h("span", { class: "muted" }, ` – feil: ${x.error}`) : ` – ${x.iocs} indikatorer`))));
    }
    return out;
  }

  function csvCell(v) { v = String(v ?? ""); return /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v; }
  function downloadItemCsv(it) {
    const rows = [["type", "value", "confidence", "defanged", "origin", "source", "url"]]
      .concat((it.iocs || []).map((i) => [i.type, i.value, i.confidence, i.defanged ? 1 : 0, i.origin, it.source_name, it.url]));
    const blob = new Blob([rows.map((r) => r.map(csvCell).join(",")).join("\n")], { type: "text/csv" });
    const a = h("a", {}); a.href = URL.createObjectURL(blob); a.download = `iocs-${it.id}.csv`; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }

  // ------------------------------------------------------------------ IOC tab
  function parseCsv(text) {
    const rows = []; let row = [], cell = "", q = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
      else if (c === '"') q = true;
      else if (c === ",") { row.push(cell); cell = ""; }
      else if (c === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; }
      else if (c !== "\r") cell += c;
    }
    if (cell || row.length) { row.push(cell); rows.push(row); }
    const head = rows.shift() || [];
    return rows.filter((r) => r.length === head.length).map((r) => Object.fromEntries(head.map((k, i) => [k, r[i]])));
  }
  async function loadIocs() {
    if (state.iocRows) return renderIocs();
    try {
      const r = await fetch(DATA + "exports/iocs.csv", { cache: "no-cache" });
      state.iocRows = r.ok ? parseCsv(await r.text()) : [];
    } catch { state.iocRows = []; }
    const types = [...new Set(state.iocRows.map((r) => r.type))];
    $("#i-type").append(...types.map((t) => h("option", { value: t }, TYPE_NAME[t] || t)));
    const dl = ["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5", "cve"];
    $("#downloads").replaceChildren(h("span", { class: "muted" }, "Blokklister (høy konfidens):"),
      ...dl.map((t) => h("a", { href: `${DATA}exports/${t}.txt`, download: true }, `${TYPE_NAME[t]} (.txt)`)),
      h("a", { href: `${DATA}exports/stix2-bundle.json`, download: true }, "STIX 2.1-bundle"),
      h("a", { href: `${DATA}exports/iocs.csv`, download: true }, "Full CSV"));
    renderIocs();
  }
  function iocFiltered() {
    const q = $("#iq").value.trim().toLowerCase(), t = $("#i-type").value, c = $("#i-conf").value, co = $("#i-country").value;
    return (state.iocRows || []).filter((r) => (!t || r.type === t) && (!c || r.confidence === c) && (!co || r.countries.includes(co))
      && (!q || (r.value + " " + r.actors + " " + r.source + " " + r.title).toLowerCase().includes(q)));
  }
  function renderIocs() {
    const rows = iocFiltered();
    const shown = rows.slice(0, 1500);
    $("#ioc-table tbody").replaceChildren(...shown.map((r) => h("tr", {},
      h("td", {}, TYPE_NAME[r.type] || r.type), h("td", { class: "v" }, r.value),
      h("td", {}, r.confidence === "high" ? "høy" : "middels"), h("td", {}, (r.actors || "").replace(/;/g, ", ")),
      h("td", {}, h("a", { href: "#item=" + r.item_id, title: r.title }, r.source)), h("td", {}, fmtDate(r.published)))));
    $("#ioc-count").textContent = rows.length > shown.length ? `Viser ${shown.length} av ${rows.length}. Bruk filter eller last ned CSV.` : `${rows.length} indikatorer.`;
  }
  ["#iq", "#i-type", "#i-conf", "#i-country"].forEach((s) => $(s).addEventListener("input", renderIocs));
  $("#i-copy").addEventListener("click", (e) => copy([...new Set(iocFiltered().map((r) => r.value))].join("\n"), e.target));


  // ------------------------------------------------------------------ statistics tab
  async function loadStats() {
    if (!state.stats) {
      try { state.stats = await getJSON("stats.json"); } catch { state.stats = { weeks: [] }; }
      const sel = $("#s-week");
      const today = new Date().toISOString().slice(0, 10);
      sel.replaceChildren(...state.stats.weeks.map((w, i) => h("option", { value: String(i) },
        `Uke ${w.week.split("-W")[1]} (${fmtDate(w.start)}–${fmtDate(w.end)})${w.start <= today && today <= w.end ? " – inneværende" : ""}`)));
      const lastComplete = state.stats.weeks.findIndex((w) => w.end < today); // default: last complete week
      sel.value = String(lastComplete >= 0 ? lastComplete : 0);
      sel.addEventListener("input", renderStats);
    }
    renderStats();
  }
  function bars(title, obj, total) {
    const entries = Array.isArray(obj) ? obj : Object.entries(obj || {});
    if (!entries.length) return h("div", { class: "statbox" }, h("h4", {}, title), h("div", { class: "note" }, "Ingen data"));
    const max = Math.max(...entries.map(([, v]) => v));
    return h("div", { class: "statbox" }, h("h4", {}, title), ...entries.map(([k, v]) => h("div", { class: "brow" },
      h("span", { class: "bl", title: k }, k), h("span", { class: "bb" }, h("i", { style: `width:${Math.round((v / max) * 100)}%` })),
      h("span", { class: "bv" }, total ? `${v} (${Math.round((v / total) * 100)} %)` : String(v)))));
  }
  function renderStats() {
    const weeks = state.stats.weeks || [];
    const box = $("#stats");
    if (!weeks.length) { box.replaceChildren(h("div", { class: "empty" }, "Ingen statistikk ennå.")); return; }
    const w = weeks[+$("#s-week").value || 0];
    const tr = w.tracks || {}, pr = w.priority || {};
    const nNo = tr.norge || 0;
    const kpi = (v, l, sub) => h("div", { class: "kpi" }, h("div", { class: "v" }, v), h("div", { class: "l" }, l), sub ? h("div", { class: "s" }, sub) : null);
    const label = { russia: "Russland", china: "Kina", statlig: "Statlige RU/CN", norge: "Norske virksomheter" };
    const relabel = (o) => Object.fromEntries(Object.entries(o || {}).map(([k, v]) => [label[k] || k, v]));
    box.replaceChildren(
      h("div", { class: "kpis" },
        kpi(w.total, "Saker totalt", `${tr.statlig || 0} statlige RU/CN · ${nNo} mot norske virksomheter`),
        kpi((pr.kritisk || 0) + (pr["høy"] || 0), "Kritisk eller høy", `${pr.kritisk || 0} kritisk`),
        kpi(w.no_incidents ?? nNo, "Angrep mot norske virksomheter", `${w.no_claimed} med påstand fra aktøren selv · ${w.no_context || 0} kontekstsaker`),
        kpi((w.iocs_network + w.iocs_hashes).toLocaleString("nb-NO"), "IOC-er", `${w.iocs_network} nettverk · ${w.iocs_hashes} hasher`)),
      h("h3", { class: "sh" }, "Statlige aktører (Russland og Kina)"),
      h("div", { class: "statgrid" },
        bars("Land", relabel(w.countries)), bars("Mest omtalte aktører", w.actors), bars("Prioritet", w.priority),
        bars("Mest nevnte CVE-er", w.cves)),
      h("h3", { class: "sh" }, "Cyberangrep mot norske virksomheter (bare hendelser, ikke kontekstsaker)"),
      h("div", { class: "statgrid" },
        bars("Hvem står bak (aktørtype)", w.no_actor_types, w.no_incidents), bars("Angrepsmetode", w.no_methods, w.no_incidents),
        bars("Inngangsvektor", w.no_vectors, w.no_incidents), bars("Rammet bransje", w.no_sectors, w.no_incidents),
        bars("Navngitte grupper", w.no_groups)),
      h("h3", { class: "sh" }, "Utvikling, siste 12 uker"),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ...["Uke", "Totalt", "Statlige RU/CN", "Russland", "Kina", "Norge", "Kritisk/høy", "IOC-er"].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...weeks.slice(0, 12).map((x) => h("tr", {},
          h("td", {}, `${x.week.split("-W")[1]} (${fmtDate(x.start)})`), h("td", {}, x.total), h("td", {}, (x.tracks || {}).statlig || 0),
          h("td", {}, (x.countries || {}).russia || 0), h("td", {}, (x.countries || {}).china || 0), h("td", {}, (x.tracks || {}).norge || 0),
          h("td", {}, ((x.priority || {}).kritisk || 0) + ((x.priority || {})["høy"] || 0)), h("td", {}, x.iocs_network + x.iocs_hashes)))))),
      h("p", { class: "note" }, "Ukene følger ISO-standard (mandag–søndag) og bygger på publiseringsdato. Klassifiseringen av norske hendelser er automatisk; se den ukentlige rapporten for vurdering."),
    );
  }

  // ------------------------------------------------------------------ sources tab
  function renderSources() {
    const byTier = [...state.sources].sort((a, b) => a.tier - b.tier || a.name.localeCompare(b.name));
    $("#sources-list").replaceChildren(...byTier.map((s) => {
      const st = s.status || {};
      const status = !s.enabled ? h("span", { class: "status" }, "Deaktivert")
        : st.ok ? h("span", { class: "status ok" }, `OK · ${st.entries ?? 0} oppføringer · ${fmtDate(st.last_checked)}`)
        : st.last_error ? h("span", { class: "status err", title: st.last_error }, `Feil ved siste kjøring · ${fmtDate(st.last_checked)}`)
        : h("span", { class: "status" }, "Ikke kjørt ennå");
      return h("div", { class: "src" },
        h("div", { class: "meta" }, h("span", { class: "tier" }, TIER_NAME[s.tier]), h("span", {}, KIND_NAME[s.kind] || s.kind), status),
        h("h3", {}, s.name), h("div", { class: "muted" }, s.org),
        h("p", {}, s.rationale),
        h("div", { class: "note" }, s.feed ? h("a", { href: s.feed, target: "_blank", rel: "noopener noreferrer" }, "RSS/Atom") : null,
          s.feed && s.html ? " · " : "", s.html ? h("a", { href: s.html, target: "_blank", rel: "noopener noreferrer" }, "Listeside") : null));
    }));
  }

  // ------------------------------------------------------------------ init
  async function init() {
    let idx, src;
    try { [idx, src] = await Promise.all([getJSON("index.json"), getJSON("sources.json").catch(() => ({ sources: [] }))]); }
    catch (e) { $("#list").replaceChildren(h("div", { class: "empty" }, "Kunne ikke laste data/index.json. Har første kjøring gått?")); return; }
    state.items = idx.items || [];
    state.sources = src.sources || [];
    $("#updated").textContent = idx.generated_at ? "Oppdatert " + new Date(idx.generated_at).toLocaleString("nb-NO", { dateStyle: "medium", timeStyle: "short" }) : "";
    const srcIds = [...new Set(state.items.map((i) => i.source_id))];
    $("#f-source").append(...state.sources.filter((s) => srcIds.includes(s.id)).map((s) => h("option", { value: s.id }, s.name)));
    const actors = [...new Set(state.items.flatMap((i) => i.actors))].sort();
    $("#f-actor").append(...actors.map((a) => h("option", { value: a }, a)));
    ["#q", "#f-track", "#f-country", "#f-priority", "#f-source", "#f-actor", "#f-days"].forEach((s) => $(s).addEventListener("input", renderList));
    renderKpis(); renderList(); renderSources();
    route();
    window.addEventListener("hashchange", route);
  }
  init();
})();
