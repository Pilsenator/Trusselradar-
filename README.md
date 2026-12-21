# Trusselradar

**Løpende oversikt over cyberoperasjoner fra russiske og kinesiske statlige aktører, med vekt på
teknologi og telekom, og over alle cyberangrep mot norske virksomheter.**

Trusselradar overvåker 27 kuraterte kilder: myndigheter, ledende trusseletterretningsteam og
fagjournalistikk. Den filtrerer ut saker om russiske og kinesiske statlige og statsnære aktører og
vurderer hvor relevante de er for en stor teknologi- og telekomvirksomhet. For hver sak trekker den
ut **IOC-er** og lager en **executive summary** på norsk. Resultatet publiseres som et statisk
dashboard på GitHub Pages og som maskinlesbare eksporter (STIX 2.1, CSV, blokklister og Atom-feed).

![Skjermbilde av dashboardet med syntetiske demodata](.github/screenshot.png)
<sub>Skjermbildet viser syntetiske demodata.</sub>

- **Kildene og begrunnelsen for dem:** [KILDER.md](KILDER.md)
- **Aktørkatalog:** [config/actors.yaml](config/actors.yaml), med over 35 aktører og aliasene deres hos Microsoft,
  CrowdStrike, Mandiant, Unit 42, Recorded Future og andre
- **Relevansmodell:** [config/keywords.yaml](config/keywords.yaml)

---

## Slik fungerer det

```mermaid
flowchart LR
    A[27 kilder<br/>RSS/Atom + listesider] --> B[Nye artikler<br/>dedup + aldersfilter]
    B --> C[Hent fulltekst<br/>fjern navigasjon/støy]
    C --> D{Attribusjonsfilter<br/>RU/CN statlig?}
    D -- nei --> X[Forkastes<br/>logges i state.json]
    D -- ja --> E[Relevans for<br/>tech/telekom]
    E --> F[IOC-uttrekk<br/>+ lenkede IOC-filer]
    F --> G[Executive summary<br/>Claude eller regelbasert]
    G --> H[Prioritet<br/>kritisk/høy/middels/lav]
    H --> I[(docs/data)]
    I --> J[Dashboard<br/>GitHub Pages]
    I --> K[STIX 2.1 · CSV ·<br/>blokklister · Atom]
    H --> L[Webhook-varsel<br/>Slack/Teams]
```

1. **Innsamling.** GitHub Actions kjører hver tredje time. Feeder hentes med ETag og Last-Modified (betinget
   GET), og kilder uten RSS skrapes fra listesiden. Bare nye URL-er behandles, med sporingsparametere
   fjernet.
2. **Attribusjonsfilter.** Fullteksten sjekkes mot tre lag:
   - **Aktørkatalogen:** kanoniske navn og alle kjente aliaser, for eksempel at *Salt Typhoon* = *Earth
     Estries* = *GhostEmperor* = *OPERATOR PANDA* = *RedMike*.
   - **Navnekonvensjoner** som fanger nye aktørnavn automatisk: Microsoft *Typhoon/Blizzard*,
     CrowdStrike *PANDA/BEAR*, Unit 42 *Taurus/Ursa* og Google GTIG *CASTLE/RELIC*.
   - **Attribusjonsfraser** som «PRC state-sponsored», «China-nexus», «GRU», «Unit 74455» og «russisk statlig».

   Treff vektes (flere omtaler og treff i tittelen teller mer). Saker under terskelen forkastes, slik at
   artikler som bare nevner «APT28» i forbifarten, holdes ute.
3. **Relevans for teknologi og telekom.** Scoren (0–100) bygger på syv kategorier: telekom-kjerne (SS7, GTP,
   lovlig avlytting, kjernenett), nettverksutstyr og edge, sky og identitet, leverandørkjede og MSP,
   kritisk infrastruktur, aktiv utnyttelse og Norden/Europa. Aktører med kjent telekomfokus gir ekstra vekt.
4. **IOC-uttrekk.** Se [IOC-kvalitet](#ioc-kvalitet).
5. **Executive summary.**
   - Med `ANTHROPIC_API_KEY` skriver Claude et norsk sammendrag for ledelsen med nøkkelpunkter, en
     vurdering av relevans for en nordisk telekom- og teknologiaktør og anbefalte tiltak. Modellen
     bekrefter eller avkrefter også RU/CN-attribusjonen og markerer sannsynlige falske positive IOC-er.
   - Uten nøkkel lages et regelbasert norsk sammendrag fra metadata (aktører, kategorier, CVE-er og
     antall IOC-er), med standardtiltak.
6. **Prioritet.** Scoren settes sammen slik: 50 % relevans (blandet med modellens 1–5-vurdering når den
   finnes), 25 % attribusjonsstyrke og 15 % kildenivå. I tillegg gis tillegg for aktiv utnyttelse/zero-day og
   for ≥5 IOC-er med høy konfidens. Resultatet er **kritisk / høy / middels / lav**.

---

## To spor

| Spor | Hva tas med | Klassifisering |
|---|---|---|
| **Statlige aktører (RU/CN)** | Saker der en russisk eller kinesisk statlig eller statsnær aktør er navngitt eller tydelig attribuert, fra CTI-leverandører og myndigheter | Aktør, land, relevans for teknologi og telekom, IOC-er |
| **Norge** | Alle cyberangrep mot norske virksomheter, uansett aktør, fra norske medier, ransomware.live, NSM og internasjonale kilder som omtaler Norge | Aktørtype (statlig, kriminell, hacktivist, ukjent) med grunnlag, angrepsmetode, inngangsvektor, bransje, navngitte grupper og om det er en påstand fra aktøren selv |

En sak kan høre til begge sporene, for eksempel et prorussisk DDoS-angrep mot norske kraftselskaper.
Fanen **Statistikk** i dashboardet viser tall per uke: volum per spor, land, aktører, og for norske hendelser
aktørtype, metode, inngangsvektor og bransje. Den daglige briefen og den ukentlige rapporten leveres som samtaler i Claude.

## Kom i gang på GitHub

1. **Opprett et nytt repo** og push koden:
   ```bash
   git remote add origin git@github.com:<org>/trusselradar.git
   git push -u origin main
   ```
2. **Slå på GitHub Pages:** *Settings → Pages → Build and deployment → Source: **GitHub Actions***.
3. **Legg inn secrets** (valgfritt, men anbefalt) under *Settings → Secrets and variables → Actions*:

   | Navn | Type | Formål |
   |---|---|---|
   | `ANTHROPIC_API_KEY` | Secret | Executive summaries, attribusjonskontroll og IOC-gjennomgang med Claude |
   | `NOTIFY_WEBHOOK_URL` | Secret | Varsel for nye *kritisk/høy*-saker til en webhook som tar imot `{"text": …}` (f.eks. Slack incoming webhook eller en Teams/Power Automate-flyt) |
   | `TRUSSELRADAR_MODEL` | Variable | Overstyrer modellen (standard: `claude-sonnet-5-5`) |
   | `TRUSSELRADAR_SITE_URL` | Variable | Adressen til Pages-siden, slik at Atom-feeden lenker til dashboardet |

4. **Kjør første gang manuelt:** *Actions → Oppdater trusselradar → Run workflow*. Første kjøring tar
   inntil 40 artikler (`max_new_items_per_run`) og prioriterer de som ser mest relevante ut. Resten tas i
   de neste kjøringene.
5. Etter det oppdateres alt automatisk hver tredje time. Arbeidsflyten **Kildehelse** sjekker kildene hver uke.

> **Privat eller offentlig?** Alt innhold er åpne kilder (TLP:CLEAR), men et offentlig repo viser hva
> virksomheten følger med på. GitHub Pages fra private repoer krever en betalt plan, og tilgangsstyrt
> Pages krever GitHub Enterprise Cloud. Alternativet er å kjøre uten Pages og hente `docs/data/exports/`
> inn i interne verktøy.

## Kjøre lokalt

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=...          # valgfritt
python -m trusselradar run            # hent, analyser, eksporter
python -m http.server -d docs 8000    # åpne http://localhost:8000
```

### Kommandoer

| Kommando | Hva den gjør |
|---|---|
| `python -m trusselradar run` | Henter nye saker, analyserer, lagrer og eksporterer |
| `python -m trusselradar run --source talos --limit 5` | Bare én kilde, maks 5 artikler |
| `python -m trusselradar add-url <URL> [--force]` | Analyserer en enkeltartikkel manuelt (f.eks. en PDF-rapport fra en partner) |
| `python -m trusselradar validate-sources` | Sjekker at alle kilder svarer og viser nyeste dato |
| `python -m trusselradar digest --days 7 --out uke.md` | Markdown-sammendrag for ledergruppen |
| `python -m trusselradar remove <id>` | Fjerner en sak (f.eks. falsk positiv). Den blir ikke hentet inn igjen |
| `python -m trusselradar reset-excluded` | Vurderer forkastede artikler på nytt etter endringer i aktørkatalogen |
| `python -m trusselradar reset-excluded --source <id>` | Vurderer forkastede artikler fra én kilde på nytt (f.eks. etter rettet tekstuttrekk) |
| `python -m trusselradar rebuild` | Utleder hovedaktører og sammendrag på nytt for lagrede saker, og kjører kvalitetskontrollen |
| `python -m trusselradar requeue --all` | Henter og analyserer alle saker på nytt (f.eks. etter forbedret tekstuttrekk) |
| `python -m trusselradar export` | Bygger eksporter og dashboard-data på nytt |
| `python -m pytest` | Kjører testene (uten nettverk) |

---

## Utdata

Alt ligger under `docs/`, slik at GitHub Pages serverer det direkte.

| Fil | Innhold | Typisk bruk |
|---|---|---|
| `docs/index.html` | Dashboard med saker, IOC-er, kilder og metode | Analytikere, ledelse |
| `docs/data/items/<id>.json` | Én fil per sak: attribusjon, relevans, sammendrag, IOC-er med kontekst | API, videre analyse |
| `docs/data/index.json` | Kompakt indeks over alle saker | Dashboardet |
| `docs/data/exports/stix2-bundle.json` | STIX 2.1: report, indicator, intrusion-set, vulnerability, relationship | Import i **MISP**, **OpenCTI**, Sentinel TI, andre TIP-er |
| `docs/data/exports/iocs.csv` | Alle IOC-er med konfidens, aktør, kilde og dato | SIEM-oppslag, Excel |
| `docs/data/exports/{ipv4,ipv6,domain,url,sha256,…}.txt` | Blokklister med **bare høy konfidens** | Brannmur, DNS RPZ, EDR, proxy |
| `docs/data/exports/cve.txt` | CVE-er knyttet til RU/CN-aktører | Prioritering av patching |
| `docs/feed.xml` | Atom-feed med prioritet i tittelen | Outlook, Teams- eller Slack-RSS, Feedly |

Eksportene dekker de siste 180 dagene (`exports.window_days`).

---

## IOC-kvalitet

IOC-er fra åpne kilder er nyttige, men har mye støy. Trusselradar bruker flere lag for å redusere den:

- **Defangede verdier** (`evil[.]com`, `hxxps://`, `1.2.3[.]4`, `user[@]mail[.]ru`) blir gjort om til
  vanlig form og regnes alltid som **høy konfidens**, fordi forfatteren da har markert dem som indikatorer.
- **Verdier i en IOC-seksjon** (etter overskrifter som «Indicators of Compromise» eller «IOCs») og
  **verdier fra lenkede IOC-filer** (GitHub-repoer, CSV, TXT, JSON, STIX og PDF-rapporter) får også høy konfidens.
- **Verdier i brødteksten** får middels konfidens. De vises i dashboardet og CSV-en, men kommer ikke med i
  blokklistene.
- **Filtre:** Private, reserverte og dokumentasjonsadresser, versjonsnumre, filnavn som ligner domener
  (`update.zip`, `libc.so`, `System.Net`), commit-hasher i lenker, kildens eget domene og en
  [allowlist](config/settings.yaml) med legitime tjenester. Plattformer som ofte misbrukes (cloudfront.net,
  githubusercontent.com, t.me osv.) har bare *eksakt* allowlisting, slik at `xyz.cloudfront.net` beholdes.
- **LLM-gjennomgang (valgfri):** Modellen kan markere kandidater som tydelig er legitime (f.eks. et offer eller
  en referanse). Den kan bare **fjerne**, aldri legge til. Fjernede verdier vises i saken for etterprøving.

> **Før automatisk blokkering:** Kontroller alltid mot egen allowlist. Statlige aktører bruker ofte
> kompromitterte routere, VPS-er og delt infrastruktur (ORB-nettverk). En IP-adresse kan tilhøre en
> uskyldig kunde, også i ditt eget nett. Bruk IOC-ene først til **historiske søk** (90+ dager), og
> deretter til blokkering.

---

## Kvalitetssikring av attribusjon

Disse reglene gjelder for alle saker (se også [HENDELSESLOGG.md](HENDELSESLOGG.md)):

1. **Én definisjon av hovedaktør.** En aktør er hovedaktør bare hvis den står i tittelen, eller er nevnt
   minst to ganger og minst 20 % så ofte som den mest omtalte aktøren. Sammendrag, aktør-etiketter,
   STIX, Atom-feed, varsler, CSV og ukesammendrag bruker alle denne ene listen. Aktører som bare er nevnt
   i forbifarten, vises separat i detaljvisningen som «nevnt i forbifarten».
2. **Land følger hovedaktøren.** Har saken hovedaktører, er sakens land per definisjon deres land. Det er
   altså konstruksjonsmessig umulig å skrive «knyttet til Kina» om en russisk hovedaktør.
3. **Kvalitetsport før lagring.** Hver sak sjekkes før den lagres og publiseres. Nevner et regelbasert
   sammendrag en aktør eller et land som ikke stemmer med attribusjonen, blir sammendraget erstattet med en
   nøytral tekst, og saken merkes med «⚠ kontroller». Er en LLM-vurdering uenig med attribusjonen, merkes saken også.
4. **Sidemal-innhold fjernes.** Lenketette og daterte blokker inne i artikkelen («siste innlegg»,
   «relatert lesning») fjernes før analysen. I tillegg fjernes tekstlinjer som går igjen i flere artikler fra
   samme kilde (`boilerplate.py`). Det fanger maler uansett hvordan HTML-en er bygget. IOC-tabeller og
   IOC-linjer (hasher, IP-er, defangede verdier) beholdes alltid.
5. **Testene stopper publisering av feil.** `tests/test_consistency.py` har regresjonstester for kjente feil
   og en test som sjekker alle publiserte saker i `docs/data`. Arbeidsflyten «Tester» feiler hvis noe er inkonsistent.

## Tilpasning

| Ønske | Hvor |
|---|---|
| Strengere eller løsere filter | `state_score_threshold` i `config/settings.yaml` |
| Nye aktører eller aliaser | `config/actors.yaml` |
| Egne prioriteringer (f.eks. bestemte leverandører i nettet) | Legg til nøkkelord i `config/keywords.yaml`, f.eks. utstyrsleverandører eller egne produktnavn |
| Prioritetsgrenser | `priority_thresholds` i `config/settings.yaml` |
| Kadens | `cron` i `.github/workflows/update.yml` |
| Ny kilde | Se avsnitt 8 i [KILDER.md](KILDER.md) |
| Språk på sammendrag | `llm.language` i `config/settings.yaml` |

---

## Sikkerhet og opphavsrett

- **Ingen fulltekst lagres.** Bare metadata, et kort utdrag fra feeden (maks 280 tegn), egne
  sammendrag og IOC-er lagres. Det regelbaserte sammendraget bygges fra metadata og kopierer aldri
  setninger fra kilden. Les alltid primærkilden før beslutninger.
- **Upålitelig innhold.** Titler og tekst fra feedene behandles som upålitelige. Dashboardet bygger
  DOM-en kun med `textContent`, har en streng Content-Security-Policy og godtar bare `http(s)`-lenker.
- **Prompt injection.** En artikkel kan inneholde tekst som prøver å styre språkmodellen. Modellens
  makt er derfor begrenset: den kan skrive sammendrag, fjerne IOC-kandidater som er sendt til den, og
  (hvis `llm.allow_llm_exclusion: true`) skjule saker den vurderer som utenfor scope. Alle slike
  beslutninger logges i `docs/data/state.json` (`excluded_by_llm` med begrunnelse). Sett
  `allow_llm_exclusion: false` hvis dere vil at bare den deterministiske filtreringen skal avgjøre.
- **Høflig innhenting.** Det er ett sekunds pause mellom kall til samme vert, og en
  identifiserbar User-Agent. Svar fra 304, 429 og 5xx håndteres.

---

## Prosjektstruktur

```
trusselradar/
├── config/
│   ├── sources.yaml      # 27 kilder med nivå og begrunnelse
│   ├── actors.yaml       # aktørkatalog, aliaser, navnekonvensjoner, attribusjonsfraser
│   ├── keywords.yaml     # relevansmodell for teknologi og telekom
│   └── settings.yaml     # terskler, LLM, eksport, allowlister
├── trusselradar/
│   ├── fetch.py          # feeds, listesider, artikler, vedlegg (PDF/CSV/STIX)
│   ├── extract.py        # HTML → tekst, refanging, IOC-uttrekk og filtrering
│   ├── classify.py       # attribusjon, relevans, prioritet
│   ├── summarize.py      # Claude-sammendrag og regelbasert reserve
│   ├── pipeline.py       # orkestrering
│   ├── export.py         # index, CSV, blokklister, STIX 2.1, Atom, digest
│   ├── notify.py         # Slack/Teams-webhook
│   └── store.py          # filbasert lagring
├── docs/                 # GitHub Pages: dashboard + data
├── tests/                # pytest, syntetiske fixtures, ingen nettverk
├── KILDER.md             # kildeutvalg og begrunnelse
└── .github/workflows/    # oppdatering, tester, kildehelse
```

## Videre arbeid

- Koble på lukkede kilder (GSMA T-ISAC, NSM VDI, kommersiell TIP) i en **intern** instans.
- Berike IOC-er (passiv DNS, ASN, første og siste observasjon) før blokkering.
- Toveis MISP-integrasjon (push av events via API).
- Automatisk sjekk av IOC-er mot egne logger (Sentinel/Splunk-oppslag) med treff i dashboardet.

## Lisens

MIT. Innholdet som samles inn tilhører de respektive kildene.
