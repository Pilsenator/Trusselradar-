# Kilder – utvalg og begrunnelse

Dette dokumentet forklarer hvilke kilder Trusselradar overvåker, hvorfor de er valgt, hva de er
gode og mindre gode på, og hvilke kilder som bevisst er utelatt. Den maskinlesbare listen ligger i
[`config/sources.yaml`](config/sources.yaml). Kortversjonen av begrunnelsene vises også i
dashboardet under fanen **Kilder**.

> Feed-adressene ble kontrollert i desember 2026. Leverandører flytter blogger jevnlig. Arbeidsflyten
> **Kildehelse** kjører `validate-sources` hver uke og feiler hvis en kilde slutter å svare.

---

## 1. Utvalgskriterier

Formålet er et operativt trusselbilde for en **stor teknologi- og telekomvirksomhet** med vekt på
**russiske og kinesiske statlige og statsnære aktører**. Hver kilde er vurdert etter fem kriterier:

| # | Kriterium | Hvorfor det er viktig |
|---|---|---|
| 1 | **Primær innsikt** – kilden ser hendelsene selv (hendelseshåndtering, telemetri, nettverkssynlighet, etterretning) | Sekundærkilder gjentar, forenkler og forsinker. Vi vil ha førstehånds observasjoner og IOC-er. |
| 2 | **Dokumentert treffsikkerhet i attribusjon** av RU/CN-aktører over tid | Feil attribusjon gir feil prioritering. Kildene som er valgt, har en historikk som er bekreftet av andre uavhengige kilder eller myndigheter. |
| 3 | **Relevans for telekom og teknologi** – nettverksutstyr, edge-enheter, kjernenett, sky og identitet, leverandørkjede | Det er her de alvorligste kampanjene mot sektoren har skjedd (Salt Typhoon, Volt Typhoon, UNC3886, Sandworm). |
| 4 | **Teknisk etterprøvbarhet** – publiserer IOC-er, TTP-er og deteksjonslogikk | Uten indikatorer og teknikker kan funnene ikke brukes operativt. |
| 5 | **Regelmessig og maskinlesbar publisering** (RSS/Atom eller stabil listeside) | Nødvendig for automatisk, løpende oppdatering. |

Kildene er delt i tre **nivåer**, som påvirker prioritetsscoren (nivå 1 gir 100 poeng i
kildekomponenten, nivå 2 gir 70 og nivå 3 gir 40):

- **Nivå 1** – offisielle myndighetskilder med formell attribusjon, og leverandører med unik og bred
  synlighet (stor installert base i telekom og teknologi, egne hendelser eller backbone-trafikk).
- **Nivå 2** – sterke primærkilder med smalere synlighet, mer markedsinnhold i feeden eller kjente
  perspektivbegrensninger.
- **Nivå 3** – fagjournalistikk. Brukes til **tidlig varsling** om attribusjoner, sanksjoner og tiltaler før
  primærrapporten er tilgjengelig eller sporbar. IOC-uttrekk er slått av.

### Et viktig prinsipp: myndigheter og leverandører utfyller hverandre

Myndighetene (CISA/NSA/FBI, NCSC, ASD, CCCS, ANSSI) gir **formell attribusjon**, ofte til navngitte
etater eller enheter (GRU 26165/74455, FSB senter 16, MSS-tilknyttede selskaper). Men de publiserer
sjeldnere og senere. Leverandørene oppdager oftere aktiviteten **først**, men attribuerer med egne
aktørnavn og varierende sikkerhetsgrad. Trusselradar samler begge typer og kobler leverandørnavnene
sammen via aliaskatalogen i [`config/actors.yaml`](config/actors.yaml).

---

## 2. Myndighetskilder (nivå 1)

### CISA – Cybersecurity Advisories (USA)
- **Hvorfor:** Den mest autoritative enkeltkilden for statlig attribusjon. Advisories skrives ofte
  sammen med NSA, FBI og Five Eyes-partnere, og i økende grad også europeiske partnere. Eksempler er de
  felles varslene om Volt Typhoon (2024) og den globale Salt Typhoon-kampanjen mot telekom (2025).
- **Styrker:** Formell attribusjon, detaljerte TTP-er mappet til MITRE ATT&CK, IOC-er i HTML, CSV og STIX,
  og konkrete mitigeringer. Svært høy relevans for telekom.
- **Begrensninger:** Lavt volum og ofte publisert lenge etter aktiviteten. Endret i 2025 hvordan
  rutineoppdateringer deles (via e-post og sosiale medier). Selve advisoryene publiseres fortsatt på
  nettstedet, og Trusselradar har derfor reserveskraping av listesiden. Feeden blokkerer enkelte
  automatiske klienter.
- **Uttrekk:** Advisory-sidene og lenkede STIX-, CSV- og PDF-filer.

### NCSC UK
- **Hvorfor:** Britisk offentlig attribusjon av GRU-, SVR-, FSB- og MSS-operasjoner. Publiserer
  malware-analyser (MAR) med IOC-er. Har lang erfaring med telekomsikkerhet gjennom
  Telecommunications Security Act og tilsyn med høyrisikoleverandører.
- **Styrker:** Formell attribusjon, ofte koordinert med sanksjoner. Malware-rapportene er tekniske og
  har god kvalitet.
- **Begrensninger:** Feeden blander nyheter, veiledning og rapporter. Filteret slipper bare gjennom
  saker om RU/CN-aktører.

### CERT-FR / ANSSI (Frankrike)
- **Hvorfor:** Grundige CTI-rapporter om bl.a. APT28, APT31, Sandworm og kinesiske aktører mot
  europeiske mål. Gir et europeisk perspektiv som er uavhengig av amerikanske leverandører.
- **Styrker:** Rapportene har IOC-vedlegg og beskriver ofte angrep mot nettverksutstyr og edge.
- **Begrensninger:** Lavt volum. Domenet er flyttet til `cert.cyber.gouv.fr`, og adressen er oppdatert.

### CERT-EU
- **Hvorfor:** Trusselbilde for EU-institusjonene, med analyser av statlige aktører som rammer Europa.
- **Styrker:** Europeisk kontekst og nyttige månedlige oppsummeringer.
- **Begrensninger:** Mer strategisk enn teknisk, og få IOC-er.

### Canadian Centre for Cyber Security (CCCS)
- **Hvorfor:** Five Eyes-partner og medforfatter på mange felles advisories om kinesiske og russiske aktører.
- **Begrensninger:** Feeden har mye patch-informasjon fra leverandører. Det er støy, som
  attribusjonsfilteret fjerner.

### ASD's ACSC (Australia)
- **Hvorfor:** Har ledet viktige felles advisories om kinesiske aktører (bl.a. APT40, 2024). Gir
  et Indo-Stillehavsperspektiv på MSS-aktørenes arbeidsmåte.
- **Begrensninger:** Nettstedet blokkerer enkelte automatiske klienter. Advisoryene publiseres som regel
  også av CISA, så dekningen er sikret selv om feeden feiler.

### NSM – Nasjonal sikkerhetsmyndighet (Norge)
- **Hvorfor:** Nasjonal kontekst for norske virksomheter: det nasjonale cyberrisikonivået,
  varsler og offentlige attribusjonsuttalelser. NSM hevet cyberrisikonivået til HØYT i oktober 2026.
- **Begrensninger:** Lavt volum, og aktører navngis sjelden. Attribusjonsfilteret har derfor norske
  fraser («russisk statlig», «kinesisk etterretning») i tillegg til aktørnavn.
- **Komplement:** Telekomoperatører bør også ha kanaler som ikke er offentlige: **NSMs varslingssystem
  for digital infrastruktur (VDI)**, NorCERT-samarbeid og **GSMA T-ISAC**. Disse kan ikke hentes via
  åpne feeder (se avsnitt 6).

---

## 3. Leverandører – nivå 1

### Google Threat Intelligence Group (GTIG/Mandiant)
- **Hvorfor:** Kombinerer Mandiants hendelseshåndtering med Googles egne systemer og VirusTotal.
  Ledende på kinesisk spionasje rettet mot **nettverksutstyr og edge-enheter** (UNC3886 på
  Juniper-routere og VMware ESXi, UNC5221 på Ivanti) og på **APT44/Sandworm**, som har angrepet telekom i
  Ukraina.
- **Styrker:** Funnene kommer ofte fra faktiske innbrudd, er detaljerte og har IOC-er og YARA-regler.
- **Navnesystem:** GTIG gikk i 2026 over til tostavede navn der det andre ordet angir opphav:
  **CASTLE = Kina, RELIC = Russland** (ION = Iran, NEPTUNE = Nord-Korea, COMET = kriminell). For eksempel
  er APT28 = LAKE RELIC, APT44 = SANDWORM RELIC og APT41 = SPIRE CASTLE. Trusselradar fanger dette
  automatisk, også for nye navn som PLUME CASTLE.
- **Begrensninger:** Bruker fortsatt midlertidige klyngenavn (UNCxxxx) som ikke sier hvilket land
  aktøren tilhører. Filteret bruker derfor også fraser som «China-nexus», som GTIG bruker konsekvent. Bloggen på `cloud.google.com` har feeden sin på `cloudblog.withgoogle.com`.

### Google Threat Analysis Group (TAG)
- **Hvorfor:** Statsstøttet phishing og zero-day-utnyttelse sett fra Gmail, Chrome og Android, med
  god dekning av russiske phishingaktører (COLDRIVER, APT28).
- **Begrensninger:** Deaktivert. TAG er integrert i GTIG og publiserer nå via GTIG-bloggen, som dekkes
  over. Den gamle TAG-siden viser til Googles generelle sikkerhetsblogg (`blog.google/security/rss/`),
  som i desember 2026 ikke hadde innlegg fra TAG.

### Microsoft Threat Intelligence
- **Hvorfor:** Unik innsikt fra **identitet, e-post og sky** (Entra ID, Microsoft 365, Azure) og
  Windows-telemetri. Den viktigste kilden for Midnight Blizzard (APT29/SVR), Forest Blizzard (APT28)
  og Typhoon-familien. Microsoft var også selv mål for Midnight Blizzard (2024), noe som er svært
  relevant for teknologiselskaper.
- **Styrker:** Navnekonvensjonen er konsekvent (**Blizzard = Russland, Typhoon = Kina**), så
  Trusselradar fanger også nye aktørnavn automatisk.
- **Begrensninger:** Perspektivet er preget av Microsofts egne produkter.

### Cisco Talos
- **Hvorfor:** Cisco-utstyr dominerer i operatørnett. Talos har publisert primæranalyser av **Salt
  Typhoon** i telekomnett og av **Static Tundra** (FSB), som utnytter eldre Cisco-sårbarheter i stor
  skala. Talos har også koblet egne funn til Volt Typhoons Silent Train-infrastruktur (2026).
- **Styrker:** Direkte relevant for nettverksdrift, med IOC-er i et eget GitHub-repo. Snort- og
  ClamAV-signaturer følger ofte med.
- **Begrensninger:** Bloggen har også mye kriminalitetsinnhold, som filteret fjerner.

### Palo Alto Networks Unit 42
- **Hvorfor:** Bred telemetri fra brannmurer og XDR. Har god dekning av kinesiske aktører mot
  telekom og myndigheter i Asia (Alloy Taurus, Stately Taurus) og russiske aktører (Fighting Ursa).
- **Styrker:** Navnekonvensjonen er konsekvent (**Taurus = Kina, Ursa = Russland**). IOC-er publiseres på GitHub.

### ESET Research
- **Hvorfor:** Den sterkeste leverandøren på **russiske aktører i Ukraina og Europa** (Sandworm,
  Gamaredon, Turla) og har lang erfaring med destruktiv malware mot kritisk infrastruktur.
- **Styrker:** Svært grundige analyser, og IOC-er legges systematisk i repoet `eset/malware-ioc` på GitHub.
- **Begrensninger:** WeLiveSecurity-feeden har også forbrukerinnhold, som filteret fjerner.

### Lumen Black Lotus Labs
- **Hvorfor:** Den eneste kilden i utvalget som er en **Tier-1 backbone-operatør** og ser
  trafikkmønstre over hele kjeder av kompromitterte enheter. Har avdekket KV-botnet og Silent Train
  (Volt Typhoon) og Raptor Train (Flax Typhoon). Silent Train-analysen (oktober 2026) beskriver hvordan
  Volt Typhoon roterer relékjeder av SOHO-, IoT- og bedriftsenheter for å skjule zero-day-angrep mot
  styringsplattformer.
- **Relevans:** Svært høy. Dette er en operatørs perspektiv på trusler mot operatører.
- **Begrensninger:** Har ingen RSS. Bloggen ligger blant Lumens markedsinnhold, så listesiden skrapes og
  attribusjonsfilteret sorterer.

### CrowdStrike
- **Hvorfor:** Sentral aktørsporing med konsekvent navnekonvensjon (**PANDA = Kina, BEAR =
  Russland**). Har beskrevet telekomspesialister som **Liminal Panda** (SS7/GTP) og Operator Panda
  (overlapper med Salt Typhoon).
- **Begrensninger:** Mye markedsinnhold, og de dypeste rapportene er forbeholdt kunder.
  Datoformatet i feeden er ikke standard (håndteres i koden).

---

## 4. Leverandører – nivå 2

| Kilde | Hvorfor den er med | Begrensning |
|---|---|---|
| **Recorded Future Insikt Group** | Infrastrukturkartlegging i stor skala. Har dokumentert RedMike (Salt Typhoon) mot Cisco-enheter hos operatører og universiteter. Sterk på BlueDelta (APT28). | Feeden er dominert av produkt- og markedsinnhold. Bruker egne aktørnavn (Red*/Blue*) som er lagt inn i katalogen. |
| **SentinelLabs** | Dype analyser av kinesiske APT-er og kontraktørøkosystemet (i-Soon, ShadowPad, PurpleHaze), inkludert forsøk på å angripe sikkerhetsleverandører. | Lavere volum. Noe konferanseinnhold. |
| **Check Point Research** | Grundige analyser med IOC-er, bl.a. Camaro Dragons router-implantat. | Bred portefølje, så mye faller utenfor scope. |
| **Kaspersky Securelist (GReAT)** | Teknisk svært sterk på kinesiske og andre asiatiske APT-er, ofte med unik synlighet i Asia, Midtøsten og Russland. | **Perspektivbegrensning:** Kaspersky er underlagt russisk jurisdiksjon og ble forbudt i USA i 2024. Selskapet omtaler i praksis ikke russiske statsaktører, og publiserer også rapporter om vestlige operasjoner mot Russland. Kilden brukes derfor **primært for kinesiske aktører** og bør krysssjekkes. |
| **Symantec/Carbon Black Threat Hunter Team** | Lang historikk med kinesisk spionasje mot **telekomoperatører** i Asia og Europa. | Har ingen RSS, så listesiden skrapes. |
| **Volexity** | Lavt volum og svært høy kvalitet. Oppdaget Ivanti-zero-days (UNC5221), StormBamboos DNS-forgiftning via en ISP og APT28s «Nearest Neighbor»-angrep. IOC-er legges på GitHub. | Sjeldne publiseringer. |
| **Proofpoint Threat Insight** | E-postsynlighet i stor skala og sporing av statlige phishingkampanjer (TA422 = APT28, TA416 = Mustang Panda). | Mest relevant for initial tilgang via e-post. |
| **Sekoia TDR** | Europeisk CTI-leverandør med god dekning av ORB-nettverk og kompromitterte routere brukt av kinesiske aktører, og av russiske kampanjer mot Europa. | Feeden har også markedsinnhold. |
| **Trend Micro Research** | Sporer Earth Estries (overlapper med Salt Typhoon) og andre kinesiske aktører mot telekom. | Har ingen stabil RSS, så listesiden skrapes. Navnekonvensjonen «Earth X» brukes også for ikke-kinesiske aktører og brukes derfor ikke automatisk. |
| **FortiGuard Labs** | FortiGate-enheter er hyppige mål (UNC3886, Volt Typhoon). Gir leverandørens eget perspektiv på utnyttelse og mitigering. | Leverandøren har egeninteresse i hvordan saken fremstilles. |
| **Elastic Security Labs** | Tekniske malwareanalyser med ferdige deteksjonsregler (EQL/YARA). | Smalere aktørfokus. |

---

## 5. Sekundærkilder (nivå 3)

### The Record (Recorded Future News)
- **Hvorfor:** Fagjournalistikk med god dekning av offentlige attribusjoner, sanksjoner, tiltaler og
  politiske reaksjoner, ofte før primærrapporten kan spores. Gir tidlig varsling.
- **Begrensninger:** Er ikke en primærkilde, og eies av Recorded Future (men er redaksjonelt uavhengig).
  IOC-uttrekk er slått av, og nivå 3 gir lav kildevekt i prioriteringen.

---

## 5b. Norge-sporet: cyberangrep mot norske virksomheter

Fra desember 2026 har Trusselradar et eget spor for **alle** cyberangrep mot norske virksomheter, uansett om
aktøren er statlig, kriminell eller hacktivist. Her er behovet bredde og hastighet. Mange hendelser rammer mindre
virksomheter og kommuner og omtales bare i norske medier. Kildene er derfor av en annen type enn i
CTI-sporet.

| Kilde | Hvorfor | Begrensning |
|---|---|---|
| **Norske nyheter via Bing News-søk** (dataangrep, løsepengevirus, hackerangrep, cyberangrep, datainnbrudd, DDoS-angrep, «Norway cyberattack») | Samler NRK, VG, Dagbladet, E24, Nettavisen og lokalaviser i én strøm, med lenke direkte til mediehuset. Fanger hendelser som aldri når internasjonale CTI-kilder. | Søkemotorens utvalg og rekkefølge er ikke transparent. Lokalaviser ligger ofte bak betalingsmur, så bare tittel og ingress er tilgjengelig. |
| **Digi.no** | Norges største IT-fagmedium. Gir ofte tekniske detaljer om angrepsvektor og omfang. | Delvis betalingsmur. Feeden har også mye annet IT-stoff, som filteret luker bort. |
| **Teknisk Ukeblad** | Dekker industri, energi og kritisk infrastruktur. | Lavt volum på sikkerhet. |
| **ransomware.live – norske ofre** | Overvåker løsepengegruppenes egne lekkasjesider og gir offernavn, gruppe, bransje og påstått datamengde. Gir ofte varsel før saken er kjent i media. | **Påstander, ikke bekreftede hendelser.** Grupper overdriver, gjenbruker gamle data eller lister feil virksomhet. Merkes alltid som påstand og trekkes ned i prioritet. |
| **NSM** og internasjonale kilder (fra CTI-sporet) | Tas med i Norge-sporet når en setning knytter et angrep til Norge eller en norsk virksomhet. | Internasjonale rapporter nevner ofte Norge i en liste over land. Kravet om at angrep og norsk tilknytning står i samme setning reduserer, men fjerner ikke, slik støy. |

**Klassifisering:** Hver norsk hendelse får aktørtype (statlig, kriminell, hacktivist eller ukjent), med det
konkrete grunnlaget fra teksten. Den får også angrepsmetode, inngangsvektor, rammet bransje og eventuelle
navngitte grupper. Klassifiseringen er regelbasert og konservativ: står det ikke noe om inngangsvektor, blir den
oppgitt som «ikke oppgitt», ikke gjettet. Den daglige briefen, der Claude leser primærkilden, gir den kvalitative
vurderingen.

## 6. Kilder som er vurdert, men ikke tatt med

| Kilde/kategori | Hvorfor den ikke er med |
|---|---|
| **Aggregatorer** (The Hacker News, BleepingComputer, SecurityWeek, Dark Reading) | Gjengir primærkildene, ofte med forsinkelse og forenkling, og gir mange duplikater. Ett nyhetsbyrå (The Record) er nok til tidlig varsling. Kan legges til i `sources.yaml` med `tier: 3` og `extract_iocs: false`. |
| **Crowdsourcede IOC-plattformer** (AlienVault OTX-pulser, offentlige MISP-feeder) | Svært varierende kvalitet, lite kontekst og uklar attribusjon. Bedre å ta dem direkte inn i SIEM/TIP med egne kvalitetsregler. |
| **abuse.ch, URLhaus, ThreatFox** | Utmerket for kriminell infrastruktur, men har lite statlig aktivitet. |
| **Sosiale medier** (X, Mastodon, Telegram) | Høyt støynivå, uverifiserte påstander og høy risiko for desinformasjon. |
| **Kinesiske leverandører** (Qi An Xin, 360, Antiy) | Rapporterer i hovedsak om vestlige, indiske og taiwanske aktører. Attribusjonen er politisk styrt, og rapportene gir lite innsikt i kinesiske aktører. Kan være nyttig for å forstå kinesiske narrativer, men hører ikke hjemme i en IOC-strøm. |
| **Russiske leverandører utenom Kaspersky** (bl.a. Positive Technologies, BI.ZONE) | Rapporterer ikke om russiske statsaktører. Positive Technologies er sanksjonert av USA. |
| **Kommersielle TIP-er** (Mandiant Advantage, Recorded Future, CrowdStrike Falcon Intelligence) | Bedre dekning og strukturert attribusjon, men lisensbelagte og ikke åpne. Kan kobles på via API som en senere utvidelse. |
| **Bransjedelingsfora** (GSMA T-ISAC, NSM VDI, FIRST, EU-ISAC-er) | **Sterkt anbefalt for en telekomvirksomhet**, men innholdet er TLP:AMBER/RED og kan ikke legges i et åpent GitHub-repo. Bør kjøres i en intern instans av Trusselradar eller i TIP-en. |

---

## 7. Kjente skjevheter i utvalget

1. **Vestlig perspektiv.** Nesten alle kildene er amerikanske eller europeiske. Det speiler hvor
   synligheten og den formelle attribusjonen finnes, men betyr at for eksempel kinesiske operasjoner
   i Afrika og Latin-Amerika er underrapportert.
2. **Leverandørenes egeninteresse.** Leverandører publiserer gjerne der deres egne produkter
   oppdager noe. Fortinet, Cisco og Palo Alto skriver om sårbarheter i egne produkter med et annet
   perspektiv enn uavhengige forskere. Trusselradar viser derfor alltid kilden og nivået.
3. **Russisk jurisdiksjon.** Securelist er med for teknisk kvalitet på kinesiske aktører, men har
   en dokumentert blindsone for russiske statsaktører.
4. **Publiseringsforsinkelse.** Myndighetskilder kommer ofte uker eller måneder etter aktiviteten.
   IOC-er fra slike rapporter kan allerede være utdaterte, og bør brukes til historiske søk og ikke
   bare til blokkering.
5. **Aliasforvirring.** Leverandørenes aktørklynger er sjelden 1:1. Aliaskatalogen er en praktisk
   tilnærming og ikke en fasit. Detaljvisningen viser derfor hvilke navn som faktisk traff.

---

## 8. Vedlikehold

- **Legg til en kilde:** Lag en ny oppføring i `config/sources.yaml`. Kjør
  `python -m trusselradar validate-sources` og så `python -m trusselradar run --source <id> --limit 5`.
- **Kilde uten RSS:** Bruk `html:` (listeside) og `link_pattern:` (regex som matcher stien til artiklene).
- **Ny aktør eller nytt alias:** Legg det til i `config/actors.yaml`. Testen `test_no_alias_belongs_to_two_countries`
  stopper aliaser som er knyttet til to land.
- **Revisjon:** Gå gjennom kildelisten hvert halvår. Se særlig etter kilder som har sluttet å gi treff
  (vises i dashboardets Kilder-fane), og etter nye primærkilder.
