# Hendelseslogg – kvalitet

## 2026-12-14 – VAPOR PANDA-rapport fikk prioritet «lav» (tekstuttrekk ga bare sidemal)

**Hva skjedde:** CrowdStrikes rapport «New Details Emerge on VAPOR PANDA's Ongoing Global ARTEX Campaign»
(10.12) fikk relevans 0, ingen IOC-er og prioritet «lav», selv om rapporten beskriver to telekomoperatører
som ofre. Avviket ble funnet i ukesoppsummeringen, der primærkilden ble lest manuelt.

**Grunnårsak:** For CrowdStrike ga tekstuttrekket bare «siste innlegg»-listen, ikke selve artikkelen.
Alle ti CrowdStrike-artikler i `boilerplate.json` hadde nøyaktig de samme 56 linjene, og blant dem var
titlene på alle ti innleggene. Det tredje laget for fjerning av sidemal (linjer som går igjen i flere
artikler) fjernet derfor hele teksten. Attribusjonen hvilte da bare på tittelen (VAPOR PANDA nevnt én
gang, akkurat nok til terskelen). Relevans, IOC-er og tegn på utnyttelse ble beregnet fra tom tekst.
Ingenting varslet om at teksten manglet. Samme mønster finnes hos Microsoft (2 linjer per artikkel, bl.a.
Secret Blizzard-saken 11.12), NCSC UK og CCCS (3 linjer per artikkel). Andre CrowdStrike-artikler, for
eksempel om ARTEX og NemesIIS, ble forkastet med attribusjonsscore 0 av samme grunn.

**Tiltak:**
- Tekstuttrekket velger nå containeren som faktisk holder avsnittene når den har klart mer brødtekst enn
  `<article>`/`<main>` (sider der `<article>` bare brukes til kort med andre innlegg).
- Elementer med støyord i sammensatte klassenavn (`content-with-sidebar`, `post-share-wrapper`) fjernes
  ikke lenger når de holder mesteparten av sidens brødtekst.
- `articleBody` fra schema.org JSON-LD brukes som reserve når DOM-teksten er tom etter fjerning av sidemal.
- Vakt mot tynn tekst (`min_article_chars`, standard 600): saken merkes med `extraction.status = "thin"`,
  får en synlig kvalitetsadvarsel og minst prioritet «høy» (nivå 1) eller «middels», slik at den daglige
  briefen leser primærkilden. Kilden får `extraction_warning` i `sources.json`.
- Forkastede artikler med tynn tekst merkes `thin` i `state.json`. `reset-excluded --source <id>` vurderer
  forkastede artikler fra én kilde på nytt.
- Regresjonstester (`tests/test_extraction_health.py`).
- VAPOR PANDA- og Secret Blizzard-sakene er lagt i kø på nytt (`requeue`), og forkastede artikler fra
  CrowdStrike, Microsoft, NCSC UK og CCCS vurderes på nytt (`reset-excluded --source …`).

**Gjenstående risiko:** Tiltakene er testet mot syntetiske sider. Den faktiske HTML-en fra CrowdStrike er
ikke tilgjengelig fra utviklingsmiljøet. Rendres artikkelteksten bare i nettleseren (JavaScript), vil
uttrekket fortsatt være tynt. Da fanger vakten det opp, og kilden får en synlig advarsel i stedet for
stille feil. Kontroller `extraction_warning` i `sources.json` etter neste kjøring.

## 2026-12-11 – Feil aktør i sammendrag («Kina: Star Blizzard»)

**Hva skjedde:** Saken om Google GTIGs rapport om PLUME CASTLE (kinesisk aktør) fikk sammendraget
«… rapporterer aktivitet knyttet til Kina: Star Blizzard (Russland, FSB Senter 18)». Feilen ble oppdaget av
brukeren i dashboardet samme dag.

**Omfang:** 4 av 10 publiserte saker hadde feil eller misvisende aktør i sammendrag, aktør-etiketter eller feed:
- PLUME CASTLE (GTIG): russisk aktør oppgitt for kinesisk sak.
- Gorbag (ESET): RomCom oppgitt, men nevnt bare én gang.
- Cyber Brief 26-12 (CERT-EU): Salt Typhoon oppgitt, men nevnt bare én gang i en månedsoppsummering.
- OpenClaw-forskning (CrowdStrike): VAPOR PANDA og to CVE-er fra en annen artikkel. Artikkelen handler ikke
  om en statlig aktør og skulle ikke vært tatt med.

**Grunnårsaker:**
1. *Aktørvalg uten terskel.* Det regelbaserte sammendraget falt tilbake til «de første aktørene i listen»
   når ingen var nevnt minst to ganger. En aktør nevnt én gang i forbifarten (COLD RELIC) ble dermed oppgitt
   som aktøren bak.
2. *To separate aktørlister.* Aktører funnet via navnekonvensjon (PLUME CASTLE, 41 omtaler) lå i en egen
   liste som sammendraget bare brukte når katalogen ga null treff. Den mest omtalte aktøren ble derfor oversett.
3. *Land og aktør ble utledet hver for seg* uten noen kontroll av at de stemte overens.
4. *Forskjellige definisjoner av aktør* i sammendrag, dashboard, Atom-feed og varsler. Sammendragets
   feilvalg ble i tillegg kopiert til aktør-etikettene.
5. *Sidemal-innhold.* CrowdStrikes «siste innlegg»-liste ligger inne i artikkelelementet og ble lest som
   artikkeltekst. Det ga aktørnavn og CVE-er fra andre artikler.
6. *Manglende tester* for sammendragstekst og for konsistens mellom felt. Testene sjekket at det fantes en
   aktør, ikke at det var riktig aktør.

**Tiltak (gjennomført samme dag):**
- Én definisjon av hovedaktør (`select_primary_actors`) som alle konsumenter bruker.
- Sakens land utledes fra hovedaktørene, slik at de per konstruksjon er konsistente.
- Kvalitetsport (`quality.py`) før lagring. Feil sammendrag erstattes med nøytral tekst og saken merkes
  synlig i dashboardet.
- Sidemal-innhold fjernes i tre lag: lenketette blokker, daterte «siste innlegg»-blokker, og tekstlinjer som
  går igjen i flere artikler fra samme kilde. Det siste laget ble lagt til etter at de to første ikke fanget
  CrowdStrikes mal ved ny kjøring.
- `requeue` nullstiller nå også feed-cachen. Første forsøk på ny analyse hentet ikke sakene, fordi feeden
  svarte «uendret».
- Regresjonstester for alle fire tilfellene, og en test som kjører kvalitetsporten på alle publiserte data.
- Alle saker er hentet og analysert på nytt med rettet logikk (`requeue --all`).

**Gjenstående risiko:** Regelbasert attribusjon kan fortsatt ta feil når en kilde omtaler flere aktører
like mye. Den daglige briefen (Claude leser primærkilden) og eventuell LLM-vurdering med API-nøkkel er det
andre forsvarslaget. Uenighet mellom dem flagges.
