# AI Agent Sandbox · OpenCode-adapterin ja M3.5-ohjeen katselmus

**Päiväys 18.12.2026 · Commitit `de56c01` ja `9224857` (haara `feat/astra`) · APPROVE, kun yhdistetään tarkalleen `922485722f7edcc948ce07a775cc03525bc2e15e`**

Katselmoija on Claude Opus 5.5 (Claude Code), ja muutokset on tehnyt Astra (Codex). Katselmus kattaa vain nämä kaksi committia, joissa on 13 tiedostoa ja +210/−31 riviä. CRITICAL- tai HIGH-löydöksiä ei ole. Kaksi MEDIUM-korjausta ja yksi NIT eivät estä yhdistämistä.

Katselmuksessa ei ajettu OpenCodea, sillä kolmannen osapuolen asiakasohjelmia saa ajaa vain verkkokortittomassa VM:ssä. Kaikki ajot tehtiin isännällä Tier 1 -tasolla. OpenCode 2.6.4:n lähdekoodi luettiin tekstinä, eikä sitä suoritettu. Raakatulokset ovat tiedostossa `results.json`.

## 1. Mitä toistettiin

Kaikki ajot tehtiin puhtaasta `git archive 922485722f7e` -puusta, ettei työpuun myöhempi commitoimaton työ vaikuttanut tuloksiin.

| Tarkistus | Riippumaton havainto |
|---|---|
| Diff | 13 tiedostoa, +210/−31. `git diff --check` puhdas, ei merge-committeja, Stage 2:n jäädytettyihin polkuihin ei kosketa. |
| `make check` | 585 testiä, 10 ohitettua, 5,347 s. Toistoajo 5,328 s. |
| Vertailu masteriin `02bf138` | 583 testiä, 5,342 s ja 5,382 s. 5 sekunnin tavoite ylittyi jo ennen tätä haaraa. Haara lisää kaksi testiä. |
| Kohdennetut testit | `tests.test_harness_wrappers`, `tests.test_benchmark_runner` ja `tests.test_p1_live_runner`: 87 testiä, 1 ohitettu, 0,771 s. |
| Docker E2E | Sarjassa on 8 testiä. Katselmoija ei ajanut sarjaa. Astran mukaan tulos oli VM:ssä 8/8. |
| Unmocked smoke | `oc_launch_smoke.py`, 40 riviä: registry → `runner.resolve_harness` → Dockerfilen `ENV` → oikea `launcher.py` aliprosessina → tynkäbinääri. |
| Julkaisun tiiviste | Dockerfilen `df2551f1…bdd170` on sama kuin GitHubin julkaisema SHA-256 tiedostolle `opencode-linux-x64.tar.gz` (129 242 444 tavua). Tag `v2.6.4` on commit `a448ad5c1c124f63b3395a2099a9f19269282247`, julkaistu 2026-12-18 klo 11.30 UTC. |
| Lähdekoodin väitteet | `upstream_check.py`: 48/48 tarkistusta läpi tagin lähdekoodissa. |

Smoke-ajon tulos (avain on korvattu merkinnällä `[KEY]`; koko tuloste on tiedostossa `results.json`):

```text
launcher rc: 0
ARG --standalone | run | --model | sandbox/coder | --title | Sandbox task | Read /input/TASK.md and complete the task in /workspace.
OPENAI_BASE_URL=http://10.89.7.1:8080/v1            (loppukauttaviiva normalisoitu)
OPENCODE_CONFIG=/opt/sandbox/harnesses/opencode/opencode.json   (+ 7 OPENCODE_DISABLE_*-lippua)
non-sbx key rc: 2 invalid_api_key value echoed: False
provider baseURL: http://10.89.7.1:8080/v1          ({env:}-korvaus kuten 2.6.4:ssä)
```

Toisto:

```bash
T=$(mktemp -d) && git archive 922485722f7e | tar -x -C "$T"
mkdir -p "$T/reviews/9224857" && cp reviews/9224857/*.py "$T/reviews/9224857/"
(cd "$T" && make check && python3 -B reviews/9224857/oc_launch_smoke.py)
U=$(mktemp -d) && curl -sSL https://codeload.github.com/anomalyco/opencode/tar.gz/refs/tags/v2.6.4 | tar -xz -C "$U"
python3 -I reviews/9224857/upstream_check.py "$U/opencode-2.6.4"
```

## 2. OpenCode 2.6.4:n lähdekoodi vahvistaa konfiguraation

OpenCode 2.6.4 lukee konfiguraationsa asetuksella `onExcessProperty: "ignore"` (`packages/core/src/config.ts:32`). Väärin kirjoitettu avain putoaa siis pois hiljaa, eikä Tier 1 -testi pysty havaitsemaan sitä. Siksi jokainen `opencode.json`-tiedoston avain tarkistettiin tagin lähdekoodista. Polut ovat hakemiston `packages/` alla.

- **Avaimet:** Kaikki yhdeksän ylätason avainta ovat olemassa (`schema/src/config.ts:40–120`), samoin `compaction.auto/background`, `agents.<id>.disabled` sekä mallin `limit.context/output`.
- **Pluginit:** Kaikki seitsemän poistettavaa plugin-tunnistetta ovat olemassa.
- **Oikeussäännöt:** Säännöt ovat muotoa `{action, resource, effect}`, ja viimeinen täsmäävä sääntö voittaa (`core/src/permission/policy.ts:111`). Järjestys "ensin `deny *`, sitten sallitut" on siis oikea.
- **Tarjotut työkalut:** Kielletyt työkalut piilotetaan mallilta (`core/src/tool.ts:637`). Edit, write ja patch käyttävät kaikki `edit`-oikeutta. `patch` annetaan vain `gpt-`-malleille (`core/src/tool/model-policy.ts:22,32`). Malli saa siis täsmälleen read-, edit-, write- ja shell-työkalut, kuten README sanoo.
- **reasoning_effort:** Kun `capabilities.reasoning` puuttuu, OpenCode ei rakenna päättelyvariantteja eikä lähetä `reasoning_effort`-kenttää (`schema/src/config/provider.ts:60`). Tämä selittää Astran havainnon viidestä kutsusta.
- **Otsikointi:** Otsikot tuottaa agentti `title` (`core/src/session/context.ts:150`), joten `agents.title.disabled` on oikea kytkin. Lisäksi `--title` annetaan valmiina.
- **Työtilan konfiguraatio:** `OPENCODE_DISABLE_PROJECT_CONFIG` estää työtilan konfiguraation ja myös AGENTS.md:n lataamisen (`server/src/routes.ts:211,218`). Tässä OpenCode vastaa Piä (`--no-context-files`) ja Hermesiä (`--ignore-rules`).
- **Standalone-tila:** `--standalone` käynnistää yksityisen `serve --stdio --port 0` -lapsiprosessin 32-tavuisella satunnaissalasanalla (`cli/src/services/standalone.ts:20,37`).
- **Muotoilijat:** Sisäänrakennetut muotoilijat (ruff, uv) käynnistyvät vain, jos niiden binääri löytyy. Peruskuvassa on vain git ja pytest.
- **Rajat:** Konteksti 12 288 ja tulosraja 2 048 tokenia ovat samat kuin Pin kääreessä. Hermes vaatii vähintään 64K kontekstin.
- **Tehottomat liput:** OpenCode ei lue lippuja `OPENCODE_TELEMETRY_DISABLED`, `OPENCODE_AUTO_UPDATE_DISABLED` eikä `DO_NOT_TRACK`. Ne tulevat registryn yleisestä mallista. Ne ovat harmittomia, koska varsinaiset poiskytkennät ovat muissa lipuissa ja konfiguraatiossa.

## 3. Turvallisuusinvariantit

- **I1:** Avain kulkee konttiin vain ympäristömuuttujana, ja sen täytyy olla `sk-sbx`-muotoa. Launcher hylkää muut avaimet ennen `execve`-kutsua tulostamatta niitä (smoke: rc 2, `invalid_api_key`).
- **I3, I8:** Attestointi, Export Gate ja konttirajat ovat ennallaan: 512 MiB, 128 prosessia, 2 CPU:ta, read-only, noexec `/tmp` ja sisäinen verkko.
- **I5:** Yhdyskäytävän sallittujen kenttien lista on ennallaan, ja palveluntarjoajan puolen työkalut hylätään edelleen.
- **I10:** `runtime_verified=False` säilyy. README erottaa pilotin ja Qwen4-ajon toisistaan.
- **Suhteellisuussuodatin (AGENTS.md §4 #4):** OpenCoden konfiguraatiosta ei ole polkua mihinkään kohdista (a)–(e). Vaikka konfiguraatio pettäisi, yhdyskäytävä ja verkkorajaus pitävät.

## 4. Löydökset

| ID | Vakavuus | Kohde | Ongelma | Korjaus |
|---|---|---|---|---|
| OC-01 | MEDIUM | Astran raportti ja `9224857`:n commit-viesti | Skriptatun S1-pilotin luvuille ei löytynyt raakadataa: 5/5 kutsua, 274/512 MiB, 44/128 tehtävää, 1 868 kehystä, 0 pudonnutta, READY_FOR_REVIEW. Haku kattoi `docs/results`-hakemiston, kaikkien työpuiden `out/`-hakemistot, isännän `oc-s1-*`-tiedostot ja Incus-instanssit. Ajon VM on poistettu. Myöskään sitä, miten viisi ennalta määrättyä vastausta tuotettiin, ei ole tallennettu. | Merkitse luvut muotoon "havaittu, tallenteita ei säilytetty". Tuo Qwen4 S1 -pilotissa tallenteet VM:stä ennen sen pysäyttämistä ja commitoi ne tarkistussummineen: scorecard, kutsut ja `_request_meta`, `usage_check` sekä seccheck-yhteenveto. |
| OC-02 | MEDIUM | `docs/testing.md:50,52` (`de56c01`) | Ohje käskee Qwenia käyttämään `tools/m2_d1_spike.py`:n apufunktioita. Niistä `_provider()` (rivi 371) kutsuu `/props?model=qwen4`, joka lataa kylmän mallin ja häätää `swift-qwen4-df2`:n. Kylmän mallin laskurit puuttuvat ja nollautuvat latauksessa, joten ensimmäistä tapausta ei voi täsmäyttää. | Lisää ohjeeseen: "Tarkista ennen muita kutsuja, että `/health` raportoi `qwen4`:n tilaksi `resident`, ja keskeytä muuten. Lue `/props` vasta tämän jälkeen." Lisää testi, joka varmistaa, ettei `/props`-kutsua tehdä kylmälle mallille. |
| OC-03 | NIT | `tests/test_harness_wrappers.py:229`, `images/harnesses/README.md:104` | Testi tarkistaa vain tiedoston sisällön. Kirjoitusvirhe, esimerkiksi `permission` monikon sijaan, menisi läpi, vaikka kaikki kieltävä sääntö katoaisi. | Kirjaa S1-pilotissa ensimmäisen kutsun `tools=4` (`_request_meta`). |

## 5. Omistajan päätös: Goose

Katselmuksen aikana samaan työpuuhun tuli commitoimaton Goose-adapteri. Klo 20.54 (EET) tilanne oli tämä:
- uusi `images/harnesses/goose/` (Dockerfile, `run.sh`, `task.json`)
- `"goose"` jaetuissa tiedostoissa `launcher.py`, `registry.py` ja `tools/m2_d1_spike.py` sekä kahdessa testitiedostossa

Gooselle ei ole riviä ROADMAPin §5.6-taulukossa. `docs/harness-benchmark.md:22` mainitsee sen vain mahdollisena asiakkaana. Jaettuja adapteripolkuja muokkaa yksi kerrallaan, ja myös M3.4 tarvitsee niitä. AGENTS.md §4 #7:n mukaan laajennus vaatii Tatun päätöksen. Näitä muutoksia ei katselmoitu.

Yhdistä tarkistettu SHA, älä haaran kärkeä:

```bash
git merge --no-ff -m "[M3.3] Merge pinned OpenCode adapter and M3.5 calibration brief" 922485722f7edcc948ce07a775cc03525bc2e15e
```

## 6. Jäljelle jäävät riskit

- **Qwen4-käytös mittaamatta:** Skriptattu pilotti ei näytä, miten OpenCode käyttäytyy oikean mallin kanssa. Seurattavia ovat uusintayritykset kieltäytymisen jälkeen ja kutsumäärä suhteessa relayn 32 kutsun rajaan (`tools/m2_d1_spike.py:489`). Hermes rajaa itsensä `--max-turns 24`:llä. OpenCode 2.6.4:ssä vastaava asetus on `agents.<id>.steps`, jos sitä tarvitaan.
- **Tuore julkaisu:** Versio 2.6.4 julkaistiin samana päivänä. Lukittu versio ja tarkistettu tiiviste pitävät ajon toistettavana.
- **Ei tarkistettu:** Käynnissä olevan `agent-sandbox-lab`-VM:n sisältöä ei tarkistettu. Astran tallenteet voivat olla siellä.

## 7. Mitä ei ajettu

- `make test-docker`
- OpenCode-binääri
- Qwen4 S1 ja S1–S4
- Goose-muutosten katselmus

## 8. Viesti Astralle

> Clauden katselmus: APPROVE commitille `9224857`, ei estäviä löydöksiä. OpenCode 2.6.4:n lähdekoodi vahvistaa konfiguraatiosi avaimet, oikeussäännöt ja tarjotut työkalut (read, edit, write, shell), 48/48 tarkistusta. Korjattavaa: (1) S1-pilotin tallenteet pitää tuoda VM:stä ennen sen pysäyttämistä ja commitoida tarkistussummineen. Tämän kokeen luvuille ei löytynyt raakadataa. Kirjaa myös `tools=4`. (2) Lisää M3.5-ohjeeseen: tarkista `/health` = `resident` ennen `/props`-kutsua, koska `/props` lataa kylmän mallin. Jos Qwen on jo aloittanut, välitä tämä Qwenille. (3) Goose odottaa Tatun päätöstä, koska se ei ole §5.6:n listalla. Katselmus on tiedostossa `reviews/9224857/README.md`.
