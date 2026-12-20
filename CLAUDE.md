# Projekt: WinEgressCheck (Lokal Firewall & Egress Tester)

## Formål & sikkerhedsgrænse
- Lokal Windows CLI-tester til defensiv validering af egne/tilladte endpoints og firewall-baselines.
- HÅRD GRÆNSE: Ingen scanning, probing eller angreb mod tredjepart, offentlige IP'er uden eksplicit allowlist eller automatisk ændring af Windows Firewall i MVP.

## Stack & struktur
- Python 3.12+ (CLI-first), `pytest`, `pydantic`, `pyyaml` (valgfri: `rich`).
- Layout: `src/winegresscheck/{cli.py,policy.py,probes.py,dns_check.py,fw_snapshot.py,report.py}`, `tests/`, `policy.example.yaml`.

## Kommandoer
- Tests: `pytest -q`
- Lint/type: `ruff check . && mypy src`
- Kør: `python -m winegresscheck --config policy.yaml`

## Budget- & token-protokol (SKAL følges)
- Svar kort og telegrafisk på dansk. Ingen indledning, ingen ros, ingen gentagelse af prompten.
- Vis kun kode/diffs for filer, der faktisk oprettes eller ændres.
- Læs kun målrettede filer/linjer; dump aldrig hele logs, store filer eller rå stacktraces.
- Arbejd i ét MVP-trin ad gangen; rør ikke filer uden for scope.
- Foretræk stdlib og eksisterende pakker; undgå nye dependencies medmindre påkrævet.
- Ved tvivl om krav eller filsti: stil maks. 2 korte spørgsmål og stop.

## Selv-opsætning & kvote-hygiejne (vejled brugeren)
- Ved start af ny opgave: foreslå kort `/clear` (ved sporskifte), `/model` til lettere model ved rutine, og lav `/effort` til simple edits.
- Advar hvis kontekst/opgave bliver for bred, og bed brugeren køre tunge netværks-/shell-tjek manuelt med `!` og kun lime fejllinjer ind.
- Ved opstart af ny session: opret/bekræft `.claudeignore` hvis den mangler (uden at læse ignorerede mapper).

## MVP-trin (1 trin pr. session)
1. `policy.py` + `policy.example.yaml`: schema og hård allowlist-guard mod ukendte mål.
2. `probes.py`: TCP/UDP egress-prober med kort timeout (`allowed|blocked|timeout`).
3. `dns_check.py`: DNS-opslag og detektion af uventet resolver-fallback.
4. `fw_snapshot.py`: read-only eksport/sammenligning af udgående Windows Firewall-regler mod baseline.
5. `report.py` + `cli.py` + mocked `pytest`: konsol-/JSON-rapport, exit-codes og offline tests.

## Afslutningsformat (maks. 5 linjer)
- Filer: [liste]
- Ændring: [1 linje]
- Tjek: [kommando + resultat]
- Næste: [kun `/clear` + næste trin eller fejl]
