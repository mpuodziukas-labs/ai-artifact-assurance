# SPEC: ai-artifact-assurance

Problem: turn an AI-generated draft plus optional source files into a hashed Markdown evidence report with four checks. Evidence, not attestation: the tool certifies nothing.

Every row below describes behavior the code already has. The command in each row proves it.

## Requirements (each is pass or fail)

| row | behavior | command |
|---|---|---|
| R1 | Provenance: the report carries the SHA-256 of the artifact and an ISO-8601 UTC timestamp ending in `Z`. | `python3 -m pytest -q tests/test_assure.py -k "sha256 or timestamp"` |
| R2 | Source-grounding: a claim span with no support in the supplied sources yields FLAG; a verbatim-supported span yields PASS. A dropped negation word or a lowered token-overlap match still yields FLAG. | `python3 -m pytest -q tests/test_assure.py -k grounding` and `python3 -m pytest -q tests/test_mutant_kills.py` |
| R3 | Secret / PII scan: each planted secret or PII shape yields FLAG, the report never echoes the full secret, and clean text yields PASS. | `python3 -m pytest -q tests/test_assure.py -k secrets_pii` |
| R4 | Internal consistency: the same metric asserted with two values yields FLAG; consistent text yields PASS. | `python3 -m pytest -q tests/test_assure.py -k consistency` |
| R5 | Report: every report holds the disclaimer text and a findings table, and holds no absolute path. | `python3 -m pytest -q tests/test_assure.py -k "disclaimer or findings_table or absolute_path"` |
| R6 | Exit codes: `0` for no FLAG, `1` for one or more FLAGs, `2` for a missing artifact or other usage error. | `python3 -m pytest -q tests/test_assure.py -k cli` |
| R7 | Sample: `python3 assure.py samples/artifact.md --source samples/source.md` exits 1 and its report equals `samples/sample-report.md` with timestamps masked. | `make regen` |
| R8 | Hostile input: evasion by invisible or look-alike characters, changed numbers in quoted claims and false-positive look-alikes behave as the tests in `tests/test_hostile.py` and `tests/test_redteam.py` state; strict-xfail tests mark known gaps. | `python3 -m pytest -q tests/test_hostile.py tests/test_redteam.py` |
| R9 | Mutation check: the unmodified copy passes the suite and each of the mutants in `mutants.py` makes it fail. | `make mutants` prints `mutants killed: 7/7` |
