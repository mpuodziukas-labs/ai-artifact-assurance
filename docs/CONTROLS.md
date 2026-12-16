# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=3f22325f -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST AI RMF 1.0 | MEASURE 2.5 | AI systems evaluated for trustworthy characteristics | Tests that a claim span with no support in the supplied sources is flagged. | `python3 -m pytest -q tests/test_assure.py -k grounding` |
| NIST AI 600-1 | GAI: Confabulation | Confabulation | Flags unsupported claims in AI-written text before a reader relies on them. | `python3 -m pytest -q tests/test_assure.py -k grounding` |
| NIST AI 600-1 | GAI: Data Privacy | Data Privacy | Tests that planted secret and PII shapes are flagged and never echoed in full. | `python3 -m pytest -q tests/test_assure.py -k secrets_pii` |
| NIST AI 600-1 | GAI: Information Integrity | Information Integrity | Flags the same metric asserted with two different values in one artifact. | `python3 -m pytest -q tests/test_assure.py -k consistency` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 1 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.
