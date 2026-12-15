PYTHON ?= python3
PYFILES := $(shell git ls-files '*.py')

.PHONY: test mutants regen check selftest

test:
	@$(PYTHON) -c "import pytest" 2>/dev/null || { echo "need: python3 -m pip install --require-hashes -r requirements.txt"; exit 1; }
	$(PYTHON) -m pytest -q -p no:cacheprovider

# every defined mutant must be killed; fewer than 3 defined is a failure
mutants:
	@$(PYTHON) -c "import runpy,sys; sys.exit(0 if len(runpy.run_path('mutants.py', run_name='probe')['MUTANTS']) >= 3 else 1)" || { echo "mutants: fewer than 3 mutants defined"; exit 1; }
	$(PYTHON) mutants.py

# regenerates the sample report in a temp dir and compares it with samples/sample-report.md (timestamps masked); writes nothing to the tree
regen:
	@$(PYTHON) -c "import pytest" 2>/dev/null || { echo "need: python3 -m pip install --require-hashes -r requirements.txt"; exit 1; }
	$(PYTHON) -m pytest -q -p no:cacheprovider tests/test_redteam.py::test_sample_report_matches_regenerated_output tests/test_assure.py::test_committed_sample_report_matches_generator

check:
	@test -n "$(PYFILES)" || { echo "check: no tracked python files"; exit 1; }
	@$(PYTHON) -c "import sys; [compile(open(f, encoding='utf-8').read(), f, 'exec') for f in sys.argv[1:]]" $(PYFILES)
	@test -f SPEC.md || { echo "check: SPEC.md missing"; exit 1; }

# selftest: the planted-breakage run
selftest: mutants
