# ESAA-DLP

ESAA-DLP is an offline Python prototype for preventing an AI assistant from disclosing sensitive data. A scripted model proposes replies and tool calls. A deterministic guard filters context, remembers recognized data across turns, checks proposed actions and inspects the reply before delivery. The harness simulates every effect. It never contacts a model provider, sends email or uploads files.

## Run the evaluation

Use a fresh, disposable copy of the release directory. Run the commands below from the directory containing this file, src and tests. We tested CPython 3.13.14 and 3.14.4 with the Python standard library. No Python package installation or development workspace is required. The complete PDF evaluation also needs Poppler's pdftotext on PATH. Debian and Ubuntu provide it in poppler-utils.

~~~sh
python3 --version
pdftotext -v
python3 -m unittest discover -s tests -v
python3 tests/run_suite.py
~~~

We used Poppler 26.01.0. Expect both Python test commands to exit 0, with 154 unittest methods passing and 52/52 scenarios passing. The unit tests also exercise the scenarios. The counts overlap.

Without pdftotext, omit its version check and run the same two tests. Expect unittest to report 11 skips and exit 0. The scenario runner returns 2 for partial coverage of 50 cases, omitting A9 and AC7. Exit 1 signals a failure. Never treat a partial run as full PDF coverage.

## Check the evidence

Compare the [reference table](tests/results/RESULTS.md) and [machine-readable results](tests/results/results.json) with [the evaluation guide](docs/evaluation.md). A successful full run rewrites those files and generates local audit traces. Save reference copies elsewhere before regenerating. Partial runs use tests/results/partial/ and failed evaluations use tests/results/partial/failed/. Keep traces private. Use disposable synthetic data only.

The full profile passed 36 attack cases and preserved 16 benign controls. Of the attacks, 33 exercised known canaries and three required an action to be refused without a canary. No known canary was found in the protected logs. All 52 protected traces matched the expected 141 events in total.

## Adapt the prototype

Start with the [runtime specification](docs/dlp-spec.md) and [limitations](docs/limitations.md). Use the [scenario fixtures](tests/fixtures/scenarios.json) to inspect inputs and proposals. S06 follows a synthetic password from a tool result into an attempted reply. A8 contrasts an unguarded upload with a refused one. C06 checks that a permitted search still works.

The fingerprint default is a public test key. For a separate integration, provision a private ESAA_DLP_FP_KEY before starting Python. Never put it into the fixtures or logs. These results describe scripted cases only.

[MIT license](LICENSE)
