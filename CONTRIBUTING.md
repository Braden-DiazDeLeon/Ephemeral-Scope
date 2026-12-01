# Contributing

Ephemeral-Scope explains the risk of upgrading a Python dependency. Bug
reports, fixes, tests, and documentation are welcome. Please read the
[code of conduct](CODE_OF_CONDUCT.md) before participating.

## Reporting bugs

Open a GitHub issue. Include enough to reproduce the problem:

- What you ran, and the Python, Node, and SWI-Prolog versions
- The package and version range, if the failure is in an analysis
- Whether Prolog was available (`EPHEMERAL_SCOPE_SWIPL`, or `swipl` on `PATH`)
- Whether the run was offline (`EPHEMERAL_SCOPE_OFFLINE`)
- The report, traceback, or API response, with secrets removed

A failing test is the most useful report. If the bug only appears against
live PyPI, GitHub, or OSV, say so. Those calls are not part of the default
test suite.

## Local setup

From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,web]"
```

You need Python 3.12 or newer. SWI-Prolog is optional. Install it with
`brew install swi-prolog` or your platform's package, and leave `swipl` on
`PATH`. Without it, analyses still finish and the report says the Python
rules were used.

The frontend needs Node.js 20 or newer:

```bash
cd frontend
npm install
npm run dev
```

The dev server is http://127.0.0.1:5273 and proxies `/api` to the API. Start
the API in another terminal:

```bash
uvicorn ephemeral_scope.api.app:create_app --factory --port 8765
```

Run one API process. Jobs and uploads live in memory.

Optional settings are listed in the README. The ones that matter while
developing:

| Variable | Meaning |
| --- | --- |
| `EPHEMERAL_SCOPE_SWIPL` | Prolog executable, if it is not `swipl` |
| `EPHEMERAL_SCOPE_OFFLINE` | Use cached HTTP responses only |
| `EPHEMERAL_SCOPE_MODEL_PATH` | Classifier file, if you are not using the packaged one |
| `GITHUB_TOKEN` | Raises the GitHub rate limit for release notes |

## Tests

```bash
python -m pytest -q
```

That is the suite to run before a pull request. It does not contact the
network. Live checks are separate:

```bash
python -m pytest tests/e2e -m "integration and not live" -q
python -m pytest tests/e2e -m "live and integration" -q -s
```

The second command calls PyPI, GitHub, and OSV. Browser tests, from
`frontend/`:

```bash
npx playwright install chromium
npm run test:e2e
```

Those start the API and the dev server and also contact the network.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep the change focused. A bug fix and an unrelated cleanup belong in
   different pull requests.
3. Add or update tests for behavior you change. A new analysis rule needs a
   case that would fail without it.
4. Run `python -m pytest -q`. Mention if you also ran the live or browser
   tests.
5. Open the pull request against `main`. Describe what changed and how you
   checked it.

Do not commit secrets, `.env` files, or caches (`.cache/`, `data/raw/`,
`data/generated/`). The verified classifier is already in the repository.
The weak diagnostic model under `models/` stays ignored.

Retraining writes `models/release_note_classifier.joblib`. A checkout loads
that file. An installed package loads
`src/ephemeral_scope/ml/release_note_classifier.joblib`, so update both if
you retrain, and keep the scikit-learn pin in `pyproject.toml` in step with
the saved file.
