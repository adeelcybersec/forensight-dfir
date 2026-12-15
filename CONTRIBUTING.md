# Contributing

1. Fork, create a branch, and install dev tools:
   `pip install -r requirements-dev.lock && pip install --no-deps -e . && pre-commit install`
2. Keep changes small, typed and tested. `pytest`, `ruff check .`, `ruff format --check .` and `mypy app` must pass.
3. New detection rules need: an ATT&CK technique tag, a unit test with a positive and a negative case,
   and a lab scenario if the behaviour can be generated in `app/lab/synth.py`.
4. Never commit secrets, captures from real networks, or generated databases (`.gitignore` covers these;
   `gitleaks` runs in pre-commit and CI).
5. Any metric in documentation must come from a script in `lab/` or `build_model.py`, never typed by hand.
6. Use Conventional Commit messages (`feat:`, `fix:`, `docs:` …).
