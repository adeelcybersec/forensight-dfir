# Git history cleanup (NOT yet run)

The first commit (`d6960c0a`, 2026-04-25) contains `.env` with a real AbuseIPDB API
key, plus `forensight.db`, captured traffic (`data/logs/packets.json`, `data/evidence/`),
and two virtual environments. Removing them from the current tree does **not** remove
them from history.

## Step 0 — rotate first (mandatory, regardless of cleanup)

Revoke the AbuseIPDB key in your AbuseIPDB account and create a new one. Anyone who
cloned or cached the public repo already has the old key; rewriting history does not
change that.

## Option A — git-filter-repo (keeps commit structure)

```bash
pip install git-filter-repo
git clone --mirror https://github.com/adeelcybersec/forensight-dfir.git fs-mirror
cd fs-mirror
git filter-repo --invert-paths \
  --path .env --path forensight.db --path venv --path .venv --path .vscode \
  --path data/logs --path data/evidence --path data/reports \
  --path data/threat_intel_cache.txt --path data/rules/sigma/threat_intel.yml \
  --path-glob '*__pycache__*'
git push --force --mirror    # rewrites public history — needs owner approval
```

## Option B — fresh root (history is a single commit, so little is lost)

```bash
git checkout --orphan clean-main upgrade/v1
git commit -m "Initial public release (history reset to purge leaked secrets)"
git push --force origin clean-main:main   # rewrites public history — needs owner approval
```

After either option: ask collaborators to re-clone, and check that GitHub no longer serves
the old commit (cached commit views can linger; GitHub Support can purge them).
