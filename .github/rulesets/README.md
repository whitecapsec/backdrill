# Repository settings

GitHub keeps these settings outside the repository, so they are written down
here. Apply them as a repository admin.

## Rulesets

Settings → Rules → Rulesets → New ruleset → **Import a ruleset**, once per
file:

- [`main.json`](main.json): no deletion or force-push of `main`; changes
  arrive through pull requests whose `test`, `deny` and `zizmor` checks
  pass. Approvals are not required (a single maintainer cannot approve
  their own PR). "Require branches to be up to date" stays off: GitHub's
  server-side merge for this SHA-256 repository has returned HTTP 500 when
  `main` moved on (PR #11).
- [`release-tags.json`](release-tags.json): only admins can create `v*`
  tags, and nobody can move or delete one. A tag push builds, signs and
  publishes a release, so tag creation is the release permission.

Repository admins can bypass both, for emergencies and for the merge
workaround above.

## Other settings

| Setting | Where | Value |
| --- | --- | --- |
| Dependabot alerts | Settings → Advanced Security | on |
| Dependabot security updates | Settings → Advanced Security | on |
| Dependency graph | Settings → Advanced Security | on |
| Workflow permissions | Settings → Actions → General | Read repository contents |
| Allow GitHub Actions to create and approve pull requests | Settings → Actions → General | off |
| Allowed actions | Settings → Actions → General | Allow select actions: `actions/*`, `github/codeql-action/*`, `sigstore/cosign-installer`, `ossf/scorecard-action`, `Swatinem/rust-cache` |
| Require actions to be pinned to a full-length commit SHA | Settings → Actions → General | on |
| Require approval for workflows from outside collaborators | Settings → Actions → General | all outside collaborators |
| Automatically delete head branches | Settings → General | on |
| Wiki, Projects | Settings → General | off unless used (wiki edits bypass review) |

Once the repository is public, also turn on:

- private vulnerability reporting (Settings → Advanced Security), which
  [SECURITY.md](../../SECURITY.md) points to;
- secret scanning and push protection;
- code scanning: set the repository variable `CODE_SCANNING_UPLOAD=true`
  (Settings → Secrets and variables → Actions → Variables) so the CodeQL and
  Scorecard workflows upload their results;
- `publish_results: true` (with `id-token: write`) in
  [scorecard.yml](../workflows/scorecard.yml) for the public Scorecard badge.
