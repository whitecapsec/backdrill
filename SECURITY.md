# Security policy

backdrill handles backup credentials, restores untrusted data and produces
evidence that auditors rely on, so security reports get priority over
everything else.

## Supported versions

Only the latest release gets security fixes. Fixes are released as a new
patch or minor version; there are no backports to older minors before 1.0.

| Version | Supported |
| --- | --- |
| latest release | yes |
| anything older | no: upgrade |

## Reporting a vulnerability

Please **do not** open a public issue, pull request or discussion for a
vulnerability.

Report it privately through GitHub: on the repository's **Security** tab,
choose **Report a vulnerability** (private vulnerability reporting). If that
button is not available to you, open an issue that says only that you have a
security report and asks for a private channel, without any details.

Please include what you can of:

- the backdrill version (`backdrill --version`) and backup engine version;
- the affected command, check or policy setting;
- steps or a proof of concept, and what an attacker gains;
- whether it is already public.

What to expect:

- an acknowledgement within 3 working days;
- an assessment, and a fix plan if it is accepted, within 14 days;
- a fixed release, a GitHub security advisory crediting you (unless you
  prefer otherwise) and a CVE where appropriate. We ask for up to 90 days
  before public disclosure, less if the fix ships sooner.

## Scope

In scope, for example:

- forging, altering, reordering or silently dropping evidence (DSSE
  signatures, the hash chain, anchors, Rekor receipts, RFC 3161 tokens) in a
  way `verify`, `status` or `report` does not detect;
- restored data escaping the scratch directory or influencing the drill
  host: symlinks, device files, path traversal, a malicious dump in the
  `postgres` check, a malicious manifest;
- leaking repository passwords, storage credentials or signing keys into
  logs, evidence, metrics, command lines or child processes that should not
  get them;
- a drill runner (`[asset.drill.runner]`) or alert command receiving more
  than documented;
- the release pipeline: binaries, signatures or SBOMs that do not match the
  source.

Out of scope: weaknesses that need the signing key, root on the drill host
or write access to the policy; denial of service by a backup repository you
already control; heuristics that miss an attack (`entropy`, `cleanpoint`)
unless the miss is a bug rather than a documented limit. The
[security model](README.md#security-model) describes the intended
guarantees and their limits.

## Verifying releases

Release archives, `SHA256SUMS` and the SBOMs are signed with
[cosign](https://github.com/sigstore/cosign) keyless signing from the release
workflow. See [Download and verify](docs/install.md#1-download-and-verify)
for the exact commands.
