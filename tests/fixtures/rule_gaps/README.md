# Rule-gap fixtures

One release pipeline for each platform, written two ways.

- `baseline.*` has none of the weaknesses below. ciguard must report nothing
  on it (with SCA off). `tests/test_rule_gaps.py` adds one weakness at a time
  to a baseline and checks that exactly the expected rule reports it.
- `weak.*` has the weaknesses at once, all but the out-of-support runtime
  (that one needs end-of-life data and has its own test). The rule catalog is
  harvested from these files (see `src/ciguard/rule_catalog.py`), so a rule that stops
  reporting here drops out of the catalog and a test fails.

The weaknesses were found in December 2026 by this method: start from a clean
file, add one weakness, scan again. ciguard 0.12.1 reported none of them.

| Weakness | GitLab CI | GitHub Actions | Jenkins |
|---|---|---|---|
| A failed security scan does not stop the pipeline | PIPE-005 | GHA-PIPE-006 | JKN-PIPE-002 |
| A failed test does not stop the pipeline | PIPE-006 | GHA-PIPE-007 | JKN-PIPE-003 |
| SSH with the host key check turned off | PIPE-007 | GHA-PIPE-008 | JKN-PIPE-004 |
| Registry password on the command line | IAM-004 | GHA-IAM-007 | JKN-IAM-002 |
| Image pushed with a mutable tag only (such as `latest`) | ART-004 | GHA-ART-001 | JKN-ART-001 |
| Unpinned image inside a script | PIPE-001 | GHA-PIPE-001 | JKN-PIPE-001 |
| Out-of-support runtime inside a script | SCA-EOL-002 | SCA-EOL-002 | SCA-EOL-002 |
| Docker-in-Docker for every job (top level or `default:`) | RUN-002 | | |
| Docker-in-Docker with TLS turned off | RUN-004 | | |
| Secret in the workflow-level `env:` block | | GHA-IAM-008 | |
| Release stage with no approval before it | | | JKN-DEP-001 |

The hosts that the pipelines deploy to and push to are in `example.com`, except
`ghcr.io` in the workflows, which stands for GitHub's own registry. The image
digests are examples. Nothing here runs.
