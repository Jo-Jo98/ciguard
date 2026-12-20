# README and landing images

Explainer images for the README, the landing page and link previews.
Each one is an HTML page in `src/`, rendered to PNG by headless Chrome.

| File | Size | Used for |
|---|---|---|
| `hero.png` | 2400 x 1260 | Top of the README. What ciguard is, in one look. |
| `how-it-works.png` | 2400 x 1380 | The three steps: files in, checks, audit out. |
| `pipeline-map.png` | 2400 x 1592 | Annotated screenshot of the interactive map. |
| `what-it-catches.png` | 2400 x 1440 | One real finding, from vulnerable line to fix. |
| `grading.png` | 2400 x 1440 | The A to F scale and the severity ceilings. |
| `social-card.png` | 1280 x 640 | Link preview. Upload it in the GitHub repository settings under Social preview. |

## Rebuild

```bash
docs/images/build.sh
```

Needs `ciguard` on PATH (or `CIGUARD=/path/to/ciguard`) and Google Chrome
(or `CHROME=/path/to/chrome`). Headings use Avenir Next, which ships with
macOS; build on macOS to get the same look.

## The images cannot drift from the product

- The screenshots inside the frames are real. `build.sh` runs ciguard on
  the demo pipeline in `src/demo/.gitlab-ci.yml` and screenshots the report.
- `what-it-catches.png` shows a finding for `src/demo/issue-triage.yml`.
  `build.sh` scans that file and stops if ciguard no longer reports
  `GHA-PIPE-003` as Critical on that step with a grade of D.
- `grading.png` draws a worked example (74.5 capped to 69, grade D).
  `build.sh` checks those numbers against the demo scan and stops if they
  differ. They can move: the demo's end-of-life findings depend on the date.
- If the report layout or the demo pipeline changes, re-check by eye the
  four numbered pins in `src/pipeline-map.html` and the two zoomed insets in
  `src/hero.html` and `src/social-card.html`: they are placed by hand.

## Rebuild at every release

The screenshots carry the version line the report prints ("Engines:
ciguard 0.12.1"). Run `docs/images/build.sh` after bumping the version and
commit the PNGs with the release, so the stamp matches what `pip install
ciguard` gives.

## Conventions

- Wordmark is `CIGuard`. The command and package are `ciguard`.
- Palette and type are in `src/base.css`, taken from the logo.
- Severity colours are the product's own. A badge always carries its word
  or letter, never colour alone.
- Third-party products are named in text only. No third-party logos.
- The README references these files by absolute URL on `main`, because
  PyPI does not resolve relative image paths. They appear once merged.
