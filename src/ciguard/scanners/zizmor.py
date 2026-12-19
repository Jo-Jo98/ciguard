"""
zizmor integration: a second analysis engine for GitHub Actions.

zizmor (https://docs.zizmor.sh) is the reference static analyser for
GitHub Actions workflows. ciguard's own rules cover the classes that are
exploitable as written (script injection, untrusted checkout, privileged
triggers, unpinned references, excessive permissions). zizmor covers a
much longer tail: cache poisoning, credential persistence in artifacts,
spoofable bot checks, over-provisioned secrets, unsound conditions,
known-vulnerable actions, and more.

Rather than re-implement that tail, ciguard runs zizmor when it is on
PATH and folds its results into the same report. zizmor findings become
ordinary `Finding`s with `source="zizmor"`, so they are scored, graded,
suppressed, baselined and rendered exactly like native ones.

Contract:
  - Optional. No zizmor on PATH means no zizmor findings, and no error.
  - Never raises. Any failure (timeout, bad JSON, unknown schema) logs a
    warning and returns an empty result.
  - Offline by default. zizmor is always started with `--offline` and
    with GitHub tokens removed from its environment, so it cannot make a
    network call or spend a credential it happens to find. Set
    `CIGUARD_ZIZMOR_ONLINE=1` to allow its online audits (the ciguard
    `--offline` flag still wins).
  - `--no-config`: the scanned repository's own `zizmor.yml` is ignored.
    Suppressions belong in `.ciguardignore`, where a reason is mandatory.
  - Disabled by `--no-scanners` / `CIGUARD_NO_SCANNERS`, like every other
    external-binary integration.

Where a zizmor audit and a native rule describe the same weakness at the
same place, the native finding is kept (it carries the compliance mapping
and remediation text) and the zizmor one is dropped. See `_EQUIVALENT`.
"""
from __future__ import annotations

import functools
import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from .. import compliance as controls
from ..models.pipeline import Category, ComplianceMapping, Finding, Severity

log = logging.getLogger(__name__)

SOURCE = "zizmor"
RULE_PREFIX = "ZIZMOR-"
_TIMEOUT_SECONDS = 60
_TOKEN_ENV_VARS = ("GH_TOKEN", "GITHUB_TOKEN", "ZIZMOR_GITHUB_TOKEN")

_SEVERITY = {
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "unknown": Severity.LOW,
}

# zizmor audit id -> ciguard category. Anything not listed is Pipeline
# Integrity, which is the right home for a workflow-logic weakness.
_CATEGORY = {
    # Identity & access: tokens, secrets, permissions
    "artipacked": Category.IDENTITY_ACCESS,
    "excessive-permissions": Category.IDENTITY_ACCESS,
    "overprovisioned-secrets": Category.IDENTITY_ACCESS,
    "secrets-inherit": Category.IDENTITY_ACCESS,
    "secrets-outside-env": Category.IDENTITY_ACCESS,
    "unredacted-secrets": Category.IDENTITY_ACCESS,
    "hardcoded-container-credentials": Category.IDENTITY_ACCESS,
    "use-trusted-publishing": Category.IDENTITY_ACCESS,
    "undocumented-permissions": Category.IDENTITY_ACCESS,
    # Supply chain: what third-party code runs
    "unpinned-uses": Category.SUPPLY_CHAIN,
    "unpinned-images": Category.SUPPLY_CHAIN,
    "known-vulnerable-actions": Category.SUPPLY_CHAIN,
    "impostor-commit": Category.SUPPLY_CHAIN,
    "ref-confusion": Category.SUPPLY_CHAIN,
    "ref-version-mismatch": Category.SUPPLY_CHAIN,
    "forbidden-uses": Category.SUPPLY_CHAIN,
    "stale-action-refs": Category.SUPPLY_CHAIN,
    "archived-uses": Category.SUPPLY_CHAIN,
    "dependabot-cooldown": Category.SUPPLY_CHAIN,
    "dependabot-execution": Category.SUPPLY_CHAIN,
    # Artifact handling: caches and build outputs
    "cache-poisoning": Category.ARTIFACT_HANDLING,
    # Runner security
    "self-hosted-runner": Category.RUNNER_SECURITY,
}

# Control references per category: the weakness in `ciguard.compliance` that
# best describes what zizmor audits in that category report. SOC 2 criteria
# match what ciguard's native GitHub Actions rules cite for the category.
_COMPLIANCE = {
    Category.PIPELINE_INTEGRITY: (controls.SCRIPT_INJECTION, ["CC6.1", "CC8.1"]),
    Category.IDENTITY_ACCESS: (controls.PERMISSIONS, ["CC6.1", "CC6.3"]),
    Category.SUPPLY_CHAIN: (controls.THIRD_PARTY_CODE, ["CC6.6", "CC6.1"]),
    Category.ARTIFACT_HANDLING: (controls.UNPINNED_IMAGE, ["CC8.1", "CC7.1"]),
    Category.RUNNER_SECURITY: (controls.RUNNER_ISOLATION, ["CC6.6", "CC7.1"]),
    Category.DEPLOYMENT_GOVERNANCE: (controls.DEPLOY_GOVERNANCE, ["CC8.1", "CC7.1"]),
}

# Audits whose matched snippet can itself be a secret. Their evidence
# carries the annotation only, never the snippet.
_SENSITIVE_SNIPPET = {
    "hardcoded-container-credentials",
    "unredacted-secrets",
    "secrets-outside-env",
}

# zizmor audit -> native rules that report the same weakness.
#   step scope:     drop the zizmor finding only when a native rule fired
#                   on the same job and step.
#   workflow scope: drop it when a native rule fired anywhere in the file
#                   (both tools report the weakness once per workflow).
_EQUIVALENT: Dict[str, Tuple[str, Set[str]]] = {
    "template-injection": ("step", {"GHA-PIPE-003"}),
    "unpinned-uses": ("step", {"GHA-SC-002"}),
    "dangerous-triggers": ("workflow", {"GHA-PIPE-002", "GHA-PIPE-005"}),
    "excessive-permissions": ("workflow", {"GHA-IAM-004", "GHA-IAM-005"}),
    "secrets-inherit": ("workflow", {"GHA-SC-003"}),
}

_ANCHOR_RE = re.compile(r"^jobs\.([^.\[]+)(?:\.steps\[(\d+)\])?")


@dataclass
class ZizmorResult:
    """Outcome of one zizmor run."""
    ran: bool = False                 # zizmor executed and produced output
    version: Optional[str] = None     # e.g. "1.33.1"
    findings: List[Finding] = field(default_factory=list)
    note: Optional[str] = None        # why it did not run, when it did not


def _disabled() -> bool:
    raw = os.environ.get("CIGUARD_NO_SCANNERS", "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _online_allowed() -> bool:
    raw = os.environ.get("CIGUARD_ZIZMOR_ONLINE", "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def find_binary() -> Optional[str]:
    """Absolute path of zizmor on PATH, or None."""
    return shutil.which("zizmor")


@functools.lru_cache(maxsize=4)
def binary_version(binary: str) -> Optional[str]:
    """Version string of the zizmor binary. Cached: scan-repo would
    otherwise start one extra process per workflow file."""
    try:
        out = subprocess.run(
            [binary, "--version"], capture_output=True, timeout=10, check=False,
        ).stdout.decode("utf-8", errors="replace")
    except Exception:
        return None
    match = re.search(r"(\d+\.\d+\.\d+\S*)", out)
    return match.group(1) if match else None


def _route_to_location(route: Any) -> str:
    """zizmor symbolic route -> ciguard location string.

    [{"Key": "jobs"}, {"Key": "build"}, {"Key": "steps"}, {"Index": 2},
     {"Key": "run"}]  ->  "jobs.build.steps[2].run"
    """
    parts: List[str] = []
    for component in route if isinstance(route, list) else []:
        if not isinstance(component, dict):
            continue
        if "Key" in component:
            key = str(component["Key"])
            parts.append(key if not parts else f".{key}")
        elif "Index" in component:
            parts.append(f"[{component['Index']}]")
    return "".join(parts) or "<top-level>"


def _in_node(node: Any, row: int) -> bool:
    """True when zero-based source `row` falls inside a YAML node. A block
    node's end mark sits at the start of whatever follows it, so a row
    equal to the end line only counts when the mark is mid-line."""
    start, end = node.start_mark, node.end_mark
    return start.line <= row and (
        row < end.line or (row == end.line and end.column > 0)
    )


def _location_from_row(root: Any, row: int) -> Optional[str]:
    """`jobs.<id>` or `jobs.<id>.steps[<n>]` for a source row, from the
    composed YAML tree. zizmor reports a few audits with a line number but
    no structural path; this recovers the owning job so the finding still
    attaches to the right node on the pipeline map."""
    if not isinstance(root, yaml.MappingNode):
        return None
    for key, value in root.value:
        if getattr(key, "value", None) != "jobs" or not isinstance(value, yaml.MappingNode):
            continue
        for job_key, job_value in value.value:
            # A job runs from its key line to the end of its value.
            end = job_value.end_mark
            before_end = row < end.line or (row == end.line and end.column > 0)
            if not (job_key.start_mark.line <= row and before_end):
                continue
            location = f"jobs.{job_key.value}"
            if isinstance(job_value, yaml.MappingNode):
                for step_key, steps in job_value.value:
                    if getattr(step_key, "value", None) != "steps":
                        continue
                    if not isinstance(steps, yaml.SequenceNode):
                        continue
                    for index, step in enumerate(steps.value):
                        if _in_node(step, row):
                            return f"{location}.steps[{index}]"
            return location
    return None


def _compose(source: Optional[str]) -> Any:
    """Composed YAML node tree for `source`, or None. Composing builds
    nodes only: no Python objects are constructed from the document."""
    if not source:
        return None
    try:
        return yaml.compose(source, Loader=yaml.SafeLoader)
    except Exception:
        return None


def _anchor(location: str) -> Tuple[Optional[str], Optional[int]]:
    """(job id, step index) a location points at; None where absent."""
    match = _ANCHOR_RE.match(location)
    if not match:
        return None, None
    step = int(match.group(2)) if match.group(2) is not None else None
    return match.group(1), step


def _primary_location(raw_locations: Any) -> Optional[dict]:
    if not isinstance(raw_locations, list) or not raw_locations:
        return None
    usable = [loc for loc in raw_locations if isinstance(loc, dict)]
    for loc in usable:
        if (loc.get("symbolic") or {}).get("kind") == "Primary":
            return loc
    return usable[0] if usable else None


def _to_finding(
    raw: dict, counters: Dict[str, int], tree: Any = None,
) -> Optional[Finding]:
    """One zizmor JSON (v1) finding -> a ciguard Finding, or None when the
    record is ignored upstream or too malformed to place."""
    if raw.get("ignored"):
        return None
    ident = raw.get("ident")
    if not isinstance(ident, str) or not ident:
        return None

    determinations = raw.get("determinations") or {}
    severity = _SEVERITY.get(str(determinations.get("severity", "")).lower(), Severity.LOW)
    confidence = str(determinations.get("confidence", "unknown")).lower()

    primary = _primary_location(raw.get("locations"))
    symbolic = (primary or {}).get("symbolic") or {}
    concrete = (primary or {}).get("concrete") or {}
    location = _route_to_location((symbolic.get("route") or {}).get("route"))
    annotation = str(symbolic.get("annotation") or "").strip()

    row = ((concrete.get("location") or {}).get("start_point") or {}).get("row")
    line_note = f" (line {row + 1})" if isinstance(row, int) else ""
    if location == "<top-level>" and isinstance(row, int) and tree is not None:
        location = _location_from_row(tree, row) or location

    snippet = ""
    if ident not in _SENSITIVE_SNIPPET:
        feature = str(concrete.get("feature") or "").strip()
        snippet = feature.splitlines()[0].strip()[:120] if feature else ""
    # Evidence feeds the fingerprint, so it holds no line numbers: a
    # finding must keep its identity when the file is re-flowed.
    evidence = "; ".join(part for part in (annotation, snippet) if part) or ident

    category = _CATEGORY.get(ident, Category.PIPELINE_INTEGRITY)
    weakness, soc2 = _COMPLIANCE[category]
    desc = str(raw.get("desc") or ident).strip()
    url = str(raw.get("url") or f"https://docs.zizmor.sh/audits/#{ident}")

    rule_id = f"{RULE_PREFIX}{ident}"
    counters[rule_id] = counters.get(rule_id, 0) + 1

    return Finding(
        id=f"{rule_id}-{counters[rule_id]:03d}",
        rule_id=rule_id,
        name=desc[:1].upper() + desc[1:],
        description=(
            f"zizmor audit `{ident}`{line_note}: {desc}."
            + (f" {annotation[:1].upper() + annotation[1:]}." if annotation else "")
            + f" zizmor confidence: {confidence}."
        ),
        severity=severity,
        category=category,
        location=location,
        evidence=evidence,
        remediation=f"Follow zizmor's guidance for `{ident}`: {url}",
        compliance=ComplianceMapping(
            iso_27001=list(weakness.iso), soc2=list(soc2), nist=list(weakness.nist),
        ),
        source=SOURCE,
    )


def parse_output(raw_json: str, source: Optional[str] = None) -> List[Finding]:
    """Parse zizmor `--format json-v1` output. Never raises.

    `source` is the text of the scanned workflow. It is optional and only
    used to place findings that zizmor reports by line number alone."""
    try:
        data = json.loads(raw_json)
    except (ValueError, TypeError) as exc:
        log.warning("zizmor: output is not valid JSON: %s", exc)
        return []
    if not isinstance(data, list):
        log.warning("zizmor: unexpected output shape (%s)", type(data).__name__)
        return []
    counters: Dict[str, int] = {}
    findings: List[Finding] = []
    tree = _compose(source)
    for raw in data:
        if not isinstance(raw, dict):
            continue
        try:
            finding = _to_finding(raw, counters, tree)
        except Exception as exc:  # one bad record must not lose the rest
            log.warning("zizmor: skipped a malformed finding: %s", exc)
            continue
        if finding is not None:
            findings.append(finding)
    return findings


def drop_duplicates(native: List[Finding], external: List[Finding]) -> List[Finding]:
    """Remove zizmor findings that restate a native finding (see
    `_EQUIVALENT`). Returns the zizmor findings worth keeping."""
    by_rule: Dict[str, List[Finding]] = {}
    for finding in native:
        by_rule.setdefault(finding.rule_id, []).append(finding)

    kept: List[Finding] = []
    for finding in external:
        ident = finding.rule_id[len(RULE_PREFIX):]
        equivalent = _EQUIVALENT.get(ident)
        if equivalent is None:
            kept.append(finding)
            continue
        scope, native_ids = equivalent
        matches = [n for rule_id in native_ids for n in by_rule.get(rule_id, [])]
        if scope == "workflow":
            duplicate = bool(matches)
        else:
            anchor = _anchor(finding.location)
            duplicate = anchor[0] is not None and any(
                _anchor(n.location) == anchor for n in matches
            )
        if not duplicate:
            kept.append(finding)
    return kept


def scan(path: Path, *, offline: bool = False) -> ZizmorResult:
    """Run zizmor against one workflow file. Never raises.

    `offline=True` forces offline mode even when `CIGUARD_ZIZMOR_ONLINE`
    is set. Offline is also the default when that variable is unset.
    """
    if _disabled():
        return ZizmorResult(note="external scanners disabled (CIGUARD_NO_SCANNERS)")
    binary = find_binary()
    if binary is None:
        return ZizmorResult(note="zizmor not installed")

    run_offline = offline or not _online_allowed()
    cmd = [binary, "--format", "json-v1", "--no-progress", "--no-exit-codes", "--no-config"]
    env = dict(os.environ)
    if run_offline:
        cmd.append("--offline")
        for name in _TOKEN_ENV_VARS:
            env.pop(name, None)
    cmd.append(str(path))

    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=_TIMEOUT_SECONDS, check=False, env=env,
        )
    except subprocess.TimeoutExpired:
        log.warning("zizmor: timed out after %ss on %s", _TIMEOUT_SECONDS, path)
        return ZizmorResult(note="zizmor timed out")
    except OSError as exc:
        log.warning("zizmor: could not be started: %s", exc)
        return ZizmorResult(note="zizmor could not be started")

    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0 or not stdout:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip().splitlines()
        reason = stderr[-1][:200] if stderr else f"exit code {proc.returncode}"
        log.warning("zizmor: no usable output for %s: %s", path, reason)
        return ZizmorResult(note=f"zizmor failed: {reason}")

    try:
        source: Optional[str] = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        source = None

    return ZizmorResult(
        ran=True,
        version=binary_version(binary),
        findings=parse_output(stdout, source),
    )
