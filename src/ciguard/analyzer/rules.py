"""
ciguard deterministic security rules.

Each rule is a function that receives a Pipeline and returns a list of
Findings. Rules are grouped by category and registered via the RULES list.

Rule IDs follow the pattern: {CATEGORY_PREFIX}-{NNN}
  PIPE  = Pipeline Integrity
  IAM   = Identity & Access
  RUN   = Runner Security
  ART   = Artifact Handling
  DEP   = Deployment Governance
  SC    = Supply Chain

A new rule takes the next free number of its family on its platform. The
number says nothing else: one weakness can have a different number on each
platform. These five have a rule on all three (the checks themselves are
shared, in `script_patterns.py`):

    Security scan result ignored            PIPE-005   GHA-PIPE-006   JKN-PIPE-002
    Test result ignored                     PIPE-006   GHA-PIPE-007   JKN-PIPE-003
    SSH host identity not checked           PIPE-007   GHA-PIPE-008   JKN-PIPE-004
    Registry password on the command line   IAM-004    GHA-IAM-007    JKN-IAM-002
    Image pushed with a mutable tag only    ART-004    GHA-ART-001    JKN-ART-001

Pipeline-wide settings: GitLab lets `image`, `services`, `before_script`
and `after_script` be set once for every job, at the top level or under
`default:`. The parser puts those in `pipeline.image`, `pipeline.services`
and so on, and does not copy them into each job. A rule that reads a job
must therefore read the pipeline-wide value too. `Pipeline.script_scopes()`
gives both for scripts; rules report a pipeline-wide setting once, at a
`global.*` location, and not once for each job that inherits it.
"""
from __future__ import annotations

import re
from typing import Callable, List, Optional

from .. import compliance as controls
from ..models.pipeline import (
    Category,
    ComplianceMapping,
    Finding,
    Job,
    Pipeline,
    Severity,
)
from . import finding_text as text
from .sca.image_extractor import MUTABLE_TAGS
from .script_patterns import mutable_only, split_ref, ssh_host_check_disabled
from .script_scopes import script_facts

# Type alias for rule functions
RuleFunc = Callable[[Pipeline], List[Finding]]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_FINDING_COUNTER: dict[str, int] = {}


def _finding_id(rule_id: str) -> str:
    _FINDING_COUNTER[rule_id] = _FINDING_COUNTER.get(rule_id, 0) + 1
    return f"{rule_id}-{_FINDING_COUNTER[rule_id]:03d}"


def _reset_counters() -> None:
    _FINDING_COUNTER.clear()


def _image_is_pinned(image: str) -> bool:
    """
    An image is considered pinned if it:
    - contains a digest (@sha256:...)
    - has a tag that is NOT :latest AND looks like a version (not just a name)
    """
    if not image:
        return True  # no image = not our concern here
    if "@sha256:" in image:
        return True
    if ":" not in image:
        return False  # bare name, implicitly :latest
    tag = image.split(":")[-1]
    return tag != "latest"


_WHOLE_VARIABLE_RE = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")


def _resolve_image(image: str, *variable_maps: dict) -> Optional[str]:
    """The image that `image: $SOME_IMAGE` stands for.

    When the whole value is one variable, the file may define it under
    `variables:` (job first, then pipeline). The defined value is returned
    so the pin check judges the real image. None means the variable is
    not defined in the file: it is set in project or group settings, and
    the file does not say which image runs. A value that is not just a
    variable is returned as written."""
    current = str(image).strip()
    for _ in range(5):  # a variable can point at another variable
        match = _WHOLE_VARIABLE_RE.match(current)
        if not match:
            return current
        name = match.group(1)
        value = next((m[name] for m in variable_maps if m.get(name)), None)
        if value is None:
            return None
        current = str(value).strip()
    return None


# Secret detection patterns — key names that suggest sensitive values.
# NOTE: `pat` (Personal Access Token) was removed because it is a substring of
# `PATH`, `PATTERN`, `PATCH`, `COMPATIBLE`, etc. and produced systematic false
# positives on every CI variable named `*_PATH`. Real PATs in the wild are
# overwhelmingly named `*_TOKEN` or `*_SECRET` and are caught by those patterns.
_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api_key|apikey|access_key|private_key|"
    r"auth_token|credential|credentials|signing_key|jwt_secret|"
    r"encryption_key|db_pass|db_password|database_password)",
    re.IGNORECASE,
)

# Values that look like real secrets (not env var references)
_SECRET_VALUE_RE = re.compile(
    r"^(?!"  # NOT starting with...
    r"\$|"   # shell variable reference
    r"\{\{|" # template placeholder
    r"vault:|"  # Vault reference
    r"http|"
    r"true|false|yes|no|1|0"
    r")"
    r".{8,}$",  # at least 8 chars
    re.IGNORECASE,
)

# Dangerous shell patterns
_DANGEROUS_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"curl\s+.*\|\s*(ba?sh|sh|zsh|python|ruby|perl|node)", re.I),
     "curl pipe to shell"),
    (re.compile(r"wget\s+.*\|\s*(ba?sh|sh|zsh|python|ruby|perl|node)", re.I),
     "wget pipe to shell"),
    (re.compile(r"bash\s+<\s*\(curl", re.I),
     "bash process substitution with curl"),
    (re.compile(r"\beval\s+[\$\"\'`]", re.I),
     "eval with variable or string"),
    (re.compile(r"curl\s+.*\s+-\s*\|\s*python", re.I),
     "curl pipe to python"),
    (re.compile(r"invoke-expression\s+.*\(new-object.*webclient\)", re.I),
     "PowerShell IEX download cradle"),
]


# A job that is a security scan or a test, going by its name. The script is
# looked at first; the name covers jobs that call a wrapper script or a
# template. A name counts only when it names a scanner or a kind of scan:
# `scan_image`, `container_scanning`, `semgrep-sast`. `audit-log-export`,
# `security-notify` and `license-scan` do not say that a security scan runs.
_SCAN_JOB_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:"
    r"sast|dast|secret[-_ ]?detection|trivy|grype|snyk|semgrep|gitleaks|trufflehog|"
    r"checkov|kics|tfsec|bandit|gosec|"
    r"(?:image|container|vuln\w*|security|secrets?|dependency|dependencies|deps|code)"
    r"[-_ ]?(?:scan|scanning|check)|"
    r"scan[-_ ](?:image|container|vuln\w*|secrets?|dependencies|deps|code)|"
    r"(?:npm|pip|yarn|cargo|bundle|composer|dependency)[-_ ]?audit"
    r")(?:[^a-z0-9]|$)",
    re.I,
)
# `integration` alone is not here: `deploy-integration` names a place.
_TEST_JOB_NAME_RE = re.compile(r"(?:^|[^a-z0-9])(?:e2e|tests?|specs?)(?:[^a-z0-9]|$)", re.I)
# A job that deploys to a place called "test" is not a test job.
_DEPLOY_JOB_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:deploy\w*|release\w*|publish\w*|promote\w*)(?:[^a-z0-9]|$)", re.I,
)

# `artifacts: reports:` keys that hand a scan result to GitLab.
_SECURITY_REPORT_KEYS = frozenset({
    "sast", "dast", "dependency_scanning", "container_scanning", "secret_detection",
    "api_fuzzing", "coverage_fuzzing",
})


def _job_check_kind(job: Job, kinds: set) -> tuple[Optional[str], bool]:
    """`(kind, by_name)`. `kind` is what this job is there to check:
    "scan", "test" or None. `kinds` is what its script lines were found to
    run. `by_name` is True when no known tool was found in the script and
    the kind comes from the job name alone; the finding text then says so.

    The name is not used for a hidden job (`.test-template`): it is a
    template, and its name says less than a job's."""
    if "scan" in kinds:
        return "scan", False
    if "test" in kinds:
        return "test", False
    if job.name.startswith("."):
        return None, False
    if _SCAN_JOB_NAME_RE.search(job.name):
        return "scan", True
    if _TEST_JOB_NAME_RE.search(job.name) and not _DEPLOY_JOB_NAME_RE.search(job.name):
        return "test", True
    return None, False


def _job_allows_failure(job: Job) -> Optional[tuple[str, str]]:
    """`(evidence, where)` for the setting that lets the pipeline go on
    whenever this job fails, or None.

    Not counted: `allow_failure: {exit_codes: [...]}`, which names the
    exit codes that are accepted and is a decision about those codes; and
    `allow_failure: true` on some `rules:` entries only, which lets the
    job fail in some pipelines (a merge request, say) and not in others."""
    if job.allow_failure is True:
        return "allow_failure: true", "job"
    rules = job.rules if isinstance(job.rules, list) else []
    live = [r for r in rules if isinstance(r, dict) and r.get("when") != "never"]
    if live and all(r.get("allow_failure") is True for r in live):
        return "rules: allow_failure: true", "rules of the job"
    return None


def _result_goes_to_gitlab(job: Job) -> bool:
    """True when the job hands a security report to GitLab (`artifacts:
    reports: container_scanning:` and the like). Such a job is allowed to
    fail on purpose, as in GitLab's own scan templates: the result is not
    thrown away, it goes to the merge request and the security dashboard,
    and the stop (if there is one) is an approval policy there. The
    pipeline file cannot show whether that policy exists."""
    reports = job.artifacts.reports if job.artifacts else None
    return isinstance(reports, dict) and any(key in _SECURITY_REPORT_KEYS for key in reports)


def _ignored_checks(pipeline: Pipeline, kind: str) -> List[tuple[str, str, str, str, bool]]:
    """`(location, evidence, how, fix, by_name)` for each scan or test
    (`kind`) whose failure does not stop the pipeline. Shared by PIPE-005
    and PIPE-006."""
    out: List[tuple[str, str, str, str, bool]] = []
    scripts = script_facts(pipeline)
    handed_over = (
        {job.name for job in pipeline.jobs if _result_goes_to_gitlab(job)}
        if kind == "scan" else set()
    )
    for job in pipeline.jobs:
        allowed = _job_allows_failure(job)
        if not allowed or job.name in handed_over:
            continue
        found_kind, by_name = _job_check_kind(job, scripts.kinds_at(job.name))
        if found_kind == kind:
            evidence, where = allowed
            how, fix = text.by_setting("allow_failure: true", where, text.GITLAB)
            out.append((job.name, evidence, how, fix, by_name))
    for location, line, facts in scripts.lines:
        if location in handed_over:
            continue
        for found_kind, mask in facts.masked:
            if found_kind == kind:
                how, fix = text.by_mask(mask)
                out.append((location, line[:200], how, fix, False))
    return out


# ---------------------------------------------------------------------------
# PIPE — Pipeline Integrity
# ---------------------------------------------------------------------------

def rule_pipe_001(pipeline: Pipeline) -> List[Finding]:
    """PIPE-001: Unpinned Docker images."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.UNPINNED_IMAGE.iso),
        soc2=["CC6.1", "CC7.1"],
        nist=list(controls.UNPINNED_IMAGE.nist),
    )

    def check(
        image: Optional[str], location: str, where: str = "image",
        job_variables: Optional[dict] = None,
    ) -> None:
        if not image:
            return
        # `image: $BUILD_IMAGE`: judge the image the variable stands for,
        # and say nothing when the file does not define it.
        resolved = _resolve_image(image, job_variables or {}, pipeline.variables)
        if resolved is None or _image_is_pinned(resolved):
            return
        if where == "script image":
            # The job's own `image:` can be pinned while a command in its
            # script runs another image that is not. Say which one.
            findings.append(Finding(
                id=_finding_id("PIPE-001"),
                rule_id="PIPE-001",
                name="Unpinned Docker Image in Script",
                description=(
                    f"A command in the script runs or pulls the image "
                    f"`{image}`, which has no digest and no fixed version "
                    "tag. The job runs whatever that name points at on the "
                    "day. This is the image named in the command, not the "
                    "`image:` of the job."
                ),
                severity=Severity.HIGH,
                category=Category.PIPELINE_INTEGRITY,
                location=location,
                evidence=f"{where}: {image}",
                remediation=(
                    "Pin the image in the command: "
                    f"`{split_ref(image)[0]}@sha256:<digest>`, or at minimum "
                    "a fixed version tag."
                ),
                compliance=compliance,
            ))
            return
        findings.append(Finding(
            id=_finding_id("PIPE-001"),
            rule_id="PIPE-001",
            name="Unpinned Docker Image",
            description=(
                "Docker images without a pinned digest or specific version tag "
                "can be silently replaced by a malicious actor with registry "
                "write access, enabling supply chain compromise."
            ),
            severity=Severity.HIGH,
            category=Category.PIPELINE_INTEGRITY,
            location=location,
            evidence=f"{where}: {image}",
            remediation=(
                f"Pin the image to a specific digest: "
                f"`{image.split(':')[0]}@sha256:<digest>` "
                "or at minimum a fixed version tag (e.g. `node:20.11.0-alpine`)."
            ),
            compliance=compliance,
        ))

    check(pipeline.image, "global")
    for job in pipeline.jobs:
        check(job.image, job.name, job_variables=job.variables)
    for svc in pipeline.services:
        check(svc, "global.services")
    # An image that a script runs (`docker run aquasec/trivy:latest`) is
    # the same weakness as one on an `image:` line.
    for location, image in script_facts(pipeline).images:
        check(image, location, where="script image")

    return findings


def rule_pipe_002(pipeline: Pipeline) -> List[Finding]:
    """PIPE-002: Unsafe remote includes without hash pinning."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.THIRD_PARTY_CODE.iso),
        soc2=["CC6.1", "CC6.6"],
        nist=list(controls.THIRD_PARTY_CODE.nist),
    )

    for inc in pipeline.includes:
        if not isinstance(inc, dict):
            continue
        if "remote" in inc:
            url = inc.get("remote", "")
            # Remote includes are always risky without hash pinning
            # GitLab doesn't natively support hash-pinning remote includes
            findings.append(Finding(
                id=_finding_id("PIPE-002"),
                rule_id="PIPE-002",
                name="Unsafe Remote Include",
                description=(
                    "Including pipeline configuration from a remote URL without "
                    "hash verification allows a compromised remote host to inject "
                    "arbitrary CI commands into your pipeline."
                ),
                severity=Severity.HIGH,
                category=Category.PIPELINE_INTEGRITY,
                location="global.include",
                evidence=f"include: remote: {url}",
                remediation=(
                    "Replace remote includes with local copies committed to your "
                    "repository, or use `include: project:` with a pinned `ref:` "
                    "pointing to a specific commit SHA. If remote is unavoidable, "
                    "implement a separate verification job using checksum comparison."
                ),
                compliance=compliance,
            ))

    return findings


def rule_pipe_003(pipeline: Pipeline) -> List[Finding]:
    """PIPE-003: Dangerous shell patterns."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.FETCH_AND_EXECUTE.iso),
        soc2=["CC6.1", "CC7.1"],
        nist=list(controls.FETCH_AND_EXECUTE.nist),
    )

    for location, script in pipeline.script_scopes():
        for line in script:
            for pattern, description in _DANGEROUS_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(
                        id=_finding_id("PIPE-003"),
                        rule_id="PIPE-003",
                        name="Dangerous Shell Pattern",
                        description=(
                            f"Detected {description} — this pattern executes "
                            "remotely-fetched code without integrity verification, "
                            "enabling arbitrary code execution if the remote resource "
                            "is compromised."
                        ),
                        severity=Severity.HIGH,
                        category=Category.PIPELINE_INTEGRITY,
                        location=location,
                        evidence=line.strip()[:200],
                        remediation=(
                            "Download the script first, verify its checksum against a "
                            "known-good value, then execute it. Example:\n"
                            "  curl -o install.sh https://example.com/install.sh\n"
                            "  echo 'abc123  install.sh' | sha256sum -c\n"
                            "  bash install.sh"
                        ),
                        compliance=compliance,
                    ))

    return findings


def rule_pipe_004(pipeline: Pipeline) -> List[Finding]:
    """PIPE-004: Unprotected deploy jobs (deploy with no environment block)."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.DEPLOY_GOVERNANCE.iso),
        soc2=["CC8.1", "CC6.1"],
        nist=list(controls.DEPLOY_GOVERNANCE.nist),
    )

    for job in pipeline.jobs:
        # Hidden jobs (name starts with `.`) are `extends:` templates, not
        # runnable on their own. Concrete jobs that extend them inherit the
        # check, so flagging the template is noise.
        if job.name.startswith("."):
            continue
        if not job.is_deploy_job():
            continue
        if job.environment is None:
            findings.append(Finding(
                id=_finding_id("PIPE-004"),
                rule_id="PIPE-004",
                name="Unprotected Deploy Job",
                description=(
                    "This job appears to deploy code but has no `environment:` "
                    "block. GitLab environment protection rules (approvals, "
                    "deployment freezes) only apply to jobs with a declared "
                    "environment. Without it, any pipeline run can deploy "
                    "unchecked."
                ),
                severity=Severity.HIGH,
                category=Category.PIPELINE_INTEGRITY,
                location=job.name,
                evidence=f"Job '{job.name}' deploys without an environment block",
                remediation=(
                    "Add an `environment:` block to this job and configure "
                    "protection rules in GitLab Settings > Environments. "
                    "For production, enable required approvals."
                ),
                compliance=compliance,
            ))

    return findings


def rule_pipe_005(pipeline: Pipeline) -> List[Finding]:
    """PIPE-005: a security scan whose failure does not stop the pipeline.

    Not reported: a job that hands a security report to GitLab (see
    `_result_goes_to_gitlab`)."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.SCAN_NOT_ENFORCED.iso),
        soc2=["CC7.1", "CC8.1"],
        nist=list(controls.SCAN_NOT_ENFORCED.nist),
    )
    for location, evidence, how, fix, by_name in _ignored_checks(pipeline, "scan"):
        name, description, remediation = text.ignored_check(
            "scan", location, how, fix, text.GITLAB, by_name,
        )
        findings.append(Finding(
            id=_finding_id("PIPE-005"),
            rule_id="PIPE-005",
            name=name,
            description=description,
            severity=Severity.MEDIUM,
            category=Category.PIPELINE_INTEGRITY,
            location=location,
            evidence=evidence,
            remediation=remediation,
            compliance=compliance,
        ))
    return findings


def rule_pipe_006(pipeline: Pipeline) -> List[Finding]:
    """PIPE-006: a test whose failure does not stop the pipeline."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.TEST_NOT_ENFORCED.iso),
        soc2=["CC8.1"],
        nist=list(controls.TEST_NOT_ENFORCED.nist),
    )
    for location, evidence, how, fix, by_name in _ignored_checks(pipeline, "test"):
        name, description, remediation = text.ignored_check(
            "test", location, how, fix, text.GITLAB, by_name,
        )
        findings.append(Finding(
            id=_finding_id("PIPE-006"),
            rule_id="PIPE-006",
            name=name,
            description=description,
            severity=Severity.LOW,
            category=Category.PIPELINE_INTEGRITY,
            location=location,
            evidence=evidence,
            remediation=remediation,
            compliance=compliance,
        ))
    return findings


def rule_pipe_007(pipeline: Pipeline) -> List[Finding]:
    """PIPE-007: SSH with the host key check turned off."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.HOST_NOT_VERIFIED.iso),
        soc2=["CC6.6", "CC6.7"],
        nist=list(controls.HOST_NOT_VERIFIED.nist),
    )
    for location, line, facts in script_facts(pipeline).lines:
        if not facts.ssh_no_host_check:
            continue
        name, description, remediation = text.ssh_no_host_check(
            facts.ssh_no_host_check, text.GITLAB,
        )
        findings.append(Finding(
            id=_finding_id("PIPE-007"),
            rule_id="PIPE-007",
            name=name,
            description=description,
            severity=Severity.MEDIUM,
            category=Category.PIPELINE_INTEGRITY,
            location=location,
            evidence=line[:200],
            remediation=remediation,
            compliance=compliance,
        ))
    # The same setting can be given once in `variables:` and never appear
    # in a script: `ANSIBLE_HOST_KEY_CHECKING: "False"`, or a
    # `GIT_SSH_COMMAND` that carries the option.
    scopes = [("global.variables", pipeline.variables)]
    scopes += [(job.name, job.variables) for job in pipeline.jobs]
    for location, variables in scopes:
        for key, value in variables.items():
            setting = ssh_host_check_disabled(f"{key}={value}")
            if not setting:
                continue
            name, description, remediation = text.ssh_no_host_check(setting, text.GITLAB)
            findings.append(Finding(
                id=_finding_id("PIPE-007"),
                rule_id="PIPE-007",
                name=name,
                description=description,
                severity=Severity.MEDIUM,
                category=Category.PIPELINE_INTEGRITY,
                location=location,
                evidence=f"{key}: {value}"[:200],
                remediation=remediation,
                compliance=compliance,
            ))
    return findings


# ---------------------------------------------------------------------------
# IAM — Identity & Access
# ---------------------------------------------------------------------------

def rule_iam_001(pipeline: Pipeline) -> List[Finding]:
    """IAM-001: Hardcoded secrets in variables."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.SECRET.iso),
        soc2=["CC6.1", "CC6.7"],
        nist=list(controls.SECRET.nist),
    )

    def check_vars(variables: dict, location: str) -> None:
        for key, value in variables.items():
            if not value:
                continue
            if _SECRET_KEY_RE.search(key) and _SECRET_VALUE_RE.match(value):
                # Mask most of the value in evidence
                masked = value[:4] + "****" if len(value) > 4 else "****"
                findings.append(Finding(
                    id=_finding_id("IAM-001"),
                    rule_id="IAM-001",
                    name="Hardcoded Secret in Variable",
                    description=(
                        f"Variable `{key}` appears to contain a hardcoded secret "
                        "value. Secrets in YAML files are exposed in version "
                        "control history, pipeline logs, and to any user with "
                        "repository read access."
                    ),
                    severity=Severity.CRITICAL,
                    category=Category.IDENTITY_ACCESS,
                    location=location,
                    evidence=f"{key}: {masked}",
                    remediation=(
                        f"Remove `{key}` from the YAML file. Store it as a "
                        "masked, protected CI/CD variable in GitLab "
                        "(Settings > CI/CD > Variables) and reference it as "
                        f"`${key}`. Rotate the exposed secret immediately."
                    ),
                    compliance=compliance,
                ))

    check_vars(pipeline.variables, "global.variables")
    for job in pipeline.jobs:
        check_vars(job.variables, f"{job.name}.variables")

    return findings


def rule_iam_002(pipeline: Pipeline) -> List[Finding]:
    """IAM-002: Unrestricted CI_JOB_TOKEN usage."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.PERMISSIONS.iso),
        soc2=["CC6.2", "CC6.3"],
        nist=list(controls.PERMISSIONS.nist),
    )

    token_pattern = re.compile(r"\$CI_JOB_TOKEN", re.I)

    for location, script in pipeline.script_scopes():
        for line in script:
            if token_pattern.search(line):
                # Check if it's used in a risky way (not just cloning self)
                if re.search(r"(curl|wget|npm|pip|docker login|helm|aws)", line, re.I):
                    findings.append(Finding(
                        id=_finding_id("IAM-002"),
                        rule_id="IAM-002",
                        name="Unrestricted CI_JOB_TOKEN Usage",
                        description=(
                            "`$CI_JOB_TOKEN` is being passed to an external tool. "
                            "If the runner is compromised, the token can be "
                            "exfiltrated and used to authenticate to your GitLab "
                            "instance with job-level permissions."
                        ),
                        severity=Severity.MEDIUM,
                        category=Category.IDENTITY_ACCESS,
                        location=location,
                        evidence=line.strip()[:200],
                        remediation=(
                            "Review whether `$CI_JOB_TOKEN` scope is minimal for "
                            "this operation. Enable the CI_JOB_TOKEN allowlist "
                            "(Settings > CI/CD > Token Access) to restrict which "
                            "projects can use the token. Consider scoped deploy "
                            "tokens for specific operations."
                        ),
                        compliance=compliance,
                    ))

    return findings


def rule_iam_003(pipeline: Pipeline) -> List[Finding]:
    """IAM-003: Sensitive variables not marked as masked/protected."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.SECRET.iso),
        soc2=["CC6.1", "CC6.7"],
        nist=list(controls.SECRET.nist),
    )

    # This check applies to variables that LOOK sensitive but have plain-text
    # values (not referencing GitLab protected variables). If the value doesn't
    # look like an env-var reference, it wasn't set as a protected variable.
    def check_vars(variables: dict, location: str) -> None:
        for key, value in variables.items():
            if not value:
                continue
            if _SECRET_KEY_RE.search(key):
                # If the value is a plain reference like $VAR_NAME, that's OK
                # If it's a literal value that looks sensitive, flag it
                if not re.match(r"^\$[A-Z_][A-Z0-9_]*$", value.strip()):
                    findings.append(Finding(
                        id=_finding_id("IAM-003"),
                        rule_id="IAM-003",
                        name="Sensitive Variable May Not Be Masked",
                        description=(
                            f"Variable `{key}` has a name suggesting sensitive "
                            "content but is defined in the YAML rather than as a "
                            "masked GitLab CI variable. Values in YAML are visible "
                            "in repository history and pipeline configuration."
                        ),
                        severity=Severity.MEDIUM,
                        category=Category.IDENTITY_ACCESS,
                        location=location,
                        evidence=f"Variable name: {key}",
                        remediation=(
                            "Move this variable to GitLab CI/CD Settings > Variables "
                            "with 'Masked' and 'Protected' flags enabled. This "
                            "prevents the value appearing in job logs."
                        ),
                        compliance=compliance,
                    ))

    check_vars(pipeline.variables, "global.variables")
    for job in pipeline.jobs:
        check_vars(job.variables, f"{job.name}.variables")

    return findings


def rule_iam_004(pipeline: Pipeline) -> List[Finding]:
    """IAM-004: registry login with the password as a command-line argument.

    Medium for a password from a variable, Low for the job's own token
    (`$CI_JOB_TOKEN`), Critical for a password written in the file. A
    login to a registry on `localhost` is not reported."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.SECRET.iso),
        soc2=["CC6.1", "CC6.7"],
        nist=list(controls.SECRET.nist),
    )
    for location, _, facts in script_facts(pipeline).lines:
        if not facts.password:
            continue
        name, severity, description, remediation = text.registry_password(
            facts.password, text.GITLAB,
        )
        findings.append(Finding(
            id=_finding_id("IAM-004"),
            rule_id="IAM-004",
            name=name,
            description=description,
            severity=severity,
            category=Category.IDENTITY_ACCESS,
            location=location,
            evidence=facts.password.evidence,
            remediation=remediation,
            compliance=compliance,
        ))
    return findings


# ---------------------------------------------------------------------------
# RUN — Runner Security
# ---------------------------------------------------------------------------

def rule_run_001(pipeline: Pipeline) -> List[Finding]:
    """RUN-001: Shell executor indicators."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.RUNNER_ISOLATION.iso),
        soc2=["CC6.1", "CC6.6"],
        nist=list(controls.RUNNER_ISOLATION.nist),
    )

    shell_tag_re = re.compile(r"\bshell\b", re.I)

    for job in pipeline.jobs:
        for tag in job.tags:
            if shell_tag_re.search(tag):
                findings.append(Finding(
                    id=_finding_id("RUN-001"),
                    rule_id="RUN-001",
                    name="Shell Executor Runner",
                    description=(
                        "Job targets a runner with a 'shell' tag, indicating a "
                        "shell executor. Shell executors run directly on the host "
                        "OS without isolation — a compromised job can access host "
                        "files, environment variables, and other jobs' artifacts."
                    ),
                    severity=Severity.HIGH,
                    category=Category.RUNNER_SECURITY,
                    location=job.name,
                    evidence=f"tags: {job.tags}",
                    remediation=(
                        "Migrate to Docker or Kubernetes executors which provide "
                        "job isolation. If shell executor is required, ensure the "
                        "runner user has minimal OS privileges and each runner "
                        "serves only one project."
                    ),
                    compliance=compliance,
                ))

    return findings


def rule_run_002(pipeline: Pipeline) -> List[Finding]:
    """RUN-002: Privileged Docker mode (docker:dind without restrictions)."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.PRIVILEGED_CONTAINER.iso),
        soc2=["CC6.1", "CC6.6"],
        nist=list(controls.PRIVILEGED_CONTAINER.nist),
    )

    dind_pattern = re.compile(r"docker:.*dind", re.I)
    privileged_pattern = re.compile(r"--privileged", re.I)

    def check_job(job: Job) -> None:
        has_dind = any(dind_pattern.search(s) for s in job.services)
        has_privileged = any(privileged_pattern.search(line) for line in job.all_scripts())

        if has_dind:
            findings.append(Finding(
                id=_finding_id("RUN-002"),
                rule_id="RUN-002",
                name="Privileged Docker-in-Docker",
                description=(
                    "This job uses `docker:dind` (Docker-in-Docker), which "
                    "typically requires the runner to be configured with "
                    "`privileged = true`. A privileged container can escape to "
                    "the host, compromising all other workloads on the runner."
                ),
                severity=Severity.HIGH,
                category=Category.RUNNER_SECURITY,
                location=job.name,
                evidence=f"services: {[s for s in job.services if dind_pattern.search(s)]}",
                remediation=(
                    "Replace docker:dind with Kaniko, Buildah, or Podman for "
                    "rootless container builds. If docker:dind is unavoidable, "
                    "ensure the runner is on a dedicated node with no other "
                    "workloads and the runner `privileged` flag is narrowly scoped."
                ),
                compliance=compliance,
            ))

        if has_privileged and not has_dind:
            findings.append(Finding(
                id=_finding_id("RUN-002"),
                rule_id="RUN-002",
                name="Privileged Container Flag",
                description=(
                    "A script uses `--privileged` flag when running a container, "
                    "granting the container full host capabilities."
                ),
                severity=Severity.HIGH,
                category=Category.RUNNER_SECURITY,
                location=job.name,
                evidence=next(
                    line.strip()[:200] for line in job.all_scripts()
                    if privileged_pattern.search(line)
                ),
                remediation=(
                    "Remove the `--privileged` flag. Use specific Linux capabilities "
                    "(`--cap-add`) only for what is actually required."
                ),
                compliance=compliance,
            ))

    # Pipeline-wide `services:` (top level or under `default:`) apply to
    # every job that sets none of its own. Up to v0.12.1 only `job.services`
    # was read, so Docker-in-Docker declared once for the whole pipeline
    # was not reported at all. It is reported once here, not per job.
    global_dind = [s for s in pipeline.services if dind_pattern.search(s)]
    if global_dind:
        block = (
            "under `default:`"
            if isinstance(pipeline.default, dict) and pipeline.default.get("services")
            else "at the top level of the file"
        )
        findings.append(Finding(
            id=_finding_id("RUN-002"),
            rule_id="RUN-002",
            name="Privileged Docker-in-Docker",
            description=(
                "The pipeline declares `docker:dind` (Docker-in-Docker) as a "
                f"service for every job, in `services:` {block}. "
                "It typically requires the runner to be configured with "
                "`privileged = true`. A privileged container can escape to "
                "the host, compromising all other workloads on the runner. "
                "Every job that does not set its own `services:` gets it, "
                "including jobs that build nothing."
            ),
            severity=Severity.HIGH,
            category=Category.RUNNER_SECURITY,
            location="global.services",
            evidence="services: " + ", ".join(global_dind),
            remediation=(
                "Replace docker:dind with Kaniko, Buildah, or Podman for "
                "rootless container builds. If docker:dind is unavoidable, "
                "declare it only on the jobs that build images, and ensure "
                "the runner is on a dedicated node with no other workloads."
            ),
            compliance=compliance,
        ))

    for location, script in (
        ("global.before_script", pipeline.before_script),
        ("global.after_script", pipeline.after_script),
    ):
        flagged = next((line for line in script if privileged_pattern.search(line)), None)
        if flagged:
            findings.append(Finding(
                id=_finding_id("RUN-002"),
                rule_id="RUN-002",
                name="Privileged Container Flag",
                description=(
                    "A script that every job runs uses `--privileged` flag "
                    "when running a container, granting the container full "
                    "host capabilities."
                ),
                severity=Severity.HIGH,
                category=Category.RUNNER_SECURITY,
                location=location,
                evidence=flagged.strip()[:200],
                remediation=(
                    "Remove the `--privileged` flag. Use specific Linux capabilities "
                    "(`--cap-add`) only for what is actually required."
                ),
                compliance=compliance,
            ))

    for job in pipeline.jobs:
        check_job(job)

    return findings


def rule_run_003(pipeline: Pipeline) -> List[Finding]:
    """RUN-003: Shared runner usage."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.RUNNER_ISOLATION.iso),
        soc2=["CC6.1", "CC6.6"],
        nist=list(controls.RUNNER_ISOLATION.nist),
    )

    shared_tag_re = re.compile(
        r"\b(shared|saas-linux|saas-macos|saas-windows|gitlab-org-docker)\b", re.I
    )

    def _job_handles_secrets(job: Job) -> bool:
        """Heuristic: job is in scope for secret material at runtime."""
        if job.secrets or job.id_tokens:
            return True
        for key in job.variables.keys():
            if _SECRET_KEY_RE.search(key):
                return True
        return False

    default_tags = pipeline.default_tags()

    for job in pipeline.jobs:
        # Hidden template jobs are not runnable; skip.
        if job.name.startswith("."):
            continue
        sensitive = job.is_deploy_job() or job.targets_production() or _job_handles_secrets(job)
        # A job with no `tags:` of its own runs with `default: tags:`.
        # Up to v0.12.1 those were not read, and a sensitive job that got
        # dedicated runners from `default:` was reported as untagged.
        tags = job.tags
        inherited = False
        if not tags and default_tags:
            tags, inherited = default_tags, True
        if inherited and not sensitive:
            # Shared runners for every job, by default, are reported on
            # the jobs where that matters, not on each build and lint job.
            continue
        if not tags:
            # Only flag missing-tags as a finding when the job is sensitive
            # (deploys, prod-targeting, or handles secret material). Untagged
            # build/test jobs on shared runners are normal and not a finding
            # in their own right — flagging them produced 10/10 false positives
            # on `good_pipeline.yml` (Phase A validation, 2026-04-23).
            if not sensitive:
                continue
            findings.append(Finding(
                id=_finding_id("RUN-003"),
                rule_id="RUN-003",
                name="Sensitive Job May Use Shared Runner",
                description=(
                    "This job deploys, targets production, or handles secret "
                    "material, but has no runner tags. Without tags it will be "
                    "picked up by any available runner including shared "
                    "runners that process jobs from multiple tenants."
                ),
                severity=Severity.MEDIUM,
                category=Category.RUNNER_SECURITY,
                location=job.name,
                evidence="tags: [] (no runner tags specified) on a sensitive job",
                remediation=(
                    "Add specific runner tags to target a dedicated runner. "
                    "Use group or project runners with appropriate isolation "
                    "rather than shared runners for sensitive jobs."
                ),
                compliance=compliance,
            ))
        else:
            for tag in tags:
                if shared_tag_re.search(tag):
                    findings.append(Finding(
                        id=_finding_id("RUN-003"),
                        rule_id="RUN-003",
                        name="Explicit Shared Runner Tag",
                        description=(
                            f"Tag `{tag}` explicitly targets shared runners. "
                            "Shared runners process jobs from multiple organisations, "
                            "making them higher-risk for sensitive workloads."
                        ),
                        severity=Severity.MEDIUM,
                        category=Category.RUNNER_SECURITY,
                        location=job.name,
                        evidence=f"tags: {tags}" + (" (from default: tags)" if inherited else ""),
                        remediation=(
                            "Use dedicated runners for jobs that handle secrets, "
                            "deploy to production, or process sensitive data."
                        ),
                        compliance=compliance,
                    ))

    return findings


_DIND_RE = re.compile(r"docker:.*dind", re.I)
# The Docker daemon's port without TLS. With TLS it is 2376.
_DOCKER_PLAIN_PORT_RE = re.compile(r"tcp://[^\s/:]+:2375\b")


def _docker_tls_off(variables: dict, service_args: Optional[List[str]] = None) -> Optional[str]:
    """The setting that turns TLS off for a `docker:dind` service."""
    if any(str(word).strip() == "--tls=false" for word in service_args or ()):
        return "command: --tls=false"
    if "DOCKER_TLS_CERTDIR" in variables and not str(variables["DOCKER_TLS_CERTDIR"]).strip():
        return 'DOCKER_TLS_CERTDIR: ""'
    host = str(variables.get("DOCKER_HOST", ""))
    if _DOCKER_PLAIN_PORT_RE.search(host):
        return f"DOCKER_HOST: {host}"
    return None


def rule_run_004(pipeline: Pipeline) -> List[Finding]:
    """RUN-004: Docker-in-Docker with TLS turned off.

    `docker:dind` makes TLS certificates by default and listens on 2376.
    `DOCKER_TLS_CERTDIR: ""` (or a `DOCKER_HOST` on port 2375) makes the
    daemon listen with no TLS and no authentication. RUN-002 reports the
    Docker-in-Docker service; this reports that its API is also open."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.PRIVILEGED_CONTAINER.iso),
        soc2=["CC6.1", "CC6.6"],
        nist=list(controls.PRIVILEGED_CONTAINER.nist),
    )

    def report(location: str, evidence: str) -> None:
        if evidence.startswith("DOCKER_HOST"):
            # This is the client's setting. It shows what the pipeline
            # expects of the daemon, not how the daemon is configured.
            what = (
                "The pipeline uses `docker:dind`, and its Docker client is "
                f"pointed at port 2375 (`{evidence}`), the daemon's port "
                "without TLS. A daemon that answers there has no encryption "
                "and no authentication."
            )
        else:
            what = (
                "The pipeline uses `docker:dind` and turns its TLS off "
                f"(`{evidence}`). The Docker daemon then listens on TCP port "
                "2375 with no encryption and no authentication."
            )
        findings.append(Finding(
            id=_finding_id("RUN-004"),
            rule_id="RUN-004",
            name="Docker-in-Docker With TLS Turned Off",
            description=(
                what + " Any process that can reach the service on the job "
                "network can give that daemon orders, and the daemon runs "
                "privileged."
            ),
            severity=Severity.MEDIUM,
            category=Category.RUNNER_SECURITY,
            location=location,
            evidence=evidence,
            remediation=(
                f"Turn TLS back on: remove `{evidence.removeprefix('command: ')}`, and set "
                "`DOCKER_TLS_CERTDIR: \"/certs\"` with `DOCKER_HOST: "
                "tcp://docker:2376`. The runner must also share the "
                "`/certs/client` volume with the job; GitLab's guide to "
                "Docker-in-Docker with TLS gives the runner settings for "
                "each executor. Better, build with Kaniko or Buildah, which "
                "need no Docker daemon."
            ),
            compliance=compliance,
        ))

    global_dind = any(_DIND_RE.search(s) for s in pipeline.services)

    def job_uses_dind(job: Job) -> bool:
        if job.services:
            return any(_DIND_RE.search(s) for s in job.services)
        return global_dind  # no services of its own: it gets the pipeline's

    # A job variable takes the place of a pipeline variable of the same
    # name, so each job that uses dind is judged on what it ends up with.
    # A setting that comes from the pipeline is reported once, there.
    pipeline_level: Optional[str] = None
    dind_jobs = [job for job in pipeline.jobs if job_uses_dind(job)]
    for job in dind_jobs:
        own = _docker_tls_off(job.variables, job.service_args) or _docker_tls_off(job.service_variables)
        if own:
            report(job.name, own)
            continue
        inherited_services = not job.services
        effective = {**pipeline.variables, **job.variables}
        off = _docker_tls_off(effective) or (
            inherited_services
            and (_docker_tls_off(pipeline.service_variables, pipeline.service_args))
        )
        if off:
            pipeline_level = pipeline_level or off
    if not dind_jobs and global_dind:
        # Only an include brings the jobs: judge the pipeline's own settings.
        pipeline_level = _docker_tls_off(pipeline.variables, pipeline.service_args) or _docker_tls_off(
            pipeline.service_variables
        )
    if pipeline_level:
        in_variables = pipeline_level.startswith(("DOCKER_TLS_CERTDIR", "DOCKER_HOST")) and (
            _docker_tls_off(pipeline.variables) == pipeline_level
        )
        report("global.variables" if in_variables else "global.services", pipeline_level)
    return findings


# ---------------------------------------------------------------------------
# ART — Artifact Handling
# ---------------------------------------------------------------------------

def rule_art_001(pipeline: Pipeline) -> List[Finding]:
    """ART-001: Artifacts without expiry."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.ARTIFACT_RETENTION.iso),
        soc2=["CC6.5", "A1.2"],
        nist=list(controls.ARTIFACT_RETENTION.nist),
    )

    for job in pipeline.jobs:
        if job.artifacts and not job.artifacts.expire_in:
            findings.append(Finding(
                id=_finding_id("ART-001"),
                rule_id="ART-001",
                name="Artifacts Without Expiry",
                description=(
                    "Job artifacts with no `expire_in` are kept indefinitely "
                    "(up to the instance maximum, typically 30 days). This can "
                    "accumulate sensitive build outputs, credentials baked into "
                    "binaries, or test data that should not be retained long-term."
                ),
                severity=Severity.MEDIUM,
                category=Category.ARTIFACT_HANDLING,
                location=job.name,
                evidence=f"artifacts: {{paths: {job.artifacts.paths}, expire_in: null}}",
                remediation=(
                    "Add `expire_in: 1 week` (or appropriate retention period) to "
                    "the artifacts block. Use `artifacts: reports:` for test "
                    "results which GitLab manages separately."
                ),
                compliance=compliance,
            ))

    return findings


def rule_art_002(pipeline: Pipeline) -> List[Finding]:
    """ART-002: Overly broad artifact paths."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.ARTIFACT_EXPOSURE.iso),
        soc2=["CC6.5"],
        nist=list(controls.ARTIFACT_EXPOSURE.nist),
    )

    broad_patterns = {
        "**/*": "captures entire workspace",
        "**": "captures entire workspace",
        ".": "captures current directory",
        "./": "captures current directory",
        "*": "captures all files in root",
    }

    for job in pipeline.jobs:
        if not job.artifacts:
            continue
        for path in job.artifacts.paths:
            if path.strip() in broad_patterns:
                findings.append(Finding(
                    id=_finding_id("ART-002"),
                    rule_id="ART-002",
                    name="Overly Broad Artifact Path",
                    description=(
                        f"Artifact path `{path}` ({broad_patterns[path.strip()]}) "
                        "captures far more than intended. This risks including "
                        "temporary credentials, `.env` files, private keys, or "
                        "other sensitive material in the artifact archive."
                    ),
                    severity=Severity.LOW,
                    category=Category.ARTIFACT_HANDLING,
                    location=job.name,
                    evidence=f"artifacts.paths: [{path}]",
                    remediation=(
                        "Specify exact artifact paths: the `dist/`, `build/`, or "
                        "specific output file paths your pipeline actually needs. "
                        "Avoid wildcards that span the entire workspace."
                    ),
                    compliance=compliance,
                ))

    return findings


def rule_art_003(pipeline: Pipeline) -> List[Finding]:
    """ART-003: No artifact integrity validation in pipeline."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.ARTIFACT_INTEGRITY.iso),
        soc2=["CC7.1"],
        nist=list(controls.ARTIFACT_INTEGRITY.nist),
    )

    # Check if any job generates checksums or signs artifacts
    integrity_patterns = re.compile(
        r"(sha256sum|sha512sum|md5sum|gpg --sign|cosign sign|sigstore|"
        r"openssl dgst|checksum|digest|intoto|slsa)",
        re.I,
    )

    all_scripts = [line for _, script in pipeline.script_scopes() for line in script]
    has_integrity_check = any(integrity_patterns.search(line) for line in all_scripts)

    if not has_integrity_check and pipeline.jobs:
        findings.append(Finding(
            id=_finding_id("ART-003"),
            rule_id="ART-003",
            name="No Artifact Integrity Validation",
            description=(
                "No pipeline job generates checksums, signatures, or provenance "
                "attestations for build artifacts. Without integrity validation, "
                "downstream consumers cannot verify that artifacts were produced "
                "by this pipeline and have not been tampered with."
            ),
            severity=Severity.LOW,
            category=Category.ARTIFACT_HANDLING,
            location="global",
            evidence="No sha256sum, gpg, cosign, or sigstore usage found",
            remediation=(
                "Add a post-build job that generates SHA256 checksums: "
                "`sha256sum dist/* > checksums.sha256` "
                "or use Cosign/Sigstore for keyless signing. "
                "Consider generating SLSA provenance attestations."
            ),
            compliance=compliance,
        ))

    return findings


def rule_art_004(pipeline: Pipeline) -> List[Finding]:
    """ART-004: an image that is only ever pushed with a mutable tag."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.MUTABLE_RELEASE_TAG.iso),
        soc2=["CC8.1"],
        nist=list(controls.MUTABLE_RELEASE_TAG.nist),
    )
    pushes = [
        (location, line, image)
        for location, line, facts in script_facts(pipeline).lines
        for image in facts.pushes
    ]
    for location, line, image in mutable_only(pushes, MUTABLE_TAGS, pipeline.variables):
        name, description, remediation = text.mutable_tag_only(image, text.GITLAB)
        findings.append(Finding(
            id=_finding_id("ART-004"),
            rule_id="ART-004",
            name=name,
            description=description,
            severity=Severity.MEDIUM,
            category=Category.ARTIFACT_HANDLING,
            location=location,
            evidence=line[:200],
            remediation=remediation,
            compliance=compliance,
        ))
    return findings


# ---------------------------------------------------------------------------
# DEP — Deployment Governance
# ---------------------------------------------------------------------------

def rule_dep_001(pipeline: Pipeline) -> List[Finding]:
    """DEP-001: Direct-to-production without any approval gate."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.DEPLOY_GOVERNANCE.iso),
        soc2=["CC8.1", "CC7.1"],
        nist=list(controls.DEPLOY_GOVERNANCE.nist),
    )

    # Build a lookup to check if any needed job has a manual gate
    job_lookup = {j.name: j for j in pipeline.jobs}

    def _needs_has_manual_gate(job: "Job") -> bool:
        """True if any job in the needs chain has when: manual."""
        for need in job.needs:
            needed_name = need if isinstance(need, str) else (need.get("job", "") if isinstance(need, dict) else "")
            needed_job = job_lookup.get(needed_name)
            if needed_job and needed_job.has_manual_gate():
                return True
        return False

    for job in pipeline.jobs:
        if not job.targets_production():
            continue
        if job.has_manual_gate() or _needs_has_manual_gate(job):
            continue
        if not job.has_manual_gate():
            findings.append(Finding(
                id=_finding_id("DEP-001"),
                rule_id="DEP-001",
                name="Direct-to-Production Without Approval",
                description=(
                    f"Job `{job.name}` deploys to a production environment "
                    "automatically without a manual approval gate. Any passing "
                    "pipeline will deploy to production — including pipelines "
                    "triggered by force-pushed commits or compromised branches."
                ),
                severity=Severity.HIGH,
                category=Category.DEPLOYMENT_GOVERNANCE,
                location=job.name,
                evidence=(
                    f"environment: {job.environment.name if job.environment else 'production'}, "
                    f"when: {job.when}"
                ),
                remediation=(
                    "Add `when: manual` to require human approval before deploying "
                    "to production. Configure GitLab Environment Protection rules "
                    "(Settings > Environments) with required approvers. "
                    "Consider a separate approval job in the pipeline."
                ),
                compliance=compliance,
            ))

    return findings


def rule_dep_002(pipeline: Pipeline) -> List[Finding]:
    """DEP-002: Missing environment protection (deploy without environment block)."""
    # Covered by PIPE-004, but DEP-002 focuses on the governance aspect
    # i.e. jobs that deploy to production by name without environment: block
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.DEPLOY_GOVERNANCE.iso),
        soc2=["CC8.1"],
        nist=list(controls.DEPLOY_GOVERNANCE.nist),
    )

    prod_name_re = re.compile(r"(deploy.?prod|release.?prod|push.?prod|prod.?deploy)", re.I)

    for job in pipeline.jobs:
        if prod_name_re.search(job.name) and not job.environment:
            findings.append(Finding(
                id=_finding_id("DEP-002"),
                rule_id="DEP-002",
                name="Production Deploy Without Environment Block",
                description=(
                    f"Job `{job.name}` appears to deploy to production based on "
                    "its name, but lacks an `environment:` declaration. GitLab "
                    "environment protections (approval requirements, deployment "
                    "freezes) only apply when an environment is declared."
                ),
                severity=Severity.HIGH,
                category=Category.DEPLOYMENT_GOVERNANCE,
                location=job.name,
                evidence="Job name suggests production deploy, environment: null",
                remediation=(
                    "Add `environment: name: production` to this job and configure "
                    "deployment protection in GitLab's Environment settings."
                ),
                compliance=compliance,
            ))

    return findings


def rule_dep_003(pipeline: Pipeline) -> List[Finding]:
    """DEP-003: No manual gate anywhere for production deploys."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.DEPLOY_GOVERNANCE.iso),
        soc2=["CC8.1", "CC7.2"],
        nist=list(controls.DEPLOY_GOVERNANCE.nist),
    )

    prod_jobs = pipeline.get_production_jobs()
    if not prod_jobs:
        return findings

    has_any_manual_gate = any(j.has_manual_gate() for j in prod_jobs)
    if not has_any_manual_gate:
        # Report on the first production job as representative
        job = prod_jobs[0]
        findings.append(Finding(
            id=_finding_id("DEP-003"),
            rule_id="DEP-003",
            name="No Manual Approval Gate for Production",
            description=(
                "Pipeline has production deployment jobs but none require manual "
                "approval. Automated production deploys mean any code that passes "
                "tests reaches production without human review — critical for "
                "regulated environments and change management compliance."
            ),
            severity=Severity.HIGH,
            category=Category.DEPLOYMENT_GOVERNANCE,
            location=job.name,
            evidence=f"Production jobs: {[j.name for j in prod_jobs]}, none have when: manual",
            remediation=(
                "Add a manual approval step before any production deployment. "
                "Either set `when: manual` on the deploy job itself, or add "
                "a dedicated `approve-production` job that must be triggered "
                "manually and that the deploy job `needs:`."
            ),
            compliance=compliance,
        ))

    return findings


# ---------------------------------------------------------------------------
# SC — Supply Chain
# ---------------------------------------------------------------------------

def rule_sc_001(pipeline: Pipeline) -> List[Finding]:
    """SC-001: External script execution (download and execute pattern)."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.FETCH_AND_EXECUTE.iso),
        soc2=["CC6.6", "CC7.1"],
        nist=list(controls.FETCH_AND_EXECUTE.nist),
    )

    # More expansive check than PIPE-003 — catches download-then-execute
    exec_patterns = [
        re.compile(r"(curl|wget)\s+.*-[oO]\s+\S+.*&&.*\s(ba?sh|sh|python|ruby|node)\s+\S+", re.I),
        re.compile(r"pip\s+install\s+.*--index-url\s+(?!https://pypi\.org)", re.I),
        re.compile(r"npm\s+install\s+.*--registry\s+(?!https://registry\.npmjs\.org)", re.I),
        re.compile(r"gem\s+install\s+.*--source\s+(?!https://rubygems\.org)", re.I),
        re.compile(r"(curl|wget)\s+.*\|\s*(sudo\s+)?(ba?sh|sh)", re.I),
    ]

    for location, script in pipeline.script_scopes():
        for line in script:
            for pattern in exec_patterns:
                if pattern.search(line):
                    findings.append(Finding(
                        id=_finding_id("SC-001"),
                        rule_id="SC-001",
                        name="External Script Execution",
                        description=(
                            "Pipeline downloads and executes external scripts without "
                            "integrity verification. A supply chain attacker who "
                            "compromises the hosting server can replace the script "
                            "and execute arbitrary code in your pipeline."
                        ),
                        severity=Severity.HIGH,
                        category=Category.SUPPLY_CHAIN,
                        location=location,
                        evidence=line.strip()[:200],
                        remediation=(
                            "Pin the external script by committing it to your "
                            "repository. If you must download it, verify its "
                            "SHA256 checksum before execution. For package "
                            "managers, use a private registry proxy with curated "
                            "packages."
                        ),
                        compliance=compliance,
                    ))

    return findings


def rule_sc_002(pipeline: Pipeline) -> List[Finding]:
    """SC-002: Unverified external includes."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.THIRD_PARTY_CODE.iso),
        soc2=["CC6.6", "CC6.1"],
        nist=list(controls.THIRD_PARTY_CODE.nist),
    )

    for inc in pipeline.includes:
        if not isinstance(inc, dict):
            continue
        # project includes should have a ref pinned to a commit SHA
        if "project" in inc:
            ref = inc.get("ref", "")
            # A commit SHA is 40 hex chars; branch names are risky
            if ref and not re.match(r"^[0-9a-f]{40}$", str(ref)):
                findings.append(Finding(
                    id=_finding_id("SC-002"),
                    rule_id="SC-002",
                    name="Project Include Not Pinned to Commit SHA",
                    description=(
                        f"Include from project `{inc.get('project')}` uses "
                        f"ref `{ref}` (a branch name) rather than a commit "
                        "SHA. If that branch is compromised or force-pushed, "
                        "the included pipeline configuration changes silently."
                    ),
                    severity=Severity.HIGH,
                    category=Category.SUPPLY_CHAIN,
                    location="global.include",
                    evidence=f"include: project: {inc.get('project')}, ref: {ref}",
                    remediation=(
                        "Change `ref:` to the full 40-character commit SHA of "
                        "the version you have reviewed. Update it deliberately "
                        "when you want to consume new changes."
                    ),
                    compliance=compliance,
                ))

    return findings


def rule_sc_003(pipeline: Pipeline) -> List[Finding]:
    """SC-003: No dependency scanning stage."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.NO_DEPENDENCY_SCANNING.iso),
        soc2=["CC6.6", "CC7.1"],
        nist=list(controls.NO_DEPENDENCY_SCANNING.nist),
    )

    # Include-only manifests (root file is just `include:` directives) parse
    # to zero jobs locally; we can't see what the included files do, so
    # firing SC-003 here is unreliable noise. Match ART-003's pattern.
    if not pipeline.jobs:
        return findings

    scan_keywords = re.compile(
        r"(dependency.scan|dep.scan|sca\b|software.composition|"
        r"trivy|grype|syft|snyk|retire\.js|audit|owasp.dep|gemnasium)",
        re.I,
    )

    all_text = " ".join(
        [j.name for j in pipeline.jobs]
        + pipeline.stages
        + [line for _, script in pipeline.script_scopes() for line in script]
        + [pipeline.include_text()]
    )

    if not scan_keywords.search(all_text):
        findings.append(Finding(
            id=_finding_id("SC-003"),
            rule_id="SC-003",
            name="No Dependency Scanning",
            description=(
                "Pipeline has no dependency scanning stage. Vulnerable or "
                "malicious third-party packages in your dependency tree are "
                "the most common supply chain attack vector. Without scanning, "
                "known CVEs go undetected until exploitation."
            ),
            severity=Severity.MEDIUM,
            category=Category.SUPPLY_CHAIN,
            location="global",
            evidence="No dependency scanning tool detected in pipeline",
            remediation=(
                "Add a dependency scanning stage. Options:\n"
                "- GitLab built-in: include the SAST/Dependency-Scanning template\n"
                "- Trivy: `trivy fs --security-checks vuln .`\n"
                "- Snyk: `snyk test`\n"
                "- npm audit / pip-audit / bundler-audit"
            ),
            compliance=compliance,
        ))

    return findings


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

RULES: List[RuleFunc] = [
    # Pipeline Integrity
    rule_pipe_001,
    rule_pipe_002,
    rule_pipe_003,
    rule_pipe_004,
    rule_pipe_005,
    rule_pipe_006,
    rule_pipe_007,
    # Identity & Access
    rule_iam_001,
    rule_iam_002,
    rule_iam_003,
    rule_iam_004,
    # Runner Security
    rule_run_001,
    rule_run_002,
    rule_run_003,
    rule_run_004,
    # Artifact Handling
    rule_art_001,
    rule_art_002,
    rule_art_003,
    rule_art_004,
    # Deployment Governance
    rule_dep_001,
    rule_dep_002,
    rule_dep_003,
    # Supply Chain
    rule_sc_001,
    rule_sc_002,
    rule_sc_003,
]
