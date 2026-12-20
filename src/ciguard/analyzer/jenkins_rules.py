"""
Jenkins Declarative Pipeline security rules (v0.4).

These mirror the GitLab CI / GHA rule families but operate on the
`Jenkinsfile` model. Rule IDs are namespaced with a `JKN-` prefix.

v0.4 ruleset (cross-platform analogues in parens):

    JKN-PIPE-001  Unpinned `agent { docker { image '...' } }`        (cf. PIPE-001 / GHA-PIPE-001)
    JKN-IAM-001   Hardcoded secret-like value in `environment`       (cf. IAM-001  / GHA-IAM-001)
    JKN-RUN-001   Unconstrained `agent any` at top level              (cf. RUN-002)
    JKN-RUN-002   Privileged docker agent (`args '--privileged'`)     (cf. RUN-002 / GHA-RUN-002)
    JKN-SC-001    Dangerous shell pattern in `sh`/`bat`/`pwsh`        (cf. PIPE-003 / GHA-SC-001)
    JKN-SC-002    Dynamic-Groovy `script { }` block inside steps      (Jenkins-specific)
    JKN-LIB-001   Shared-library delegation (coverage-gap signal)     (Jenkins-specific, v0.4.1)

Deployment:

    JKN-DEP-001   Release stage that no `input` step comes before      (cf. DEP-001 / GHA-DEP-001)

Weaknesses with a rule on all three platforms (the table is in `rules.py`):

    JKN-PIPE-002  Security scan result ignored             (PIPE-005 / GHA-PIPE-006)
    JKN-PIPE-003  Test result ignored                      (PIPE-006 / GHA-PIPE-007)
    JKN-PIPE-004  SSH host identity not checked            (PIPE-007 / GHA-PIPE-008)
    JKN-IAM-002   Registry password on the command line    (IAM-004 / GHA-IAM-007)
    JKN-ART-001   Image pushed with a mutable tag only     (ART-004 / GHA-ART-001)

Roadmap (no ID yet):
    a `withCredentials` block whose body echoes the binding
"""
from __future__ import annotations

import re
from typing import Callable, List

from ..models.jenkinsfile import Agent, EnvBinding, Jenkinsfile, Stage
from .. import compliance as controls
from ..models.pipeline import (
    Category,
    ComplianceMapping,
    Finding,
    Severity,
)
from .rules import (
    _DANGEROUS_PATTERNS,
    _SECRET_KEY_RE,
    _SECRET_VALUE_RE,
    _finding_id,
    _image_is_pinned,
)
from . import finding_text as text
from .sca.image_extractor import MUTABLE_TAGS
from .script_patterns import mutable_only, split_ref, ssh_host_check_disabled
from .script_scopes import script_facts


JenkinsRuleFunc = Callable[[Jenkinsfile], List[Finding]]


# ---------------------------------------------------------------------------
# JKN-PIPE-001 — Unpinned Docker agent image
# ---------------------------------------------------------------------------

def rule_jkn_pipe_001(jf: Jenkinsfile) -> List[Finding]:
    """Top-level or per-stage `agent { docker { image '…' } }` without a
    pinned tag or SHA digest. Same threat as PIPE-001/GHA-PIPE-001 — the
    runtime environment can drift silently between runs."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.UNPINNED_IMAGE.iso),
        soc2=["CC8.1", "CC7.1"],
        nist=list(controls.UNPINNED_IMAGE.nist),
    )

    def check(agent: Agent, location: str) -> None:
        if agent.kind not in ("docker", "dockerfile", "kubernetes"):
            return
        if not agent.image:
            return
        if _image_is_pinned(agent.image):
            return
        findings.append(Finding(
            id=_finding_id("JKN-PIPE-001"),
            rule_id="JKN-PIPE-001",
            name="Unpinned Container Agent Image",
            description=(
                f"Agent at `{location}` runs in container `{agent.image}` "
                "which is not pinned to an immutable digest. The base image "
                "can be replaced upstream without changing the Jenkinsfile."
            ),
            severity=Severity.HIGH,
            category=Category.PIPELINE_INTEGRITY,
            location=location,
            evidence=f"agent docker image: {agent.image}",
            remediation=(
                "Pin to a digest: `image 'ghcr.io/org/image@sha256:<digest>'`. "
                "Bare or `:latest` tags allow upstream changes to alter the build."
            ),
            compliance=compliance,
        ))

    if jf.agent:
        check(jf.agent, "pipeline.agent")
    for stage in jf.stages:
        if stage.agent:
            check(stage.agent, f"stage[{stage.name}].agent")
        for sub in stage.parallel_stages:
            if sub.agent:
                check(sub.agent, f"stage[{stage.name}].parallel[{sub.name}].agent")

    # An image that a shell step starts (`docker run aquasec/trivy:latest`)
    # is the same weakness as one in an `agent { docker { ... } }` block.
    for location, image in script_facts(jf).images:
        if _image_is_pinned(image):
            continue
        findings.append(Finding(
            id=_finding_id("JKN-PIPE-001"),
            rule_id="JKN-PIPE-001",
            name="Unpinned Container Image in Script",
            description=(
                f"A command in a shell step runs or pulls the image "
                f"`{image}`, which has no digest and no fixed version tag. "
                "The step runs whatever that name points at on the day."
            ),
            severity=Severity.HIGH,
            category=Category.PIPELINE_INTEGRITY,
            location=location,
            evidence=f"script image: {image}",
            remediation=(
                "Pin the image in the command: "
                f"`{split_ref(image)[0]}@sha256:<digest>`."
            ),
            compliance=compliance,
        ))

    return findings


# ---------------------------------------------------------------------------
# JKN-IAM-001 — Hardcoded secret in environment block
# ---------------------------------------------------------------------------

def rule_jkn_iam_001(jf: Jenkinsfile) -> List[Finding]:
    """`environment { API_TOKEN = 'literal' }` with a secret-shaped key
    AND a literal (non-`credentials(…)`) value. The Jenkins-correct
    pattern is `KEY = credentials('id')`, which references a Credential
    Provider entry; literals end up checked into source control."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.SECRET.iso),
        soc2=["CC6.1", "CC6.7"],
        nist=list(controls.SECRET.nist),
    )

    def check(binding: EnvBinding, location: str) -> None:
        if binding.source != "literal":
            return
        if not _SECRET_KEY_RE.search(binding.key):
            return
        if not _SECRET_VALUE_RE.match(binding.value):
            return
        findings.append(Finding(
            id=_finding_id("JKN-IAM-001"),
            rule_id="JKN-IAM-001",
            name="Hardcoded Secret in Environment Block",
            description=(
                f"`environment` binding `{binding.key}` at `{location}` is "
                "set to a literal value that pattern-matches a secret. "
                "Anyone with read access to the repo can see it."
            ),
            severity=Severity.CRITICAL,
            category=Category.IDENTITY_ACCESS,
            location=location,
            evidence=f"{binding.key} = '<redacted, {len(binding.value)} chars>'",
            remediation=(
                "Replace the literal with a Jenkins Credentials reference: "
                f"`{binding.key} = credentials('<credential-id>')`. Store "
                "the actual value in Manage Jenkins → Credentials, scoped "
                "to the smallest folder/job that needs it."
            ),
            compliance=compliance,
        ))

    for b in jf.environment:
        check(b, "pipeline.environment")
    for stage in jf.stages:
        for b in stage.environment:
            check(b, f"stage[{stage.name}].environment")
        for sub in stage.parallel_stages:
            for b in sub.environment:
                check(b, f"stage[{stage.name}].parallel[{sub.name}].environment")

    return findings


# ---------------------------------------------------------------------------
# JKN-RUN-001 — Unconstrained `agent any`
# ---------------------------------------------------------------------------

def rule_jkn_run_001(jf: Jenkinsfile) -> List[Finding]:
    """`agent any` at the top level lets the build run on any executor —
    including ones the team doesn't own. A label, container, or
    `kubernetes` agent constrains the blast radius of a compromised
    build."""
    if not jf.agent or jf.agent.kind != "any":
        return []

    compliance = ComplianceMapping(
        iso_27001=list(controls.RUNNER_ISOLATION.iso),
        soc2=["CC6.1", "CC6.6"],
        nist=list(controls.RUNNER_ISOLATION.nist),
    )
    return [Finding(
        id=_finding_id("JKN-RUN-001"),
        rule_id="JKN-RUN-001",
        name="Unconstrained Top-Level Agent",
        description=(
            "The pipeline declares `agent any`, so any executor available "
            "to the controller can run this build. Builds for sensitive "
            "projects should pin to a labelled agent or run inside a "
            "container so they cannot land on shared general-purpose nodes."
        ),
        severity=Severity.MEDIUM,
        category=Category.RUNNER_SECURITY,
        location="pipeline.agent",
        evidence="agent any",
        remediation=(
            "Replace `agent any` with one of:\n"
            "  - `agent { label 'build-trusted' }` to pin to a specific node;\n"
            "  - `agent { docker { image 'org/builder@sha256:…' } }` to run in a "
            "pinned container;\n"
            "  - `agent { kubernetes { … } }` for a per-build pod."
        ),
        compliance=compliance,
    )]


# ---------------------------------------------------------------------------
# JKN-RUN-002 — Privileged docker agent
# ---------------------------------------------------------------------------

# Patterns that indicate the docker agent has effectively root-equivalent
# access to the host: `--privileged`, raw docker-socket mounts, host PID/net
# namespaces, broad capability grants.
_PRIVILEGED_AGENT_PATTERNS = [
    ("--privileged", "agent runs with --privileged"),
    ("/var/run/docker.sock", "agent mounts the host docker socket"),
    ("--pid=host", "agent shares the host PID namespace"),
    ("--net=host", "agent shares the host network namespace"),
    ("--network=host", "agent shares the host network namespace"),
    ("--cap-add=ALL", "agent grants every Linux capability"),
    ("--cap-add ALL", "agent grants every Linux capability"),
    ("--user=root", "agent forces a root UID"),
    ("--user 0", "agent forces a root UID"),
]


def rule_jkn_run_002(jf: Jenkinsfile) -> List[Finding]:
    """`agent { docker { ... args '--privileged' } }` — same threat as
    GitLab's RUN-002: a compromised build can break out of the container
    and read other tenants' secrets, the runner filesystem, and the host
    kernel."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.PRIVILEGED_CONTAINER.iso),
        soc2=["CC6.1", "CC6.6"],
        nist=list(controls.PRIVILEGED_CONTAINER.nist),
    )

    def check(agent: Agent, location: str) -> None:
        if agent.kind != "docker":
            return
        args = (agent.args or "").lower()
        if not args:
            return
        for needle, label in _PRIVILEGED_AGENT_PATTERNS:
            if needle.lower() in args:
                findings.append(Finding(
                    id=_finding_id("JKN-RUN-002"),
                    rule_id="JKN-RUN-002",
                    name="Privileged Docker Agent",
                    description=(
                        f"Docker agent at `{location}` is configured with "
                        f"`{needle}` — {label}. A compromised build can "
                        "escape the container sandbox and reach the host and "
                        "any other tenant on the same Jenkins controller."
                    ),
                    severity=Severity.HIGH,
                    category=Category.RUNNER_SECURITY,
                    location=location,
                    evidence=f"args '{agent.args}'",
                    remediation=(
                        "Drop `--privileged` and the host mounts; if you need "
                        "specific kernel features, request only the named "
                        "capabilities via `--cap-add=<NAME>`. For nested "
                        "docker builds, switch to a rootless builder "
                        "(buildah, kaniko, img) instead of mounting "
                        "`/var/run/docker.sock`."
                    ),
                    compliance=compliance,
                ))
                return  # one finding per agent is enough

    if jf.agent:
        check(jf.agent, "pipeline.agent")
    for stage in jf.stages:
        if stage.agent:
            check(stage.agent, f"stage[{stage.name}].agent")
        for sub in stage.parallel_stages:
            if sub.agent:
                check(sub.agent, f"stage[{stage.name}].parallel[{sub.name}].agent")

    return findings


# ---------------------------------------------------------------------------
# JKN-SC-001 — Dangerous shell pattern in sh/bat/powershell step
# ---------------------------------------------------------------------------

def rule_jkn_sc_001(jf: Jenkinsfile) -> List[Finding]:
    """Same shell-pattern detection as PIPE-003 / GHA-SC-001, applied to
    every captured `sh`/`bat`/`powershell` step body. `curl | bash`,
    `eval $VAR`, PowerShell IEX cradles, etc."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.FETCH_AND_EXECUTE.iso),
        soc2=["CC8.1", "CC7.1"],
        nist=list(controls.FETCH_AND_EXECUTE.nist),
    )

    for stage_name, script in jf.all_step_scripts():
        for line_no, raw_line in enumerate(script.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            for pattern, label in _DANGEROUS_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(
                        id=_finding_id("JKN-SC-001"),
                        rule_id="JKN-SC-001",
                        name="Dangerous Shell Pattern",
                        description=(
                            f"A `sh` step in stage `{stage_name}` contains a "
                            f"{label} pattern. Piping a remote download into a "
                            "shell interpreter inside a build means the next "
                            "host change downstream of the URL becomes a code "
                            "execution path on your build agent."
                        ),
                        severity=Severity.HIGH,
                        category=Category.SUPPLY_CHAIN,
                        location=f"stage[{stage_name}].steps:{line_no}",
                        evidence=line[:200],
                        remediation=(
                            "Pin the script to a specific revision and verify a "
                            "SHA-256 before executing, e.g. "
                            "`curl -sSfL --output installer.sh https://… && "
                            "echo '<sha256>  installer.sh' | sha256sum -c && "
                            "bash installer.sh`. Better still, install via the "
                            "agent's package manager from a vetted repository."
                        ),
                        compliance=compliance,
                    ))
                    break  # one finding per line is enough

    return findings


# ---------------------------------------------------------------------------
# JKN-SC-002 — Dynamic Groovy `script { }` block inside a steps body
# ---------------------------------------------------------------------------

def rule_jkn_sc_002(jf: Jenkinsfile) -> List[Finding]:
    """`script { … }` lets arbitrary Groovy run inside an otherwise-
    Declarative pipeline. Declarative's whole point is the restricted
    surface — the moment a `script {}` block lands, every plugin call,
    every reflective method, and every `Jenkins.instance` lookup is back
    on the table. It also bypasses the In-Process Script Approval gate
    on many Jenkins versions when the block is part of a trusted job.

    This is an INFO-severity signal by default — `script {}` is sometimes
    legitimate — but worth surfacing so reviewers can confirm the block
    is doing only what Declarative cannot.
    """
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.DYNAMIC_PIPELINE_CODE.iso),
        soc2=["CC8.1", "CC7.1"],
        nist=list(controls.DYNAMIC_PIPELINE_CODE.nist),
    )

    for stage_name, step in jf.all_steps():
        if step.kind != "script":
            continue
        body = (step.script or "").strip()
        preview = body.splitlines()[0][:120] if body else ""
        findings.append(Finding(
            id=_finding_id("JKN-SC-002"),
            rule_id="JKN-SC-002",
            name="Dynamic Groovy script Block",
            description=(
                f"Stage `{stage_name}` contains a `script {{ … }}` block, "
                "which executes arbitrary Groovy inside an otherwise-"
                "Declarative pipeline. Declarative's restricted surface no "
                "longer applies inside the block — review what it does and "
                "whether the same outcome can be achieved with Declarative "
                "directives."
            ),
            severity=Severity.INFO,
            category=Category.PIPELINE_INTEGRITY,
            location=f"stage[{stage_name}].steps.script",
            evidence=f"script {{ {preview}{' …' if len(body) > 120 else ''} }}",
            remediation=(
                "Where possible, replace the `script {}` body with native "
                "Declarative directives (`environment`, `when`, `post`, "
                "`parameters`, `stages`). When dynamic Groovy is genuinely "
                "required, move the logic to a reviewed Shared Library so "
                "the surface is auditable in one place."
            ),
            compliance=compliance,
        ))
    return findings


# ---------------------------------------------------------------------------
# JKN-LIB-001 — Shared-library delegation (coverage gap)
# ---------------------------------------------------------------------------

def rule_jkn_lib_001(jf: Jenkinsfile) -> List[Finding]:
    """The Jenkinsfile is a single top-level shared-library call (e.g.
    `buildPlugin(...)`). The actual security-relevant pipeline body lives
    in the library's `vars/<name>.groovy` and ciguard cannot audit that
    from this file alone.

    INFO severity — this is a *coverage gap*, not a defect. We surface it
    so users know the report's silence is meaningful only if the library
    has also been audited. Without this finding the report would be
    silently empty and look like a clean bill of health."""
    if jf.shared_library_call is None:
        return []
    lib = jf.shared_library_call
    args_preview = lib.raw_args[:120].replace("\n", " ").strip()
    if len(lib.raw_args) > 120:
        args_preview += " …"
    compliance = ComplianceMapping(
        iso_27001=list(controls.DYNAMIC_PIPELINE_CODE.iso),
        soc2=["CC8.1"],
        nist=list(controls.DYNAMIC_PIPELINE_CODE.nist),
    )
    return [Finding(
        id=_finding_id("JKN-LIB-001"),
        rule_id="JKN-LIB-001",
        name="Shared-Library Delegation",
        description=(
            f"This Jenkinsfile delegates entirely to the shared-library "
            f"call `{lib.name}(...)`. The pipeline body lives in the "
            f"library's `vars/{lib.name}.groovy`, which ciguard cannot "
            "see from this file alone. A clean ciguard report on this "
            "file does NOT mean the build is safe — only that there are "
            "no findings in the call site itself."
        ),
        severity=Severity.INFO,
        category=Category.PIPELINE_INTEGRITY,
        location="<top-level>",
        evidence=f"{lib.name}({args_preview})",
        remediation=(
            f"Locate the shared library that defines `vars/{lib.name}.groovy` "
            "(usually configured under Manage Jenkins → Configure System → "
            "Global Pipeline Libraries) and run ciguard against the "
            "library's own Jenkinsfile / Groovy sources. Pin the library "
            "version in this file via `@Library('lib@<sha>') _` so the "
            "exact code that runs is reproducible."
        ),
        compliance=compliance,
    )]


# ---------------------------------------------------------------------------
# JKN-PIPE-002 / JKN-PIPE-003: a scan or test whose failure is ignored
# ---------------------------------------------------------------------------

def _ignored_checks(jf: Jenkinsfile, kind: str) -> List[tuple[str, str, str]]:
    """`(location, evidence, mask)` for each scan or test (`kind`) in a
    shell step whose exit status the line throws away (`|| true`)."""
    return [
        (location, line[:200], mask)
        for location, line, facts in script_facts(jf).lines
        for found_kind, mask in facts.masked
        if found_kind == kind
    ]


def rule_jkn_pipe_002(jf: Jenkinsfile) -> List[Finding]:
    """JKN-PIPE-002: a security scan whose failure does not stop the build."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.SCAN_NOT_ENFORCED.iso),
        soc2=["CC7.1", "CC8.1"],
        nist=list(controls.SCAN_NOT_ENFORCED.nist),
    )
    for location, evidence, mask in _ignored_checks(jf, "scan"):
        how, fix = text.by_mask(mask)
        name, description, remediation = text.ignored_check(
            "scan", location, how, fix, text.JENKINS,
        )
        findings.append(Finding(
            id=_finding_id("JKN-PIPE-002"),
            rule_id="JKN-PIPE-002",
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


def rule_jkn_pipe_003(jf: Jenkinsfile) -> List[Finding]:
    """JKN-PIPE-003: a test whose failure does not stop the build."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.TEST_NOT_ENFORCED.iso),
        soc2=["CC8.1"],
        nist=list(controls.TEST_NOT_ENFORCED.nist),
    )
    for location, evidence, mask in _ignored_checks(jf, "test"):
        how, fix = text.by_mask(mask)
        name, description, remediation = text.ignored_check(
            "test", location, how, fix, text.JENKINS,
        )
        findings.append(Finding(
            id=_finding_id("JKN-PIPE-003"),
            rule_id="JKN-PIPE-003",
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


# ---------------------------------------------------------------------------
# JKN-PIPE-004: SSH with the host key check turned off
# ---------------------------------------------------------------------------

# The SSH Steps plugin: `remote.allowAnyHosts = true` accepts any host key.
_ALLOW_ANY_HOSTS_RE = re.compile(r"allowAnyHosts\s*[:=]\s*true")


def rule_jkn_pipe_004(jf: Jenkinsfile) -> List[Finding]:
    """JKN-PIPE-004: SSH with the host key check turned off, in a shell
    step, in an `environment { }` block, or through the SSH Steps plugin
    (`allowAnyHosts = true`)."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.HOST_NOT_VERIFIED.iso),
        soc2=["CC6.6", "CC6.7"],
        nist=list(controls.HOST_NOT_VERIFIED.nist),
    )

    def report(location: str, setting: str, evidence: str) -> None:
        name, description, remediation = text.ssh_no_host_check(setting, text.JENKINS)
        findings.append(Finding(
            id=_finding_id("JKN-PIPE-004"),
            rule_id="JKN-PIPE-004",
            name=name,
            description=description,
            severity=Severity.MEDIUM,
            category=Category.PIPELINE_INTEGRITY,
            location=location,
            evidence=evidence[:200],
            remediation=remediation,
            compliance=compliance,
        ))

    for location, line, facts in script_facts(jf).lines:
        if facts.ssh_no_host_check:
            report(location, facts.ssh_no_host_check, line)
    scopes = [("pipeline.environment", jf.environment)]
    scopes += [(f"stage[{stage.name}].environment", stage.environment) for stage in jf.stages]
    for location, bindings in scopes:
        for binding in bindings:
            setting = ssh_host_check_disabled(f"{binding.key}={binding.value}")
            if setting:
                report(location, setting, f"{binding.key} = {binding.value}")
    for stage_name, step in jf.all_steps():
        body = step.script if step.kind == "script" else step.raw
        found = _ALLOW_ANY_HOSTS_RE.search(body or "")
        if found:
            report(f"stage[{stage_name}].steps", found.group(0), found.group(0))
    return findings


# ---------------------------------------------------------------------------
# JKN-IAM-002: Registry password on the command line
# ---------------------------------------------------------------------------

def rule_jkn_iam_002(jf: Jenkinsfile) -> List[Finding]:
    """JKN-IAM-002: registry login with the password as an argument.

    Medium for a password from a credential binding, Critical for a
    password written in the Jenkinsfile. A login to a registry on
    `localhost` is not reported."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.SECRET.iso),
        soc2=["CC6.1", "CC6.7"],
        nist=list(controls.SECRET.nist),
    )
    for location, _, facts in script_facts(jf).lines:
        if not facts.password:
            continue
        name, severity, description, remediation = text.registry_password(
            facts.password, text.JENKINS,
        )
        findings.append(Finding(
            id=_finding_id("JKN-IAM-002"),
            rule_id="JKN-IAM-002",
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
# JKN-ART-001: Image pushed with a mutable tag only
# ---------------------------------------------------------------------------

def rule_jkn_art_001(jf: Jenkinsfile) -> List[Finding]:
    """JKN-ART-001: an image that is only ever pushed with a mutable tag."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.MUTABLE_RELEASE_TAG.iso),
        soc2=["CC8.1"],
        nist=list(controls.MUTABLE_RELEASE_TAG.nist),
    )
    pushes = [
        (location, line[:200], image)
        for location, line, facts in script_facts(jf).lines
        for image in facts.pushes
    ]
    variables = {b.key: b.value for b in jf.environment if b.source == "literal"}
    for location, evidence, image in mutable_only(pushes, MUTABLE_TAGS, variables):
        name, description, remediation = text.mutable_tag_only(image, text.JENKINS)
        findings.append(Finding(
            id=_finding_id("JKN-ART-001"),
            rule_id="JKN-ART-001",
            name=name,
            description=description,
            severity=Severity.MEDIUM,
            category=Category.ARTIFACT_HANDLING,
            location=location,
            evidence=evidence,
            remediation=remediation,
            compliance=compliance,
        ))
    return findings


# ---------------------------------------------------------------------------
# JKN-DEP-001: Release stage with no approval before it
# ---------------------------------------------------------------------------

# Which stage is a release, going by its name. The name is read word by
# word. `publish` and `push` are not release words: on Jenkins those
# stages usually store a build, they do not release it.
_RELEASE_WORD_RE = re.compile(r"^(?:deploy\w*|release\w*|rollout|promote\w*|golive)$")
_PRODUCTION_WORD = frozenset({"prod", "production", "live"})
# A named place that is not production. A release there needs no approval.
_NOT_PRODUCTION_WORD = frozenset({
    "dev", "develop", "development", "staging", "stage", "stg", "qa", "uat",
    "preview", "sandbox", "integration", "demo", "canary",
})
# Words that make it some other kind of stage when they stand next to the
# release word: "Build release", "Release notes", "Inject deploy creds".
# Next to, not anywhere: "Build and Deploy" does deploy. Each is the start
# of a word: "cred" covers "creds" and "credentials".
_NOT_A_DEPLOY_STEM = (
    "build", "test", "lint", "check", "verif", "valid", "format", "compil",
    "audit", "scan", "notif", "notes", "prepar", "approv", "confirm",
    "cred", "secret", "login", "setup", "config", "inject", "fetch", "install",
)
# "Deploy" is also Maven's word for storing a build. A stage named for a
# store, or one whose work is to publish a package, is not a release.
_STORE_WORD = frozenset({
    "nexus", "artifactory", "artifact", "artifacts", "snapshot", "snapshots",
    "package", "packages", "maven", "registry", "repository", "library", "sdk",
    "npm", "pypi", "gem", "chart", "charts", "image", "images", "docs",
    "documentation", "javadoc",
})
_PACKAGE_PUBLISH_RE = re.compile(
    r"(?:^|[\s;&|/])(?:mvnw?\b[^\n;&|]*\bdeploy\b"
    r"|gradlew?\b[^\n;&|]*\bpublish\w*"
    r"|npm\s+publish\b|yarn\s+publish\b|twine\s+upload\b"
    r"|dotnet\s+nuget\s+push\b|gem\s+push\b|cargo\s+publish\b)"
)
_JOINED_WORDS = (("go-live", "golive"), ("go live", "golive"), ("roll-out", "rollout"), ("roll out", "rollout"))


def _is_release_stage(stage: Stage) -> bool:
    """True when the stage is a release to production, as far as its name
    and its commands say.

    A word that says production is enough. A release word (`Deploy`,
    `Release`, `Promote`, `Rollout`) counts unless a word next to it
    makes it something else (`Release notes`), the stage is named for a
    store (`Deploy to Nexus`), or its work is to publish a package (`mvn
    deploy`). A name with another place in it (`Deploy to staging`) is
    not a release to production."""
    name = stage.name.lower()
    for written, joined in _JOINED_WORDS:
        name = name.replace(written, joined)
    words = re.findall(r"[a-z0-9]+", name)
    if any(word in _NOT_PRODUCTION_WORD for word in words):
        return False

    def changed_by_neighbour(index: int) -> bool:
        neighbours = words[max(0, index - 1):index] + words[index + 1:index + 2]
        return any(n.startswith(_NOT_A_DEPLOY_STEM) for n in neighbours)

    release_at = [
        i for i, word in enumerate(words)
        if (_RELEASE_WORD_RE.match(word) or word in _PRODUCTION_WORD)
        and not changed_by_neighbour(i)
    ]
    if not release_at:
        return False
    if any(words[i] in _PRODUCTION_WORD for i in release_at):
        return True
    if any(word in _STORE_WORD for word in words):
        return False
    return not any(_PACKAGE_PUBLISH_RE.search(script) for script in stage.all_step_scripts())


def rule_jkn_dep_001(jf: Jenkinsfile) -> List[Finding]:
    """JKN-DEP-001: a release stage that no approval comes before.

    Stages run in order, so an `input` in an earlier stage (an "Approve"
    stage) also holds back a later release stage. Inside the release
    stage, an `input` counts only when it comes before the work. Which
    stage is a release is read from its name and its commands
    (`_is_release_stage`). The finding says whether a `when` condition
    limits the stage, because with neither an approval nor a branch
    condition a build of any branch releases.

    The rule reads the Jenkinsfile only. An approval that is held
    somewhere else (who may start the job, a change ticket) is not seen,
    and the finding text says so."""
    findings: List[Finding] = []
    compliance = ComplianceMapping(
        iso_27001=list(controls.DEPLOY_GOVERNANCE.iso),
        soc2=["CC8.1", "CC7.1"],
        nist=list(controls.DEPLOY_GOVERNANCE.nist),
    )
    # `when { }` is a Declarative directive. A Scripted pipeline limits a
    # stage with Groovy `if`, which is not read, so nothing is said about
    # a branch condition there.
    declarative = jf.style == "declarative"

    def report(stage: Stage, location: str) -> None:
        limited = bool(stage.when)
        if not declarative:
            branch_note, branch_evidence, branch_fix = "", "", ""
        elif limited:
            branch_note, branch_evidence, branch_fix = "", f", when {{ {stage.when} }}", ""
        else:
            branch_note = (
                " The stage has no `when` condition either, so in a "
                "multibranch job a build of any branch releases."
            )
            branch_evidence = ", no when condition"
            branch_fix = (
                " Limit the stage to the release branch with `when { "
                "beforeInput true; branch 'main' }`. Without `beforeInput "
                "true`, Jenkins asks for the approval before it reads the "
                "condition, on every branch."
            )
        findings.append(Finding(
            id=_finding_id("JKN-DEP-001"),
            rule_id="JKN-DEP-001",
            name="Release Stage Without Approval",
            description=(
                f"Stage `{stage.name}` is named like a release, and no "
                "`input` step comes before its work. The Jenkinsfile puts no "
                "person in the path: every build that gets this far "
                "releases. An approval that is held outside the file is not "
                "seen here." + branch_note
            ),
            severity=Severity.HIGH,
            category=Category.DEPLOYMENT_GOVERNANCE,
            location=location,
            evidence=f"stage '{stage.name}': no input step{branch_evidence}"[:200],
            remediation=(
                "Add an `input` directive to the stage, for example "
                "`input { message 'Release to production?'; submitter "
                "'release-managers' }`. Name a `submitter`: without one, "
                "anyone who may build the job may approve." + branch_fix
                + " Set `agent none` at the top of the pipeline and give "
                "each stage its own agent, so that a build that waits for "
                "an answer does not hold an executor."
            ),
            compliance=compliance,
        ))

    approved = False  # an `input` has come before this point
    for stage in jf.stages:
        if not approved and not stage.waits_for_approval() and _is_release_stage(stage):
            report(stage, f"stage[{stage.name}]")
        for sub in stage.parallel_stages:
            gated = approved or stage.waits_for_approval() or sub.waits_for_approval()
            if not gated and _is_release_stage(sub):
                report(sub, f"stage[{stage.name}].parallel[{sub.name}]")
        if stage.asks_for_input() or any(sub.asks_for_input() for sub in stage.parallel_stages):
            approved = True
    return findings


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

JENKINS_RULES: List[JenkinsRuleFunc] = [
    rule_jkn_pipe_001,
    rule_jkn_pipe_002,
    rule_jkn_pipe_003,
    rule_jkn_pipe_004,
    rule_jkn_iam_001,
    rule_jkn_iam_002,
    rule_jkn_run_001,
    rule_jkn_run_002,
    rule_jkn_art_001,
    rule_jkn_dep_001,
    rule_jkn_sc_001,
    rule_jkn_sc_002,
    rule_jkn_lib_001,
]
