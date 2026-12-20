"""
Compliance references: which control each kind of weakness maps to.

Every finding carries control references for three frameworks. This module
is the single place that says which ones, and for which edition:

    ISO/IEC 27001:2022, Annex A      (93 controls, numbered 5.1 to 8.34)
    NIST Cybersecurity Framework 2.0 (106 subcategories)
    SOC 2, 2017 Trust Services Criteria

Up to v0.11.2 the ISO identifiers used ISO/IEC 27001:2013 Annex A numbering
(A.9.4.3, A.14.2.5, ...) and the NIST identifiers used CSF 1.1 (PR.AC-4,
PR.IP-1, ...). Both editions are superseded, and an auditor working to the
current ones could not use them. They were also set rule by rule, so the
same weakness cited different controls on different platforms, and a few
citations did not describe the rule at all (A.6.2.2 "Teleworking" on a
Jenkins agent rule; A.8.3.1 "Management of removable media" on artifact
retention).

How the mapping is built:

  1. By weakness, not by rule. Each kind of weakness is defined once below
     and every rule for it, on every platform, cites the same controls.
  2. From the official successors. Where a rule's old citation described the
     weakness, the new one is its successor in the publisher's own
     correspondence: ISO/IEC 27002:2022 Annex B for ISO, and NIST's "CSF 2.0
     Core With Withdrawn CSF 1.1 Elements" for NIST. Where NIST folded one
     1.1 subcategory into several 2.0 ones, the one that describes the
     weakness is used, not all of them.
  3. Replaced where the old citation did not fit. Each `why` below says what
     the control is and why it applies, so the choice can be reviewed.

SOC 2 criteria identifiers (CC6.1, CC8.1, ...) did not change and stay with
each rule.

Identifiers only: no text of either standard is reproduced here.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Tuple

# Edition labels, printed in reports and carried in JSON output so a
# reference can never be read against the wrong edition.
EDITIONS: Dict[str, str] = {
    "iso_27001": "ISO/IEC 27001:2022 Annex A",
    "soc2": "SOC 2 (2017 Trust Services Criteria)",
    "nist": "NIST CSF 2.0",
}


@dataclass(frozen=True)
class Weakness:
    """Control references for one kind of weakness."""
    iso: Tuple[str, ...]    # ISO/IEC 27001:2022 Annex A, e.g. "A.8.19"
    nist: Tuple[str, ...]   # NIST CSF 2.0, e.g. "PR.PS-01"
    why: str


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------

SECRET = Weakness(
    iso=("A.5.17", "A.8.24"),
    nist=("PR.AA-01", "PR.DS-01"),
    why=(
        "A credential in plain text in a pipeline file or its logs. A.5.17 "
        "Authentication information and A.8.24 Use of cryptography (which "
        "covers key management); PR.AA-01 credentials are managed, PR.DS-01 "
        "confidentiality of data at rest."
    ),
)

TOKEN_PERSISTED = Weakness(
    iso=("A.5.17", "A.8.27"),
    nist=("PR.AA-01", "PR.DS-01"),
    why=(
        "A token left on disk where later, less trusted steps can read it. "
        "A.5.17 Authentication information, A.8.27 Secure system architecture "
        "and engineering principles."
    ),
)

PERMISSIONS = Weakness(
    iso=("A.8.2", "A.8.3"),
    nist=("PR.AA-05",),
    why=(
        "A token or job with more access than it needs. A.8.2 Privileged "
        "access rights, A.8.3 Information access restriction; PR.AA-05 access "
        "permissions follow least privilege."
    ),
)

# ---------------------------------------------------------------------------
# Supply chain
# ---------------------------------------------------------------------------

UNPINNED_IMAGE = Weakness(
    iso=("A.8.19", "A.8.32"),
    nist=("PR.PS-01", "PR.DS-01"),
    why=(
        "A container image or chart referenced by a tag that can be moved. "
        "What runs can change with no change record: A.8.19 Installation of "
        "software on operational systems, A.8.32 Change management; PR.PS-01 "
        "configuration management, PR.DS-01 integrity."
    ),
)

THIRD_PARTY_CODE = Weakness(
    iso=("A.8.19", "A.8.27"),
    nist=("GV.SC-05", "PR.PS-06"),
    why=(
        "Third-party pipeline code (an action, an include, a reusable "
        "workflow) referenced by a mutable ref. A.8.19 and A.8.27; GV.SC-05 "
        "supply-chain requirements are established, PR.PS-06 secure software "
        "development practices."
    ),
)

SECRETS_TO_THIRD_PARTY = Weakness(
    iso=("A.5.17", "A.8.19"),
    nist=("GV.SC-05", "PR.PS-06"),
    why=(
        "Every secret handed to third-party pipeline code that is not pinned. "
        "A.5.17 Authentication information, A.8.19."
    ),
)

FETCH_AND_EXECUTE = Weakness(
    iso=("A.8.19", "A.8.27"),
    nist=("PR.PS-06", "PR.DS-01"),
    why=(
        "A script downloaded and run with no integrity check. A.8.19 and "
        "A.8.27; PR.PS-06, and PR.DS-01 because integrity is not verified."
    ),
)

VULNERABLE_COMPONENT = Weakness(
    iso=("A.8.8",),
    nist=("ID.RA-01", "PR.PS-02"),
    why=(
        "An end-of-life base image or runtime, or a component with a "
        "published advisory. A.8.8 Management of technical vulnerabilities; "
        "ID.RA-01 vulnerabilities are identified, PR.PS-02 software is "
        "maintained and replaced commensurate with risk."
    ),
)

NO_DEPENDENCY_SCANNING = Weakness(
    iso=("A.8.8", "A.8.27"),
    nist=("GV.SC-07", "ID.RA-01"),
    why=(
        "No dependency scanning in the pipeline. A.8.8 and A.8.27; GV.SC-07 "
        "risks from suppliers' products are understood and monitored, "
        "ID.RA-01."
    ),
)

SCAN_NOT_ENFORCED = Weakness(
    iso=("A.8.8", "A.8.29"),
    nist=("ID.RA-06", "PR.PS-06"),
    why=(
        "A security scan runs, but the pipeline goes on when it fails, so a "
        "known vulnerability does not stop a release. A.8.8 Management of "
        "technical vulnerabilities and A.8.29 Security testing in "
        "development and acceptance. The scan does identify the "
        "vulnerability; what is missing is the response, so ID.RA-06 risk "
        "responses are chosen, prioritized, planned and tracked, and "
        "PR.PS-06 secure development practices are integrated and their "
        "performance is monitored."
    ),
)

TEST_NOT_ENFORCED = Weakness(
    iso=("A.8.32",),
    nist=("ID.RA-07", "PR.PS-06"),
    why=(
        "A test runs, but the pipeline goes on when it fails, so a change "
        "that fails its tests can be released. This is a gap in change "
        "control, not in security testing: A.8.32 Change management, under "
        "which a change is tested before it goes into use; ID.RA-07 changes "
        "are managed, assessed and tracked, PR.PS-06. A.8.29 Security "
        "testing is not cited: an ordinary test is not a security test."
    ),
)

MUTABLE_RELEASE_TAG = Weakness(
    iso=("A.8.32", "A.8.9"),
    nist=("PR.PS-01", "ID.RA-07"),
    why=(
        "An image the pipeline publishes only under a tag that the next "
        "push moves (`latest`). No tag ties a stored image to a commit, so "
        "the tag cannot show what is in production or bring it back. A.8.32 "
        "Change management and A.8.9 Configuration management; PR.PS-01 "
        "configuration management, ID.RA-07 changes are recorded and tracked."
    ),
)

# ---------------------------------------------------------------------------
# Untrusted input and privileged triggers
# ---------------------------------------------------------------------------

SCRIPT_INJECTION = Weakness(
    iso=("A.8.28", "A.8.27"),
    nist=("PR.PS-06", "PR.PS-01"),
    why=(
        "Outside-controlled text expanded into a script. A.8.28 Secure "
        "coding (new in the 2022 edition) and A.8.27; PR.PS-06 and PR.PS-01."
    ),
)

PRIVILEGED_TRIGGER = Weakness(
    iso=("A.8.2", "A.8.27"),
    nist=("PR.AA-05", "PR.PS-01"),
    why=(
        "A workflow that runs with a write token or secrets on an event an "
        "outsider can cause, or that checks out their code there. A.8.2 "
        "Privileged access rights and A.8.27; PR.AA-05 and PR.PS-01. The "
        "2013-edition citation was A.9.4.4 Use of privileged utility "
        "programs, which is about system utilities, not this."
    ),
)

DYNAMIC_PIPELINE_CODE = Weakness(
    iso=("A.8.27", "A.8.19"),
    nist=("PR.PS-01",),
    why=(
        "Pipeline behaviour decided at run time (dynamic Groovy, shared-"
        "library delegation), which a static review cannot see. A.8.27 and "
        "A.8.19; PR.PS-01."
    ),
)

# ---------------------------------------------------------------------------
# Runners
# ---------------------------------------------------------------------------

RUNNER_ISOLATION = Weakness(
    iso=("A.8.22", "A.8.31"),
    nist=("PR.IR-01", "PR.PS-01"),
    why=(
        "Jobs that share a runner or host with work of a different trust "
        "level. A.8.22 Segregation of networks and A.8.31 Separation of "
        "development, test and production environments; PR.IR-01 "
        "environments are protected from unauthorised logical access, "
        "PR.PS-01. Old citations included A.6.2.2 Teleworking and A.12.1.3 "
        "Capacity management, which do not describe this."
    ),
)

PRIVILEGED_CONTAINER = Weakness(
    iso=("A.8.22", "A.8.27"),
    nist=("PR.AA-05", "PR.IR-01"),
    why=(
        "A container that can reach the host (privileged mode, the Docker "
        "socket, Docker-in-Docker). A.8.22 and A.8.27; PR.AA-05 least "
        "privilege, PR.IR-01."
    ),
)

HOST_NOT_VERIFIED = Weakness(
    iso=("A.8.5", "A.8.20"),
    nist=("PR.AA-03", "PR.DS-02"),
    why=(
        "A connection to another machine (SSH) that does not check which "
        "machine answered, so a machine in the path can pose as the server. "
        "A.8.5 Secure authentication and A.8.20 Networks security; PR.AA-03 "
        "users, services and hardware are authenticated, PR.DS-02 data in "
        "transit is protected."
    ),
)

# ---------------------------------------------------------------------------
# Deployment
# ---------------------------------------------------------------------------

DEPLOY_GOVERNANCE = Weakness(
    iso=("A.8.32",),
    nist=("ID.RA-07", "PR.AA-05"),
    why=(
        "A deployment with no approval or protected environment. A.8.32 "
        "Change management (both A.12.1.2 and A.14.2.2 of the 2013 edition "
        "merged into it); ID.RA-07 changes are managed, assessed and "
        "recorded, PR.AA-05 separation of duties."
    ),
)

# ---------------------------------------------------------------------------
# Artifacts
# ---------------------------------------------------------------------------

ARTIFACT_RETENTION = Weakness(
    iso=("A.8.10",),
    nist=("ID.AM-08",),
    why=(
        "Build artifacts kept with no expiry. A.8.10 Information deletion "
        "(new in the 2022 edition); ID.AM-08 data is managed throughout its "
        "life cycle. Old citations were removable media and equipment "
        "disposal."
    ),
)

ARTIFACT_EXPOSURE = Weakness(
    iso=("A.8.12",),
    nist=("PR.DS-01",),
    why=(
        "An artifact path broad enough to publish files that were not meant "
        "to leave the job. A.8.12 Data leakage prevention (new in the 2022 "
        "edition); PR.DS-01."
    ),
)

ARTIFACT_INTEGRITY = Weakness(
    iso=("A.8.24",),
    nist=("PR.DS-01",),
    why=(
        "Artifacts passed on with no checksum or signature. A.8.24 Use of "
        "cryptography; PR.DS-01 integrity."
    ),
)


WEAKNESSES: Dict[str, Weakness] = {
    name: value for name, value in list(globals().items()) if isinstance(value, Weakness)
}


# ---------------------------------------------------------------------------
# Valid identifiers for the current editions (used by the test suite, and
# available to anyone who wants to check a custom mapping)
# ---------------------------------------------------------------------------

def _iso_range(clause: int, last: int) -> Tuple[str, ...]:
    return tuple(f"A.{clause}.{n}" for n in range(1, last + 1))


# ISO/IEC 27001:2022 Annex A: organizational 5.1-5.37, people 6.1-6.8,
# physical 7.1-7.14, technological 8.1-8.34.
ISO_27001_2022_ANNEX_A: FrozenSet[str] = frozenset(
    _iso_range(5, 37) + _iso_range(6, 8) + _iso_range(7, 14) + _iso_range(8, 34)
)

# NIST CSF 2.0 subcategories. Numbering has gaps where a CSF 1.1 item was
# withdrawn or moved. Source: NIST, "The NIST Cybersecurity Framework (CSF)
# 2.0 Core With Withdrawn CSF 1.1 Elements".
_CSF_2_0 = {
    "GV.OC": "01 02 03 04 05",
    "GV.RM": "01 02 03 04 05 06 07",
    "GV.RR": "01 02 03 04",
    "GV.PO": "01 02",
    "GV.OV": "01 02 03",
    "GV.SC": "01 02 03 04 05 06 07 08 09 10",
    "ID.AM": "01 02 03 04 05 07 08",
    "ID.RA": "01 02 03 04 05 06 07 08 09 10",
    "ID.IM": "01 02 03 04",
    "PR.AA": "01 02 03 04 05 06",
    "PR.AT": "01 02",
    "PR.DS": "01 02 10 11",
    "PR.PS": "01 02 03 04 05 06",
    "PR.IR": "01 02 03 04",
    "DE.CM": "01 02 03 06 09",
    "DE.AE": "02 03 04 06 07 08",
    "RS.MA": "01 02 03 04 05",
    "RS.AN": "03 06 07 08",
    "RS.CO": "02 03",
    "RS.MI": "01 02",
    "RC.RP": "01 02 03 04 05 06",
    "RC.CO": "03 04",
}
NIST_CSF_2_0: FrozenSet[str] = frozenset(
    f"{category}-{number}" for category, numbers in _CSF_2_0.items() for number in numbers.split()
)


def is_current_iso(identifier: str) -> bool:
    """True for an ISO/IEC 27001:2022 Annex A control, e.g. "A.8.19"."""
    return identifier in ISO_27001_2022_ANNEX_A


def is_current_nist(identifier: str) -> bool:
    """True for a NIST CSF 2.0 subcategory, e.g. "PR.PS-01"."""
    return identifier in NIST_CSF_2_0


# The weakness constants are the public API of this module: rules refer to
# them as `controls.SECRET` and so on. They are listed by name, not built
# from WEAKNESSES, so static analysers can see they are exported.
__all__ = [
    "EDITIONS", "ISO_27001_2022_ANNEX_A", "NIST_CSF_2_0", "WEAKNESSES", "Weakness",
    "is_current_iso", "is_current_nist",
    # weaknesses
    "SECRET",
    "TOKEN_PERSISTED",
    "PERMISSIONS",
    "UNPINNED_IMAGE",
    "THIRD_PARTY_CODE",
    "SECRETS_TO_THIRD_PARTY",
    "FETCH_AND_EXECUTE",
    "VULNERABLE_COMPONENT",
    "NO_DEPENDENCY_SCANNING",
    "SCAN_NOT_ENFORCED",
    "TEST_NOT_ENFORCED",
    "MUTABLE_RELEASE_TAG",
    "SCRIPT_INJECTION",
    "PRIVILEGED_TRIGGER",
    "DYNAMIC_PIPELINE_CODE",
    "RUNNER_ISOLATION",
    "PRIVILEGED_CONTAINER",
    "HOST_NOT_VERIFIED",
    "DEPLOY_GOVERNANCE",
    "ARTIFACT_RETENTION",
    "ARTIFACT_EXPOSURE",
    "ARTIFACT_INTEGRITY",
]
