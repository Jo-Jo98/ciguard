"""
Wording for the weaknesses that have a rule on all three platforms.

GitLab CI, GitHub Actions and Jenkins each have their own rule ID for
these, but the weakness is the same, so the text is written once here.
Two things follow from that:

  - The three platforms say the same thing. Only the words that differ
    between them (`Platform`) change.
  - The text is built from what was matched. A finding names the setting
    or the mask that it shows as evidence, and its advice says to remove
    that one. It does not offer a fixed sentence that may not fit.

Rule IDs, locations, severity of the simple cases and the compliance
references stay in the platform rule modules.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from ..models.pipeline import Severity
from .script_patterns import CommandLinePassword, PushedImage


@dataclass(frozen=True)
class Platform:
    """The words that differ between the three platforms."""
    run: str             # what goes on or stops: pipeline, workflow, build
    file: str            # where the text is: pipeline file, workflow file, Jenkinsfile
    machine: str         # where a job runs: runner, agent
    keeps_out: str       # what keeps a password out of the file
    store: str           # where a new password belongs
    known_hosts: str     # how to give a job the server's host key
    scope: str           # the unit that `ssh-keyscan` advice names: job, stage
    fixed_tag: str       # an example of a tag that does not move
    stdin_note: str = ""  # extra advice for a login that reads standard input


GITLAB = Platform(
    run="pipeline",
    file="pipeline file",
    machine="runner",
    keeps_out="The CI/CD variable",
    store="a masked, protected CI/CD variable",
    known_hosts=(
        "Store the server's public host key in a CI/CD variable of type File "
        "and write it to `~/.ssh/known_hosts` before the connection, for "
        "example `mkdir -p ~/.ssh && cp \"$SSH_KNOWN_HOSTS\" ~/.ssh/known_hosts`."
    ),
    scope="job",
    fixed_tag="$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA",
)

GITHUB = Platform(
    run="workflow",
    file="workflow file",
    machine="runner",
    keeps_out="The secret",
    store="an encrypted secret",
    known_hosts=(
        "Store the server's public host key as a secret or a repository "
        "variable and write it to `~/.ssh/known_hosts` before the connection."
    ),
    scope="job",
    fixed_tag="ghcr.io/<owner>/<image>:${{ github.sha }}",
    stdin_note=" Put the secret in an `env:` of the step, not in the command.",
)

JENKINS = Platform(
    run="build",
    file="Jenkinsfile",
    machine="agent",
    keeps_out="`withCredentials`",
    store="Jenkins Credentials",
    known_hosts=(
        "Keep a `known_hosts` file with the server's public host key as a "
        "Jenkins credential of kind Secret file, and give it to SSH with "
        "`-o UserKnownHostsFile=\"$KNOWN_HOSTS\"`."
    ),
    scope="stage",
    fixed_tag="\"$IMAGE:$GIT_COMMIT\"",
    stdin_note=(
        " Keep the `sh` step in single quotes, so that the shell and not "
        "Groovy reads the variable."
    ),
)


# ---------------------------------------------------------------------------
# A scan or a test whose failure is ignored
# ---------------------------------------------------------------------------

def by_setting(setting: str, on: str, platform: Platform) -> Tuple[str, str]:
    """`(how, fix)` for a check that a setting lets fail: `allow_failure:
    true` on a job, `continue-on-error: true` on a step."""
    return (
        f"`{setting}` on the {on} lets the {platform.run} go on when it fails",
        f"Remove `{setting}` from the {on}",
    )


def by_mask(mask: str) -> Tuple[str, str]:
    """`(how, fix)` for a check whose result the shell line throws away:
    `trivy image app || true`, or an option that tells the scanner to
    pass whatever it finds (`checkov --soft-fail`)."""
    if mask.startswith("--"):
        return (
            f"`{mask}` tells the scanner to pass whatever it finds",
            f"Remove `{mask}` from the command",
        )
    return (
        f"the command is followed by `{mask}`, which throws its exit status away",
        f"Remove `{mask}` from the line",
    )


def ignored_check(
    kind: str, location: str, how: str, fix: str, platform: Platform,
    by_name: bool = False,
) -> Tuple[str, str, str]:
    """`(name, description, remediation)` for a scan (`kind="scan"`) or a
    test (`kind="test"`) whose failure does not stop the run.

    `by_name` is for a job that is a scan or a test going by its name
    only: no known tool was found in its script. The text then says what
    the file shows (the name) and does not state that a scan runs."""
    if kind == "scan":
        opening = (
            f"Job `{location}` is named as a security scan, and {how}."
            if by_name else
            f"A security scan runs at `{location}`, but {how}."
        )
        return (
            "Security Scan Result Ignored",
            f"{opening} When the scan "
            f"finds a vulnerability, the {platform.run} goes on as if the "
            "scan passed. A scan that cannot stop a release is a report, not "
            "a control.",
            f"{fix}, so that a failed scan stops the {platform.run}. To "
            "accept one known finding, use the scanner's own ignore file, "
            "with a reason and an end date, and not a pass for every result.",
        )
    opening = (
        f"Job `{location}` is named as a test job, and {how}."
        if by_name else
        f"Tests run at `{location}`, but {how}."
    )
    return (
        "Test Result Ignored",
        f"{opening} When a test fails, the "
        f"{platform.run} goes on as if it passed.",
        f"{fix}, so that a failed test stops the {platform.run}. If one test "
        "is unreliable, skip that one test and keep the rest.",
    )


# ---------------------------------------------------------------------------
# SSH with the host key check turned off
# ---------------------------------------------------------------------------

def ssh_no_host_check(setting: str, platform: Platform) -> Tuple[str, str, str]:
    """`(name, description, remediation)`."""
    return (
        "SSH Host Identity Not Checked",
        f"A script runs SSH with the host key check turned off (`{setting}`). "
        "The client then accepts any machine that answers at that address. A "
        "machine in the network path can pose as the server and take the "
        "commands and the files that are sent.",
        f"Turn the check back on. {platform.known_hosts} Do not get the key "
        f"with `ssh-keyscan` in the same {platform.scope}: that trusts "
        "whichever machine answers.",
    )


# ---------------------------------------------------------------------------
# Registry password on the command line
# ---------------------------------------------------------------------------

# The option that makes a login read the password from standard input.
_STDIN_OPTION = {"regctl registry": "--pass-stdin"}


def registry_password(found: CommandLinePassword, platform: Platform) -> Tuple[str, Severity, str, str]:
    """`(name, severity, description, remediation)`.

    A password that is itself written in the file is a credential exposed,
    which is Critical, and the first thing to do is to change it. A
    password that comes from a variable is Medium: the weakness is where
    the value is put, not that it is known. A token that the CI system
    makes for one job is Low: it stops working when the job ends."""
    tool = found.tool
    stdin = _STDIN_OPTION.get(tool, "--password-stdin")
    on_stdin = (
        "Give the password on standard input, not as an argument, for "
        f"example `echo \"$REGISTRY_PASSWORD\" | {tool} login --username "
        f"\"$REGISTRY_USER\" {stdin} <registry>`.{platform.stdin_note}"
    )
    if found.literal:
        return (
            "Registry Password on the Command Line",
            Severity.CRITICAL,
            f"`{tool} login` has the password written in the {platform.file}, "
            "as an argument. Everyone who can read the repository or its "
            "history can read it. Treat it as exposed.",
            f"Change the password now, and keep the new one in {platform.store}. "
            + on_stdin,
        )
    if found.job_token:
        return (
            "Registry Password on the Command Line",
            Severity.LOW,
            f"`{tool} login` gets the job's own token as an argument (`-p` or "
            f"`--password`). Other processes on the {platform.machine} can "
            "read a command line. The token stops working when the job ends, "
            "so the time it can be misused is short."
            + (" Docker itself warns about this form." if tool == "docker" else ""),
            on_stdin,
        )
    return (
        "Registry Password on the Command Line",
        Severity.MEDIUM,
        f"`{tool} login` gets the password as an argument (`-p` or "
        f"`--password`). Other processes on the {platform.machine} can read a "
        f"command line. {platform.keeps_out} keeps the password out of the "
        "file; the command line puts it back in view."
        + (" Docker itself warns about this form." if tool == "docker" else ""),
        on_stdin,
    )


# ---------------------------------------------------------------------------
# Image pushed with a mutable tag only
# ---------------------------------------------------------------------------

def mutable_tag_only(image: PushedImage, platform: Platform) -> Tuple[str, str, str]:
    """`(name, description, remediation)`."""
    tag = image.tag or "latest"
    return (
        "Image Pushed With a Mutable Tag Only",
        f"The {platform.run} pushes an image with the tag `{tag}` and never "
        "pushes that image under a tag that does not move, such as the commit "
        f"SHA or a version. The next push moves `{tag}` to a new image. No "
        "tag then ties a stored image to a commit, so the tag cannot show "
        "which build is in production or bring back the last good one.",
        "Push the image under a tag that does not move, for example "
        f"`{platform.fixed_tag}`, and release by that tag or by digest. Keep "
        f"`{tag}` as a second tag if something needs it.",
    )


__all__ = [
    "GITHUB", "GITLAB", "JENKINS", "Platform", "by_mask", "by_setting",
    "ignored_check", "mutable_tag_only", "registry_password", "ssh_no_host_check",
]
