"""
Shell-line checks shared by the GitLab CI, GitHub Actions and Jenkins rules.

The three platforms write shell in different places (a `script:` list, a
`run:` block, an `sh` step), but a weakness in that shell is the same
weakness on each of them. This module answers questions about one shell
line. Rule IDs, locations and wording stay in the platform rule modules.

    line_facts                         everything below, for one line
    logical_lines                      continuation lines joined
    script_image_refs                  images named by `docker run` / `pull`
    built_image_repos                  images the pipeline builds itself
    pushed_images, mutable_only        images pushed, and with which tags
    registry_password_on_command_line  `docker login -p <value>`
    ssh_host_check_disabled            `StrictHostKeyChecking=no`
    line_check_kinds, masked_checks    a scan or test whose failure is ignored

Everything here is a heuristic on text. Each check stays quiet when it
cannot tell: a value held in a variable, an option it does not know, a
command inside a quoted string that runs on another machine.

Cost. The GitHub App scans files that their authors choose, so the work
done here has to stay in proportion to the size of the file. A line is
tokenised at most once (`line_facts`), only when a cheap text check says
it could matter, and never when it is longer than `MAX_LINE_CHARS`.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

# A shell line longer than this was not written by a person. It is left out
# of every check here.
MAX_LINE_CHARS = 16_384

# One simple command: its words, and the operator that follows it.
Command = Tuple[Tuple[str, ...], str]

# ---------------------------------------------------------------------------
# Lines and commands
# ---------------------------------------------------------------------------


def logical_lines(script: Union[str, Iterable[str], None]) -> List[str]:
    """Shell lines with backslash continuations joined.

    Accepts one script body or a list of them (a GitLab `script:` list can
    hold multi-line items). Blank lines, comment lines and lines over
    `MAX_LINE_CHARS` are dropped. The pieces of a continued line are
    counted as they arrive and let go once the limit is passed, so the
    work stays in proportion to the size of the script."""
    if not script:
        return []
    items = [script] if isinstance(script, str) else list(script)
    out: List[str] = []

    def close(parts: List[str]) -> None:
        joined = " ".join(part for part in parts if part)
        if joined and not joined.startswith("#"):
            out.append(joined)

    for item in items:
        parts: List[str] = []
        size = 0
        too_long = False
        for raw in str(item).splitlines():
            line = raw.strip()
            # A comment ends at the end of its line, backslash or not.
            continued = line.endswith("\\") and not (not parts and line.startswith("#"))
            if continued:
                line = line[:-1].rstrip()
            if not too_long:
                parts.append(line)
                size += len(line) + 1
                if size > MAX_LINE_CHARS + 1:
                    too_long, parts = True, []
            if continued:
                continue
            if not too_long:
                close(parts)
            parts, size, too_long = [], 0, False
        if not too_long:
            close(parts)
    return out


# Things in a shell line that are not shell words and would break
# tokenising: a GitHub Actions expression `${{ ... }}` (its body can hold
# quotes and `&&`), a command substitution `$(...)` and a backtick command.
# Each becomes a plain variable name. An expression keeps a name of its
# own, so two expressions can still be told apart. None of these patterns
# can run on past the next opening of its own kind, which keeps the cost
# in proportion to the length of the line when one is never closed.
_GHA_EXPR_RE = re.compile(r"\$\{\{((?:(?!\$\{\{)[^}])*)\}\}")
_SUBSTITUTION_RE = re.compile(r"\$\([^()\n]*\)|`[^`\n]*`")

_OPERATOR_CHARS = frozenset("();<>|&")


def _hide_expressions(line: str) -> str:
    if len(line) > MAX_LINE_CHARS:
        return ""
    if "${{" in line and "}}" in line:
        line = _GHA_EXPR_RE.sub(
            lambda m: "$GHA_" + re.sub(r"\W+", "_", m.group(1).strip()), line
        )
    for _ in range(2):  # one level of nesting: `$(a $(b))`
        if "$(" not in line and "`" not in line:
            break
        line = _SUBSTITUTION_RE.sub("$SUBST", line)
    return line


def _strip_comment(text: str) -> str:
    """`text` without a trailing shell comment. A `#` starts a comment
    only at the start of a word and outside quotes: `echo '### title'`
    has none."""
    quote = ""
    at_word_start = True
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 1
            elif ch == quote:
                quote = ""
            at_word_start = False
        elif ch in "'\"":
            quote = ch
            at_word_start = False
        elif ch == "\\":
            i += 1
            at_word_start = False
        elif ch == "#" and at_word_start:
            return text[:i]
        else:
            at_word_start = ch.isspace()
        i += 1
    return text


def _split(line: str) -> Tuple[Command, ...]:
    text = _strip_comment(_hide_expressions(line))
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        tokens = text.split()

    commands: List[Command] = []
    words: List[str] = []
    skip_next = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token and set(token) <= _OPERATOR_CHARS:
            if "<" in token or ">" in token:
                # A redirection: drop a file-descriptor number before it
                # and the target after it.
                if words and words[-1].isdigit():
                    words.pop()
                skip_next = True
                continue
            # Brackets group commands; what is left is the operator.
            operator = token.replace("(", "").replace(")", "")
            if words:
                commands.append((tuple(words), operator))
                words = []
            elif operator and commands and commands[-1][1] == "":
                # `(cd tests && pytest) || true`: the `||` follows the group.
                commands[-1] = (commands[-1][0], operator)
            if "(" in token and commands:
                # `pytest || (echo failed; exit 1)`: what follows is a
                # group. Mark the operator, so that the group is not read
                # as one simple command.
                commands[-1] = (commands[-1][0], commands[-1][1] + "(")
            continue
        words.append(token)
    if words:
        commands.append((tuple(words), ""))
    return tuple(commands)


def split_commands(line: str) -> List[Tuple[List[str], str]]:
    """One shell line as its simple commands.

    Returns `(words, operator)` pairs, where `operator` is what follows the
    command (`&&`, `||`, `|`, `;` or "" at the end of the line). Quotes are
    removed and redirections are dropped. A line that does not tokenise
    (an open quote) is split on white space instead."""
    if len(line) > MAX_LINE_CHARS:
        return []
    return [(list(words), operator) for words, operator in _split(line)]


_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_KEYWORDS = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{"})
_WRAPPERS = frozenset({"sudo", "exec", "time", "nohup", "env", "command"})
# `npx trivy`, `python -m bandit`, `poetry run pytest`: the tool is what
# these start, so they are not the command to look at.
_RUNNERS_ONE_WORD = frozenset({"npx", "uvx", "pipx", "bunx"})
_RUNNERS_TWO_WORDS = frozenset({
    ("python", "-m"), ("python3", "-m"), ("poetry", "run"), ("pipenv", "run"),
    ("uv", "run"), ("pipx", "run"), ("bundle", "exec"), ("pnpm", "exec"),
    ("pnpm", "dlx"), ("yarn", "dlx"), ("go", "run"),
})


def _basename(word: str) -> str:
    return word.rsplit("/", 1)[-1]


def _strip_prefix(words: Sequence[str], runners: bool = False) -> List[str]:
    """Drop variable assignments, `sudo`-style wrappers and shell keywords
    from the front of a command. With `runners`, also drop `npx`,
    `python -m` and similar, to reach the tool they start."""
    out = list(words)
    while out:
        if out[0] == "command" and tuple(out[1:2]) in (("-v",), ("-V",)):
            return []  # `command -v trivy` asks if the tool exists
        if _ASSIGNMENT_RE.match(out[0]) or out[0] in _SHELL_KEYWORDS or out[0] in _WRAPPERS:
            out.pop(0)
            # `sudo -E`, `env -i`: options of the wrapper itself.
            while out and out[0].startswith("-") and not _ASSIGNMENT_RE.match(out[0]):
                out.pop(0)
            continue
        if runners and _basename(out[0]) in _RUNNERS_ONE_WORD:
            out.pop(0)
            if out and out[0] == "run":
                out.pop(0)
            while out and out[0].startswith("-"):
                out.pop(0)
            continue
        if runners and len(out) > 1 and (_basename(out[0]), out[1]) in _RUNNERS_TWO_WORDS:
            del out[:2]
            continue
        break
    return out


def _flag_values(args: Sequence[str], *names: str) -> List[str]:
    """Every value given to an option, in `--tag x`, `--tag=x` or `-t x` form."""
    values: List[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        for name in names:
            if arg == name and i + 1 < len(args):
                values.append(args[i + 1])
                i += 1
                break
            if arg.startswith(name + "="):
                values.append(arg[len(name) + 1:])
                break
        i += 1
    return values


def _positionals(
    args: Sequence[str],
    value_long: FrozenSet[str],
    value_short: FrozenSet[str],
    bool_long: FrozenSet[str],
    first_only: bool = False,
) -> Optional[List[str]]:
    """The words of a command that are not options.

    Returns None when it meets a long option it does not know, because the
    next word could then be that option's value and not a positional.
    `first_only` stops at the first positional: for `docker run`, what
    follows the image belongs to the container."""
    out: List[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            out.extend(args[i + 1:])
            break
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if "=" in arg or name in bool_long:
                i += 1
            elif name in value_long:
                i += 2
            else:
                return None
            continue
        if arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            if letters[0] in value_short:
                # `-p 80:80` or `-p80:80`
                i += 2 if len(letters) == 1 else 1
            elif letters[-1] in value_short:
                # `-itv /a:/b`: the last letter of a cluster takes the value
                i += 2
            else:
                i += 1
            continue
        out.append(arg)
        if first_only:
            break
        i += 1
    return out


# ---------------------------------------------------------------------------
# Container images named in a script
# ---------------------------------------------------------------------------

_CONTAINER_CLIS = frozenset({"docker", "podman", "nerdctl"})

_RUN_VALUE_LONG = frozenset(
    "--" + name for name in (
        "add-host annotation attach blkio-weight blkio-weight-device cap-add cap-drop "
        "cgroup-parent cgroupns cidfile cpu-count cpu-percent cpu-period cpu-quota "
        "cpu-rt-period cpu-rt-runtime cpu-shares cpus cpuset-cpus cpuset-mems detach-keys "
        "device device-cgroup-rule device-read-bps device-read-iops device-write-bps "
        "device-write-iops dns dns-option dns-search domainname entrypoint env env-file "
        "expose gpus group-add health-cmd health-interval health-retries "
        "health-start-interval health-start-period health-timeout hostname io-maxbandwidth "
        "io-maxiops ip ip6 ipc isolation kernel-memory label label-file link link-local-ip "
        "log-driver log-opt mac-address memory memory-reservation memory-swap "
        "memory-swappiness mount name network network-alias net net-alias oom-score-adj pid "
        "pids-limit platform publish pull restart runtime security-opt shm-size stop-signal "
        "stop-timeout storage-opt sysctl tmpfs ulimit user userns uts volume volume-driver "
        "volumes-from workdir"
    ).split()
)
_RUN_BOOL_LONG = frozenset(
    "--" + name for name in (
        "rm detach init interactive tty privileged read-only publish-all no-healthcheck "
        "oom-kill-disable sig-proxy quiet disable-content-trust"
    ).split()
)
_RUN_VALUE_SHORT = frozenset("acehlmpuvw")

_PULL_VALUE_LONG = frozenset({
    "--platform", "--authfile", "--creds", "--cert-dir", "--arch", "--os", "--variant",
    "--retry", "--retry-delay",
})
_PULL_BOOL_LONG = frozenset({"--quiet", "--disable-content-trust", "--tls-verify"})

# Characters that mean a word is not a literal image reference: a variable,
# a command substitution, a glob, a template.
_NOT_LITERAL_RE = re.compile(r"[$`{}<>*\"'=\s]")


def _is_literal_ref(word: str) -> bool:
    return bool(word) and word[0].isalnum() and not _NOT_LITERAL_RE.search(word)


def _container_command(words: Sequence[str]) -> Optional[Tuple[str, List[str]]]:
    """`(verb, arguments)` when the command is `docker <verb> ...`, with
    `docker container run` and `docker image pull` read as `run` and `pull`."""
    cmd = _strip_prefix(words)
    if len(cmd) < 2 or _basename(cmd[0]) not in _CONTAINER_CLIS:
        return None
    rest = cmd[1:]
    if rest[0] in ("container", "image") and len(rest) > 1:
        rest = rest[1:]
    return rest[0], rest[1:]


def _run_image(args: Sequence[str]) -> Optional[str]:
    """The image word of `docker run <args>`, or None when it cannot be found."""
    found = _positionals(args, _RUN_VALUE_LONG, _RUN_VALUE_SHORT, _RUN_BOOL_LONG, first_only=True)
    return found[0] if found else None


def _image_refs(commands: Sequence[Command]) -> List[str]:
    refs: List[str] = []
    for words, _ in commands:
        command = _container_command(words)
        if not command:
            continue
        verb, args = command
        if verb in ("run", "create"):
            image = _run_image(args)
            candidates = [image] if image else []
        elif verb == "pull":
            if "-a" in args or "--all-tags" in args:
                continue
            candidates = _positionals(args, _PULL_VALUE_LONG, frozenset(), _PULL_BOOL_LONG) or []
        else:
            continue
        refs.extend(c for c in candidates if _is_literal_ref(c))
    return refs


def split_ref(ref: str) -> Tuple[str, Optional[str]]:
    """`(repository, tag)` of an image reference. A reference by digest has
    the tag `@digest`; a reference with no tag has None."""
    ref = ref.strip().strip("\"'")
    if "@" in ref:
        ref = ref.split("@", 1)[0]
        head, sep, tail = ref.rpartition(":")
        return (head if sep and "/" not in tail else ref), "@digest"
    head, sep, tail = ref.rpartition(":")
    if sep and tail and "/" not in tail:
        return head, tail
    return ref, None


def _built_repos(commands: Sequence[Command]) -> List[str]:
    repos: List[str] = []
    for words, _ in commands:
        cmd = _strip_prefix(words)
        if len(cmd) < 2:
            continue
        cli, rest = _basename(cmd[0]), cmd[1:]
        if cli not in _CONTAINER_CLIS and cli != "buildah":
            continue
        if rest[0] in ("image", "buildx") and len(rest) > 1:
            rest = rest[1:]
        verb, args = rest[0], rest[1:]
        names: List[str] = []
        if verb in ("build", "bud"):
            names = _flag_values(args, "-t", "--tag")
        elif verb == "tag":
            names = [a for a in args if not a.startswith("-")][1:]
        elif verb == "import":
            names = [a for a in args if not a.startswith("-")][1:2]
        repos.extend(split_ref(n)[0].lower() for n in names if _is_literal_ref(n))
    return repos


def _loads(commands: Sequence[Command]) -> bool:
    for words, _ in commands:
        command = _container_command(words)
        if command and command[0] == "load":
            return True
    return False


# ---------------------------------------------------------------------------
# Images pushed to a registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PushedImage:
    """One image reference that a command pushes to a registry."""
    ref: str
    repository: str
    tag: Optional[str]      # None: no tag written; "@digest": by digest

    def is_mutable(
        self, mutable_tags: FrozenSet[str], variables: Optional[Dict[str, str]] = None,
    ) -> bool:
        """True when the tag is one that the next push replaces. A
        reference with no tag is `latest` when it is written out in full;
        when it ends in a variable, the variable may carry the tag, so it
        is not counted. A tag that is one variable (`:$TAG`) is read from
        `variables` when the file defines it there (`TAG: latest`)."""
        if self.tag is None:
            return "$" not in self.repository
        tag = self.tag
        named = _WHOLE_VARIABLE_RE.match(tag)
        if named and variables and variables.get(named.group(1)):
            tag = str(variables[named.group(1)]).strip()
        return tag.lower() in mutable_tags


_WHOLE_VARIABLE_RE = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")

_PUSH_VALUE_LONG = frozenset({
    "--platform", "--authfile", "--cert-dir", "--compression-format", "--compression-level",
    "--creds", "--digestfile", "--encrypt-layer", "--encryption-key", "--format", "--retry",
    "--retry-delay", "--sign-by", "--src-creds", "--dest-creds", "--src-authfile",
    "--dest-authfile", "--src-cert-dir", "--dest-cert-dir", "--multi-arch", "--retry-times",
    "--image-refs",
})
_PUSH_BOOL_LONG = frozenset({
    "--quiet", "--disable-content-trust", "--tls-verify", "--compress", "--remove-signatures",
    "--all", "--rm", "--preserve-digests", "--src-tls-verify", "--dest-tls-verify",
    "--insecure", "--index",
})
_PUSH_VALUE_SHORT = frozenset("f")

# Destinations that are a file or the local image store, not a registry.
_LOCAL_TRANSPORTS = (
    "oci-archive:", "docker-archive:", "oci:", "dir:", "containers-storage:",
    "docker-daemon:", "ostree:", "sif:", "tarball:",
)


def _registry_ref(destination: str) -> Optional[str]:
    if destination.startswith("docker://"):
        return destination[len("docker://"):]
    if destination.startswith(_LOCAL_TRANSPORTS):
        return None
    return destination


def _push_destinations(words: Sequence[str]) -> List[str]:
    cmd = _strip_prefix(words)
    if len(cmd) < 2:
        return []
    cli, rest = _basename(cmd[0]), cmd[1:]

    def positionals(args: Sequence[str]) -> List[str]:
        return _positionals(args, _PUSH_VALUE_LONG, _PUSH_VALUE_SHORT, _PUSH_BOOL_LONG) or []

    if cli in _CONTAINER_CLIS:
        if rest[0] in ("image", "buildx") and len(rest) > 1:
            rest = rest[1:]
        verb, args = rest[0], rest[1:]
        if verb == "push":
            if "-a" in args or "--all-tags" in args:
                return []
            found = positionals(args)
            return found[-1:]
        if verb == "build" and "--push" in args:
            return _flag_values(args, "-t", "--tag")
        return []
    if cli == "buildah" and rest[0] == "push":
        return positionals(rest[1:])[-1:]
    if cli == "skopeo" and rest[0] == "copy":
        found = positionals(rest[1:])
        return found[1:2]
    if cli == "crane" and rest[0] in ("push", "copy", "cp"):
        found = positionals(rest[1:])
        return found[1:2]
    if cli == "executor" and "kaniko" in cmd[0] and "--no-push" not in rest:
        return _flag_values(rest, "--destination", "-d")
    return []


_BRACED_VARIABLE_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _pushed(ref: str) -> PushedImage:
    repository, tag = split_ref(ref)
    # `${IMAGE}` and `$IMAGE` are one repository.
    return PushedImage(ref=ref, repository=_BRACED_VARIABLE_RE.sub(r"$\1", repository), tag=tag)


def pushed_image_from_ref(ref: str) -> PushedImage:
    """A `PushedImage` for a reference taken from somewhere other than a
    shell line (the `tags:` input of a build-and-push action)."""
    return _pushed(_hide_expressions(ref.strip()))


def _pushes(commands: Sequence[Command]) -> List[PushedImage]:
    out: List[PushedImage] = []
    for words, _ in commands:
        for destination in _push_destinations(words):
            ref = _registry_ref(destination)
            if ref:
                out.append(_pushed(ref))
    return out


def mutable_only(
    pushes: Iterable[Tuple[str, str, PushedImage]],
    mutable_tags: FrozenSet[str],
    variables: Optional[Dict[str, str]] = None,
) -> List[Tuple[str, str, PushedImage]]:
    """From every `(location, evidence, image)` push in a pipeline, the
    first push of each repository that is only ever pushed with a mutable
    tag. A repository that also gets a tag from a variable (a commit SHA,
    a version) or a digest is not returned. `variables` is what the file
    itself sets for the whole pipeline, to read a tag such as `:$TAG`."""
    by_repo: Dict[str, List[Tuple[str, str, PushedImage]]] = {}
    for item in pushes:
        by_repo.setdefault(item[2].repository, []).append(item)
    return [
        items[0] for items in by_repo.values()
        if all(image.is_mutable(mutable_tags, variables) for _, _, image in items)
    ]


# ---------------------------------------------------------------------------
# Registry password on the command line
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CommandLinePassword:
    tool: str               # "docker", "helm registry", ...
    literal: bool           # a password itself is written in the file
    evidence: str           # the line, with every literal password masked
    job_token: bool = False  # the value is a token that ends with the job


_WORD = r"""(?:"[^"]*"|'[^']*'|[^\s|;&"']+)"""

# `<tool> [options] login <arguments>`. Options can stand before `login`
# (`docker --config dir login`). The arguments run to the end of the
# command; a `;`, `&` or `|` inside quotes does not end them.
_REGISTRY_LOGIN_RE = re.compile(
    r"\b(?P<tool>docker|podman|buildah|nerdctl|skopeo|oras|cosign|helm\s+registry|"
    r"crane\s+auth|regctl\s+registry)"
    r"(?:\s+(?!login\b)" + _WORD + r"){0,8}?"
    r"\s+login\b"
    r"""(?P<args>(?:"[^"]*"|'[^']*'|[^|;&\n"'])*)""",
    re.I,
)
# `-p value`, `-pvalue`, `--password value`, `--password=value`.
# `--password-stdin` is the safe form and does not match.
_PASSWORD_FLAG_RE = re.compile(
    r"""(?:^|\s)(?:(?:-p|--password)(?:=|\s+)|-p(?=[^\s=-]))"""
    r"""(?P<value>"[^"]*"|'[^']*'|[^\s"']+)"""
)
# A value that names where the password is, not the password: `$VAR`,
# `${VAR}`, `$(cmd)`, `${{ secrets.X }}`, a backtick command, `%VAR%`.
_REFERENCE_RE = re.compile(r"^(?:\$|`|%\w+%)")
# Tokens that the CI system makes for one job and that stop working when
# the job ends. On a command line they are exposed for a short time only.
_JOB_TOKEN_RE = re.compile(
    r"""^\$\{?\{?\s*(?:secrets\s*\.\s*)?"""
    r"""(?:CI_JOB_TOKEN|CI_REGISTRY_PASSWORD|GITHUB_TOKEN|github\s*\.\s*token)\b"""
)
# A registry on the job's own machine: a throwaway started for a test. Its
# login is not a credential that anyone else can use.
_LOCAL_REGISTRY_RE = re.compile(
    r"""(?:^|[\s/"'=])(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[\s/"']|$)"""
)


def _logins(text: str) -> List[Tuple[str, int, int, bool, bool]]:
    """`(tool, value start, value end, literal, job token)` for every
    registry login in `text` that gives a password as an argument. A line
    can hold more than one login; all of them are read."""
    out: List[Tuple[str, int, int, bool, bool]] = []
    for login in _REGISTRY_LOGIN_RE.finditer(text):
        args = login.group("args")
        if _LOCAL_REGISTRY_RE.search(args):
            continue
        tool = re.sub(r"\s+", " ", login.group("tool").lower())
        # The option can be given more than once; the tool uses the last.
        for flag in _PASSWORD_FLAG_RE.finditer(args):
            value = flag.group("value").strip("\"'")
            if not value:
                continue
            start = login.start("args") + flag.start("value")
            end = login.start("args") + flag.end("value")
            literal = not _REFERENCE_RE.match(value)
            # `${{ secrets.GITHUB_TOKEN }}` is split at its spaces by the
            # value pattern, so the job-token check reads on from the value.
            job_token = not literal and bool(_JOB_TOKEN_RE.match(text[start:].lstrip("\"'")))
            out.append((tool, start, end, literal, job_token))
    return out


# Two more places where a password is an argument on lines that the script
# rules show: `sshpass -p secret ssh ...` and `skopeo copy --dest-creds
# user:secret ...`. They are masked in evidence; no rule reports them.
_OTHER_PASSWORD_RE = re.compile(
    r"""(?:\bsshpass\s+-p\s*|--(?:src-|dest-)?creds(?:=|\s+))"""
    r"""(?P<value>"[^"]*"|'[^']*'|[^\s"']+)"""
)


def mask_registry_passwords(text: str) -> str:
    """`text` with every registry password that is written out in full
    replaced by `****`. A reference (`$VAR`) is left: it is not the
    password. The engine puts every finding's evidence through this, so
    a rule that shows a script line cannot print a password that another
    rule masks."""
    if not text:
        return text
    spans: List[Tuple[int, int]] = []
    if "login" in text:
        spans += [(start, end) for _, start, end, literal, _ in _logins(text) if literal]
    if "sshpass" in text or "creds" in text:
        for found in _OTHER_PASSWORD_RE.finditer(text):
            if not _REFERENCE_RE.match(found.group("value").strip("\"'")):
                spans.append((found.start("value"), found.end("value")))
    for start, end in sorted(spans, reverse=True):
        text = text[:start] + "****" + text[end:]
    return text


def _registry_password(line: str) -> Optional[CommandLinePassword]:
    logins = _logins(line)
    if not logins:
        return None
    literal = any(entry[3] for entry in logins)
    # The finding is about the worst login on the line.
    tool = next((entry[0] for entry in logins if entry[3]), logins[0][0])
    return CommandLinePassword(
        tool=tool,
        literal=literal,
        evidence=mask_registry_passwords(line).strip()[:200],
        job_token=not literal and all(entry[4] for entry in logins),
    )


# ---------------------------------------------------------------------------
# SSH without a host identity check
# ---------------------------------------------------------------------------

# `accept-new` is not here: it trusts a host the first time only, which is
# a weaker check, not no check.
_SSH_NO_HOST_CHECK_RE = re.compile(
    r"StrictHostKeyChecking(?:\s*=\s*|\s+)[\"']?(?:no|off|false)\b"
    r"|ANSIBLE_HOST_KEY_CHECKING\s*=\s*[\"']?(?:false|no|0)\b"
    r"|host_key_checking\s*=\s*(?:false|no)\b",
    re.I,
)


def _ssh_no_host_check(line: str) -> Optional[str]:
    found = _SSH_NO_HOST_CHECK_RE.search(line)
    return found.group(0) if found else None


# ---------------------------------------------------------------------------
# Scans and tests, and whether their failure is ignored
# ---------------------------------------------------------------------------

# Tools whose exit status is meant to stop a pipeline.
_SCAN_TOOLS = frozenset({
    "trivy", "grype", "snyk", "semgrep", "gitleaks", "trufflehog", "checkov", "kics",
    "tfsec", "terrascan", "bandit", "gosec", "brakeman", "govulncheck", "osv-scanner",
    "pip-audit", "bundler-audit", "bundle-audit", "dockle", "kubesec", "kube-bench",
    "zizmor", "ciguard", "dependency-check", "dependency-check.sh", "detect-secrets",
    "nuclei", "clair-scanner", "safety", "njsscan", "zap-baseline.py", "zap-full-scan.py",
    "zap-api-scan.py",
})
_SCAN_IMAGE_RE = re.compile(
    r"(?:^|/)(?:trivy|grype|snyk|semgrep|gitleaks|trufflehog|checkov|kics|tfsec|terrascan|"
    r"bandit|gosec|dockle|kubesec|zizmor|ciguard|nuclei|osv-scanner|dependency-check|"
    r"zap2docker[\w-]*|zaproxy)(?:[:@]|$)",
    re.I,
)
_SCAN_PHRASE_RE = re.compile(
    r"^(?:(?:npm|pnpm|yarn)\s+(?:npm\s+)?audit\b"
    r"|cargo\s+audit\b"
    r"|composer\s+audit\b"
    r"|bundler?[\s-]audit\b"
    r"|docker\s+scout\s+cves\b"
    r"|cosign\s+verify"
    r"|(?:\./)?(?:mvnw?|gradlew?)\b.*dependency-?check)",
    re.I,
)
_NOT_A_RUN = frozenset({"--version", "-v", "version", "--help", "-h", "help", "install", "auth"})

_TEST_TOOLS = frozenset({
    "pytest", "py.test", "tox", "nox", "nosetests", "unittest", "jest", "mocha", "vitest",
    "phpunit", "rspec", "behave", "ctest", "bats", "karma", "ava",
})
_TEST_PHRASE_RE = re.compile(
    r"^(?:(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|t)(?:[:\s]|$)"
    r"|(?:go|cargo|dotnet|mix|swift|flutter|deno|bun)\s+test\b"
    r"|(?:\./)?(?:mvnw?)\b.*\b(?:test|verify)\b"
    r"|(?:\./)?(?:gradlew?)\b.*\b(?:test|check)\b"
    r"|rake\s+(?:test|spec)\b"
    r"|make\s+(?:tests?|check)\b"
    r"|(?:cypress\s+run|playwright\s+test)\b)",
    re.I,
)
# A script kept in the tests directory: `./tests/check_site.sh`.
_TEST_SCRIPT_RE = re.compile(r"^(?:\./)?tests?/[\w./-]+$")


def _command_check_kind(words: Sequence[str]) -> Optional[str]:
    """"scan" or "test" when one simple command runs a security scanner or
    a test, else None. Installing a tool, or asking its version, is not
    running it."""
    container = _container_command(words)
    if container and container[0] == "run":
        image = _run_image(container[1])
        return "scan" if image and _SCAN_IMAGE_RE.search(image) else None

    cmd = _strip_prefix(words, runners=True)
    if not cmd:
        return None
    text = " ".join(cmd)
    tool = _basename(cmd[0]).lower()
    if any(word in _NOT_A_RUN for word in cmd[1:2]):
        return None
    if _SCAN_PHRASE_RE.match(text):
        return "scan"
    if tool in _SCAN_TOOLS:
        if tool == "snyk" and "test" not in cmd:
            return None  # `snyk monitor` reports; it does not stop a build
        return "scan"
    if tool in _TEST_TOOLS or _TEST_PHRASE_RE.match(text) or _TEST_SCRIPT_RE.match(cmd[0]):
        return "test"
    return None


_ALWAYS_TRUE = frozenset({"true", ":", "/bin/true", "/usr/bin/true"})
# Options that tell a scanner to exit 0 whatever it finds.
_NEVER_FAIL_FLAGS = frozenset({"--soft-fail", "--exit-zero", "--exit-code=0", "--no-fail"})


def _never_fail_flag(words: Sequence[str]) -> Optional[str]:
    """The option on a scan command that makes it pass whatever it finds:
    `checkov --soft-fail`, `bandit --exit-zero`, `trivy --exit-code 0`."""
    for i, word in enumerate(words):
        if word in _NEVER_FAIL_FLAGS:
            return word
        if word == "--exit-code" and tuple(words[i + 1:i + 2]) == ("0",):
            return "--exit-code 0"
    return None


def _never_fails(words: Sequence[str], is_last: bool) -> bool:
    if not words:
        return False
    if words[0] in _ALWAYS_TRUE:
        return True
    if words[0] == "exit" and tuple(words[1:2]) == ("0",):
        return True
    # `|| echo "failed"` hides the failure only when nothing follows it.
    return words[0] in ("echo", "printf") and is_last


def _masked(commands: Sequence[Command]) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    i = 0
    while i < len(commands):
        # A pipeline (`a | b`) fails or passes as one unit.
        j = i
        while commands[j][1] == "|" and j + 1 < len(commands):
            j += 1
        kinds = sorted({k for k in (_command_check_kind(w) for w, _ in commands[i:j + 1]) if k})
        if kinds and commands[j][1] == "||" and j + 1 < len(commands):
            fallback, after = commands[j + 1]
            if _never_fails(fallback, is_last=(after in ("", ";"))):
                mask = ("|| " + " ".join(fallback))[:60]
                out.extend((kind, mask) for kind in kinds)
        for words, _ in commands[i:j + 1]:
            if _command_check_kind(words) == "scan":
                flag = _never_fail_flag(words)
                if flag:
                    out.append(("scan", flag))
        i = j + 1
    return out


# ---------------------------------------------------------------------------
# Everything about one line, worked out once
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LineFacts:
    """What the checks in this module found on one shell line."""
    images: Tuple[str, ...] = ()                    # images it runs or pulls
    built: Tuple[str, ...] = ()                     # repositories it builds or tags
    loads: bool = False                             # `docker load`
    pushes: Tuple[PushedImage, ...] = ()            # images it pushes to a registry
    password: Optional[CommandLinePassword] = None  # registry password as an argument
    ssh_no_host_check: Optional[str] = None         # the setting that turns the check off
    kinds: FrozenSet[str] = frozenset()             # "scan", "test"
    masked: Tuple[Tuple[str, str], ...] = ()        # (kind, mask): `|| true`, or `--soft-fail`


_NO_FACTS = LineFacts()

# A line that holds none of these words has no facts, and is not tokenised.
# This must name every word that a check above can start from.
_COULD_MATTER_RE = re.compile(
    "|".join(sorted(
        {re.escape(word) for word in _SCAN_TOOLS | _TEST_TOOLS}
        | {
            "docker", "podman", "nerdctl", "buildah", "skopeo", "crane", "kaniko",
            "login", "hostkeychecking", "host_key_checking", "npm", "pnpm", "yarn", "bun",
            "audit", "cosign", "test", "check", "verify", "spec", "cypress", "playwright",
        },
        key=len, reverse=True,
    )),
    re.I,
)


# Lines up to this length are remembered for the length of one scan (the
# same line often stands in many jobs). Longer ones are worked out each
# time, so the cache cannot hold much memory whatever a file contains.
_CACHED_LINE_CHARS = 512


def line_facts(line: str) -> LineFacts:
    """Every fact about one shell line, from one pass over it. The rule
    modules and the functions below all read from this, so a line that
    several rules look at is tokenised once."""
    if len(line) > MAX_LINE_CHARS or not _COULD_MATTER_RE.search(line):
        return _NO_FACTS
    return _cached_facts(line) if len(line) <= _CACHED_LINE_CHARS else _facts(line)


@lru_cache(maxsize=4096)
def _cached_facts(line: str) -> LineFacts:
    return _facts(line)


def forget_lines() -> None:
    """Empty the line cache. The engine calls this at the end of a scan."""
    _cached_facts.cache_clear()


def _facts(line: str) -> LineFacts:
    commands = _split(line)
    return LineFacts(
        images=tuple(_image_refs(commands)),
        built=tuple(_built_repos(commands)),
        loads=_loads(commands),
        pushes=tuple(_pushes(commands)),
        password=_registry_password(line),
        ssh_no_host_check=_ssh_no_host_check(line),
        kinds=frozenset(k for k in (_command_check_kind(w) for w, _ in commands) if k),
        masked=tuple(_masked(commands)),
    )


def script_image_refs(line: str) -> List[str]:
    """Container images that one shell line runs or pulls, as written.

    Only literal references are returned. `docker run "$IMAGE"` and
    `docker run node:$VERSION` give nothing: the file does not say which
    image that is."""
    return list(line_facts(line).images)


def built_image_repos(line: str) -> List[str]:
    """Repositories of images that this line builds or tags locally
    (`docker build -t name`, `docker tag src name`). A later `docker run
    name` then refers to the pipeline's own image, not to a registry."""
    return list(line_facts(line).built)


def loads_image_from_file(line: str) -> bool:
    """True for `docker load`: images then exist under names the file
    does not show."""
    return line_facts(line).loads


def pushed_images(line: str) -> List[PushedImage]:
    """Images that one shell line pushes to a registry. A push to a file
    (`oci-archive:`) or to the local image store is not one."""
    return list(line_facts(line).pushes)


def registry_password_on_command_line(line: str) -> Optional[CommandLinePassword]:
    """A registry login that gives the password as an argument.

    Other processes on the same machine can read a command line, and some
    CI systems print it. `--password-stdin` avoids both."""
    return line_facts(line).password


def ssh_host_check_disabled(line: str) -> Optional[str]:
    """The setting on this line that turns off the SSH host key check, or
    None. With the check off, the client accepts any server that answers."""
    return line_facts(line).ssh_no_host_check


def line_check_kinds(line: str) -> Set[str]:
    """Which kinds of check ("scan", "test") this shell line runs."""
    return set(line_facts(line).kinds)


def masked_checks(line: str) -> List[Tuple[str, str]]:
    """`(kind, mask)` for each scan or test on this line whose failure the
    line throws away: `trivy image app || true`."""
    return list(line_facts(line).masked)


def script_images(
    located: Iterable[Tuple[str, str, LineFacts]],
    also_built: Iterable[str] = (),
) -> List[Tuple[str, str]]:
    """`(location, image)` for every registry image that the scripts of a
    pipeline run or pull, from `(location, line, facts)` for each line.
    `also_built` names repositories that the pipeline builds by some other
    means than a script line (a build action).

    The whole pipeline is given at once because an image that one job
    builds (`docker build -t app .`) is often run by another (`docker run
    app`), and that is the pipeline's own image, not one from a registry.
    The same image twice in one location is returned once."""
    located = list(located)
    built = {repo for _, _, facts in located for repo in facts.built}
    built |= {repo.lower() for repo in also_built}
    loads = any(facts.loads for _, _, facts in located)
    out: List[Tuple[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    for location, _, facts in located:
        for ref in facts.images:
            repository, tag = split_ref(ref)
            if repository.lower() in built:
                continue
            # After `docker load`, a bare name with no tag is most likely
            # an image that came from the file.
            if loads and tag is None and "/" not in repository:
                continue
            if (location, ref) not in seen:
                seen.add((location, ref))
                out.append((location, ref))
    return out


__all__ = [
    "MAX_LINE_CHARS", "CommandLinePassword", "LineFacts", "PushedImage",
    "built_image_repos", "forget_lines", "line_check_kinds", "line_facts",
    "loads_image_from_file",
    "logical_lines", "mask_registry_passwords", "masked_checks", "mutable_only",
    "pushed_image_from_ref",
    "pushed_images", "registry_password_on_command_line", "script_image_refs",
    "script_images", "split_commands", "split_ref", "ssh_host_check_disabled",
]
