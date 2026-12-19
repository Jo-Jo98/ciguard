"""
One way to load YAML, for every place ciguard reads a YAML file.

Two problems are solved here, and both came out of fuzz finding #46.

1. PyYAML raises more than `yaml.YAMLError`.

   Its scalar constructors convert text without checking it first, so a
   malformed value surfaces as whatever the conversion raised:

       !!int           IndexError  (indexes into an empty string)
       2026-02-30      ValueError  (day is out of range for month)
       !!bool x        KeyError
       !!timestamp ''  AttributeError

   Callers that catch only `yaml.YAMLError` let these escape. `load()`
   raises `InvalidYAML`, a `ValueError`, for anything wrong with a document.

2. PyYAML rejects files that the CI platforms accept.

   GitLab CI, GitHub Actions and every other consumer of a pipeline file
   read `BUILD_DATE: 2026-02-30` as a string. PyYAML's YAML 1.1 resolver
   sees a timestamp, fails to build one, and the whole file fails to load.
   A file ciguard cannot load is a file ciguard does not scan, so one such
   line was enough to hide every finding in a pipeline that still ran.

   `SafeLoader` keeps PyYAML's typed scalars when they convert, and falls
   back to the plain string when they do not. That is the reading the CI
   platform gives the value, so the file loads and is scanned.

3. A tiny file can describe an enormous document.

   YAML aliases let a value be reused, and reuse nests: ten references to
   a list of ten references, nine levels deep, is a billion values in under
   500 bytes ("billion laughs"). PyYAML loads that cheaply, because every
   reference points at one shared object. The cost comes afterwards, when a
   parser walks or copies the structure: measured on ciguard's parsers, a
   488-byte file took 17 seconds and 1.4 GB, and one level more did not
   finish. A file-size limit does not help; the file is small.

   `load()` measures the document as it would be once every alias is
   followed, before building anything, and refuses one over
   `MAX_EXPANDED_NODES`.

The loader is still a safe loader: it constructs only plain Python scalars,
lists and dicts, exactly like `yaml.SafeLoader`. The fallback only ever
returns the scalar's own text.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple, Type

import yaml
from yaml.constructor import SafeConstructor


# The most values a document may hold once every alias is followed. Real
# pipeline files are far below this: the 10 MB file-size limit already caps
# a file without aliases at a few hundred thousand values, and ordinary use
# of anchors (shared defaults, `<<:` merges) multiplies that by little. At
# this size the parsers take well under a second.
MAX_EXPANDED_NODES = 1_000_000


class InvalidYAML(ValueError):
    """The document is not YAML that ciguard can read.

    `str(exc)` is `"Invalid YAML: <detail>"`; `exc.detail` is the detail
    alone, for callers that build their own message.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(f"Invalid YAML: {detail}")
        self.detail = detail


class SafeLoader(yaml.SafeLoader):
    """`yaml.SafeLoader` whose scalar constructors fall back to the plain
    string instead of raising on a value they cannot convert."""


def _tolerant(method_name: str):
    convert = getattr(SafeConstructor, method_name)

    def construct(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
        try:
            return convert(loader, node)
        except yaml.YAMLError:
            raise  # a structural problem (for example `!!int [1]`), not a bad value
        except Exception:
            return loader.construct_scalar(node)

    construct.__name__ = f"tolerant_{method_name}"
    return construct


# Registered on the subclass only: PyYAML copies the constructor table the
# first time a subclass adds to it, so `yaml.SafeLoader` itself is untouched.
for _tag, _method in (
    ("tag:yaml.org,2002:int", "construct_yaml_int"),
    ("tag:yaml.org,2002:float", "construct_yaml_float"),
    ("tag:yaml.org,2002:bool", "construct_yaml_bool"),
    ("tag:yaml.org,2002:timestamp", "construct_yaml_timestamp"),
):
    SafeLoader.add_constructor(_tag, _tolerant(_method))


def expanded_size(root: yaml.Node, limit: int = MAX_EXPANDED_NODES) -> int:
    """Number of values under `root` with every alias followed, capped at
    `limit + 1`.

    Aliased nodes are shared objects in PyYAML's node graph, so each
    distinct node is sized once and reused: the cost is proportional to
    what is written in the file, not to what it expands to. A node that
    contains itself (`&a [*a]`) counts its own back-reference as nothing;
    such a document is infinite however it is counted, and the parsers
    reject it on their own when they recurse into it.
    """
    sizes: Dict[int, int] = {}
    # Nodes whose children are being sized. Meeting one again means the
    # document refers back to a node from inside it; without this set a
    # self-referencing document would be walked for ever.
    in_progress = set()
    stack: List[Tuple[yaml.Node, bool]] = [(root, False)]
    while stack:
        node, children_done = stack.pop()
        key = id(node)
        if key in sizes:
            continue
        if isinstance(node, yaml.SequenceNode):
            children = node.value
        elif isinstance(node, yaml.MappingNode):
            children = [part for pair in node.value for part in pair]
        else:
            children = []
        if not children_done:
            if key in in_progress:
                continue
            in_progress.add(key)
            stack.append((node, True))
            stack.extend(
                (child, False) for child in children
                if id(child) not in sizes and id(child) not in in_progress
            )
        else:
            total = 1 + sum(sizes.get(id(child), 0) for child in children)
            sizes[key] = min(total, limit + 1)
    return sizes[id(root)]


def load(stream: Any, loader: Type[yaml.SafeLoader] = SafeLoader) -> Any:
    """Load one YAML document from text or an open file.

    Raises `InvalidYAML` (a `ValueError`) for anything wrong with the
    document, and nothing else. `loader` must be `SafeLoader` or a subclass
    of it.
    """
    if not (isinstance(loader, type) and issubclass(loader, yaml.SafeLoader)):
        raise TypeError("loader must be a yaml.SafeLoader subclass")
    try:
        # The two halves of `yaml.load`, with the size check in between:
        # compose the node graph, measure it, and only then build objects.
        instance = loader(stream)
        try:
            node = instance.get_single_node()
            if node is None:
                return None
            if expanded_size(node) > MAX_EXPANDED_NODES:
                raise InvalidYAML(
                    f"the document expands to more than {MAX_EXPANDED_NODES:,} values "
                    "once its aliases are followed"
                )
            return instance.construct_document(node)
        finally:
            instance.dispose()
    except InvalidYAML:
        raise
    except yaml.YAMLError as exc:
        raise InvalidYAML(str(exc)) from exc
    except RecursionError as exc:
        raise InvalidYAML("input nests deeper than the parser can handle") from exc
    except MemoryError:
        raise
    except Exception as exc:  # anything PyYAML let through: see the module docstring
        raise InvalidYAML(f"{type(exc).__name__} while reading a value ({exc})") from exc


__all__ = ["InvalidYAML", "MAX_EXPANDED_NODES", "SafeLoader", "expanded_size", "load"]
