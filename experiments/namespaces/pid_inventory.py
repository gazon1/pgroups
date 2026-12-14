"""The PID producers and consumers of the pinned consumer, inventoried.

THE INVENTORY IS CHECKED, NOT CLAIMED.  The table lives in
`docs/pid-inventory.md`, and this module reads the pinned checkout with the
AST and compares every PID callsite it finds with that table: a callsite
the table does not name is a DRIFT, and a row the scan does not find is a
STALE row.  Both are failures - an inventory that does not cover the code
is not an inventory, and a table that covers a code that moved is a table
of the past.

COMPLETENESS AND CORRECTNESS ARE TWO DIFFERENT PROOFS.  The table says
that every callsite is covered; the CODE says what class a callsite has.
The first is proved by the scan (every callsite of the AST is a row of the
table, and every row is a callsite of the AST).  The second is proved by
the DERIVATION: the class of a callsite follows from what the code does
with the pid - a `/proc/self` path is the reader's own, a `/proc/<pid>`
path is the pid the host's procfs named, a child of the reader is the
reader's own child - and the table must agree with it.  A table that
swapped two classes would still be COMPLETE, and the derivation is what
notices.

WHAT THE DERIVATION DOES NOT FOLLOW.  The derivation is intra-procedural:
it follows a pid from the assignment that made it to the call that consumes
it, inside one scope (and through the module-level names of the file).  A
pid that crosses a function boundary is NOT followed, and a call that
receives a pid from an argument of its own is not derivable at all.  The
rows that the code cannot decide are not guessed: they are the rows the
document has to NAME as unsupported.

WHAT COUNTS AS A PID CALLSITE: a call that produces a pid (`getpid`,
`fork`, a child process), a call that consumes one (`kill`, `waitpid`,
`pidfd_open`), and a path that NAMES one (`/proc/<pid>/...`).  The scan
also reads the Python source that the consumer embeds in a string and runs
as a script - the bound wrapper is such a script, and its `kill` and
`waitpid` are callsites like any other.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

#: The APIs that produce a pid.
PRODUCERS = {
    "os.getpid",
    "os.getppid",
    "os.fork",
    "os.forkpty",
    "subprocess.Popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
}

#: The APIs that consume a pid.
CONSUMERS = {
    "os.kill",
    "os.killpg",
    "os.waitpid",
    "os.waitid",
    "os.pidfd_open",
    "os.setpgid",
    "os.getpgid",
    "os.getsid",
    "signal.pidfd_send_signal",
}

ALL_APIS = PRODUCERS | CONSUMERS

#: The APIs that ACT on a process by a pid: a signal, a wait, a pidfd.
#: These are the boundary the issue is about: a pid that reaches one of
#: them is a pid that can do something to a process.
SIGNALLING = {
    "os.kill",
    "os.killpg",
    "os.waitpid",
    "os.waitid",
    "os.pidfd_open",
    "signal.pidfd_send_signal",
}

#: The APIs that act on a process by a pid, and the ones that only ask
#: about one.  A pid that reaches any of them is a pid that names a
#: process, and the namespace of that number matters.
PROCESS_APIS = SIGNALLING | {"os.setpgid", "os.getpgid", "os.getsid"}

#: The classes of the issue: a HOST pid (the number the host gives a
#: process), a NAMESPACE-LOCAL pid (the number inside a PID namespace) and
#: a DIAGNOSTIC-ONLY use (a pid in a name, in a message or in a log).
HOST_PID = "host-pid"
NAMESPACE_LOCAL = "namespace-local"
DIAGNOSTIC_ONLY = "diagnostic-only"

CLASSES = (HOST_PID, NAMESPACE_LOCAL, DIAGNOSTIC_ONLY)

#: The marker of a class the CODE cannot decide: the pid belongs to the
#: namespace of whoever READS the path, and the AST does not see where the
#: reader runs.  Such a row has to be NAMED as unsupported.
READER_RELATIVE = "reader-relative"

#: The section of the document that names the unsupported rows.
UNSUPPORTED_SECTION = "## The paths that are NOT ready for a PID namespace"

_PROC_PATH = re.compile(r"^/proc/\S*$")
_LITERAL_PID = re.compile(r"^/proc/\d+/")


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def _proc_path(node: ast.AST) -> str | None:
    """The `/proc` path a constant names, with the dynamic parts named."""

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        text = node.value
    elif isinstance(node, ast.JoinedStr):
        pieces = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                pieces.append(value.value)
            else:
                pieces.append("<...>")
        text = "".join(pieces)
    else:
        return None
    if text != "/proc" and "/proc/" not in text:
        return None
    # Prose that merely MENTIONS a path is not a path.
    if text != "/proc" and not _PROC_PATH.match(text) and "/proc/{" not in text:
        return None
    return text


def _docstring_nodes(tree: ast.AST) -> set[int]:
    """The constants that are docstrings, and not a path."""

    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr):
                value = body[0].value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    found.add(id(value))
    return found


def _calls_in(tree: ast.AST, docstrings: set[int]) -> list[tuple[str, str, int, int]]:
    """Every pid callsite of a tree: (the call, the path, where it is)."""

    # The pieces of an f-string are not callsites of their own: the path is
    # the whole f-string, and its parts would name the same path twice.
    pieces: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                pieces.add(id(value))
    parents: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    found: list[tuple[str, str, int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name in ALL_APIS:
                found.append((name, "", node.lineno, node.col_offset))
        elif (
            isinstance(node, ast.Constant) and id(node) not in docstrings and id(node) not in pieces
        ):
            path = _proc_path(node)
            # The `/proc` directory itself is a callsite only where it is
            # ENUMERATED: the names in it are the pids of the host.
            if path == "/proc" and not _enumerates(parents.get(id(node))):
                path = None
            if path:
                found.append((path, path, node.lineno, node.col_offset))
        elif isinstance(node, ast.JoinedStr):
            path = _proc_path(node)
            if path:
                found.append((path, path, node.lineno, node.col_offset))
    found.sort(key=lambda item: (item[2], item[3]))
    return found


def _enumerates(parent: ast.AST | None) -> bool:
    """Whether a node is the argument of a directory enumeration."""

    if not isinstance(parent, ast.Call):
        return False
    name = _dotted(parent.func)
    return name in ("os.scandir", "os.listdir", "glob.glob", "pathlib.Path.glob")


def _script_calls(source: str) -> list[tuple[str, str, int, int]]:
    """The pid callsites of an EMBEDDED script, if it is Python at all."""

    tree = _script_tree(source)
    if tree is None:
        return []
    return _calls_in(tree, _docstring_nodes(tree))


def _script_tree(source: str) -> ast.AST | None:
    """The tree of an EMBEDDED script, if it is Python at all."""

    try:
        return ast.parse(source)
    except SyntaxError:
        return None


def _numbered(calls: list[tuple[str, str, int, int]]) -> list[tuple[str, str, int, int, int]]:
    """The calls of a scope, numbered PER CALL - so an unrelated call that
    is added does not renumber the others."""

    counts: dict[str, int] = {}
    numbered: list[tuple[str, str, int, int, int]] = []
    for call, path_name, line, column in calls:
        counts[call] = counts.get(call, 0) + 1
        numbered.append((call, path_name, counts[call], line, column))
    return numbered


def _script_text(node: ast.AST) -> str | None:
    """The text of a script constant, however it is built.

    An f-string part becomes a placeholder: the scan needs the SHAPE of the
    script, and the text of an interpolated number does not change the
    calls the script makes.
    """

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        pieces = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                pieces.append(value.value)
            else:
                pieces.append("0")
        return "".join(pieces)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _script_text(node.left)
        right = _script_text(node.right)
        if left is None or right is None:
            return None
        return left + right
    return None


# ------------------------------------------------------------------------
# THE FACTS OF A SCOPE: where a pid comes from, and what consumes it
# ------------------------------------------------------------------------


def _names(target: ast.AST) -> list[str]:
    """The names a target binds."""

    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        found: list[str] = []
        for element in target.elts:
            found.extend(_names(element))
        return found
    return []


def _producer_kind(value: ast.AST) -> str:
    """What kind of pid a call produces, if it produces one.

    `own-pid` is the pid of the reader itself, `child-pid` is the pid of
    a process the reader started.  The two are the whole difference the
    issue is about: a child of the reader is in the reader's namespace.
    """

    if not isinstance(value, ast.Call):
        return ""
    name = _dotted(value.func)
    if name is None:
        return ""
    if name == "os.getpid":
        return "own-pid"
    if name in ("os.fork", "os.forkpty"):
        return "child-pid"
    if name.startswith("subprocess."):
        return "child-pid"
    if name in ("os.waitpid", "os.waitid"):
        # The pid of the child that was waited for.
        return "child-pid"
    return ""


def _assignments(tree: ast.AST) -> dict[str, str]:
    """The variables a scope binds to a pid, and what kind of pid it is."""

    producers: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            kind = _producer_kind(node.value)
            if not kind:
                continue
            for target in node.targets:
                names = _names(target)
                if isinstance(target, (ast.Tuple, ast.List)) and kind == "child-pid":
                    # `pid, status = os.waitpid(...)`: only the first name
                    # is a pid.
                    names = names[:1]
                for name in names:
                    producers[name] = kind
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            kind = _producer_kind(node.value)
            if kind:
                for name in _names(node.target):
                    producers[name] = kind
    return producers


def _source_of(argument: ast.AST | None, producers: dict[str, str]) -> str:
    """Where the pid of a call comes from."""

    if argument is None:
        return ""
    if isinstance(argument, ast.Constant) and argument.value == 0:
        # Zero is the caller's own pid, or the caller's own process group.
        return "own-pid"
    if isinstance(argument, ast.Name):
        return producers.get(argument.id, "")
    if isinstance(argument, ast.Call):
        return _producer_kind(argument)
    return ""


def _scope_facts(tree: ast.AST, outer: dict[str, str]) -> dict[str, Any]:
    """The facts of a scope: the pid sources and the calls that use them."""

    producers = dict(outer)
    producers.update(_assignments(tree))
    signals: list[dict[str, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        if name not in PROCESS_APIS:
            continue
        argument = node.args[0] if node.args else None
        source = _source_of(argument, producers)
        signals.append(
            {
                "call": name,
                "source": source,
                "line": str(node.lineno),
                "column": str(node.col_offset),
                "argument_line": str(argument.lineno) if argument is not None else "",
                "argument_column": str(argument.col_offset) if argument is not None else "",
            }
        )
    # The pids that are only a NAME: a getpid inside a string is a name and
    # not a number that acts on a process.
    named: set[tuple[int, int]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.JoinedStr):
            continue
        for value in node.values:
            if not isinstance(value, ast.FormattedValue):
                continue
            inner = value.value
            if isinstance(inner, ast.Call) and _dotted(inner.func) == "os.getpid":
                named.add((inner.lineno, inner.col_offset))
    return {"producers": producers, "signals": signals, "named": named}


def _path_facts(paths: list[str]) -> dict[str, bool]:
    """What the `/proc` paths of a scope say about the pids they name."""

    facts = {"host": False, "self": False, "reader_relative": False}
    for path in paths:
        if not path.startswith("/proc"):
            continue
        if "/proc/self" in path:
            facts["self"] = True
        elif "<...>" in path or path == "/proc":
            facts["host"] = True
        elif _LITERAL_PID.match(path):
            # A literal pid of the procfs that is read: the pid belongs to
            # the namespace of the READER, and the AST does not see where
            # the reader runs.
            facts["reader_relative"] = True
        else:
            # A table the kernel fills in (the lock table): its pids are
            # the ones of the reader's namespace.
            facts["reader_relative"] = True
    return facts


# ------------------------------------------------------------------------
# THE DERIVATION: what class the CODE gives a callsite
# ------------------------------------------------------------------------


def _derived_class(item: dict[str, Any], facts: dict[str, Any]) -> tuple[str, str]:
    """The class of a callsite, as the code gives it.

    The second element is the reason, and it says when the code cannot
    decide: the class of such a callsite depends on the namespace of
    whoever reads it, and that is not in the code.
    """

    call = item["call"]
    scope = facts or {}
    signals = scope.get("signals") or []
    paths = scope.get("paths") or {}
    module_paths = scope.get("module_paths") or {}
    position = (str(item.get("line", "")), str(item.get("column", "")))
    if call.startswith("/proc"):
        if "/proc/self" in call:
            return NAMESPACE_LOCAL, "the kernel resolves self in the reader's own namespace"
        if "<...>" in call:
            return HOST_PID, "the pid is the one the host's procfs named"
        if call == "/proc":
            return HOST_PID, "the enumeration names the pids of the host"
        return READER_RELATIVE, "the pid belongs to the namespace of the reader"
    if call == "os.getpid":
        used = [
            signal
            for signal in signals
            if signal["argument_line"] == position[0] and signal["argument_column"] == position[1]
        ]
        if used:
            return NAMESPACE_LOCAL, "the pid is used to act on the reader itself"
        if (item.get("line"), item.get("column")) in (scope.get("named") or set()):
            return DIAGNOSTIC_ONLY, "the pid is only a name"
        if paths.get("host") or module_paths.get("host"):
            return HOST_PID, "the reader's own pid is compared with the pids of the host"
        return DIAGNOSTIC_ONLY, "the pid is only a name"
    if call in PRODUCERS:
        return NAMESPACE_LOCAL, "the pid is of a child of the reader"
    if call in PROCESS_APIS:
        source = ""
        for signal in signals:
            if signal["line"] == position[0] and signal["column"] == position[1]:
                source = signal["source"]
                break
        if source in ("own-pid", "child-pid"):
            return NAMESPACE_LOCAL, f"the pid it acts on is a {source}"
        return READER_RELATIVE, "the pid it acts on does not come from this scope"
    return READER_RELATIVE, "the code does not decide the class of this callsite"


def _semantic_errors(
    found: list[dict[str, Any]],
    table: dict[str, dict[str, str]],
    unsupported: set[str],
) -> list[dict[str, str]]:
    """The classes of the table that do not follow from the code.

    This is a proof of CORRECTNESS and not of completeness: it does not
    look at whether a callsite is in the table, it looks at whether the
    class the table gives it is the class the code gives it.
    """

    errors: list[dict[str, str]] = []
    for item in found:
        entry = table.get(item["id"])
        if entry is None:
            continue
        stated = entry["class"]
        derived, reason = _derived_class(item, item.get("facts") or {})
        item["derived_class"] = derived
        item["derived_reason"] = reason
        if derived == READER_RELATIVE:
            # The code cannot decide, so the DOCUMENT has to: the row is
            # named as unsupported, or the claim is not made.
            if item["id"] not in unsupported:
                errors.append(
                    {
                        "id": item["id"],
                        "problem": (
                            "the class of this callsite depends on the namespace of the "
                            "reader, and the callsite is not named as unsupported"
                        ),
                    }
                )
            continue
        if stated != derived:
            errors.append(
                {
                    "id": item["id"],
                    "problem": f"the class is {stated} and the code gives {derived}",
                }
            )
    return errors


def scan(repo: Path) -> list[dict[str, Any]]:
    """Every PID callsite of the pinned consumer.

    The callsite is named by the file, the function (or the name of the
    embedded script), the call itself and the ordinal of that call inside
    the function - so the name survives a line moving, and a second call of
    the same kind in the same function is a different callsite.

    The scope of the scan is the runtime package of the consumer,
    `src/agent_isolation`, and every `.py` file of it is scanned: a
    package that is not scanned is a package whose callsites the inventory
    does not cover.
    """

    root = Path(repo) / "src" / "agent_isolation"
    found: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = _docstring_nodes(tree)
        module_facts = _scope_facts(tree, {})
        module_calls = _calls_in(tree, docstrings)
        module_paths = _path_facts([call for call, _p, _l, _c in module_calls])
        # The embedded scripts: a module-level constant that is Python.
        for node in tree.body:
            if not isinstance(node, ast.Assign):
                continue
            source = _script_text(node.value)
            if source is None:
                continue
            names = [target.id for target in node.targets if isinstance(target, ast.Name)]
            for name in names:
                calls = _script_calls(source)
                script_tree = _script_tree(source)
                script_facts = _scope_facts(script_tree, {}) if script_tree else {}
                script_facts["paths"] = _path_facts([c for c, _p, _l, _n in calls])
                for call, path_name, index, line, column in _numbered(calls):
                    found.append(
                        {
                            "id": f"{path.name}:{name}:{call}#{index}",
                            "file": path.name,
                            "scope": name,
                            "call": call,
                            "path": path_name,
                            "embedded": True,
                            "line": line,
                            "column": column,
                            "facts": script_facts,
                        }
                    )
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls = _calls_in(node, docstrings)
            facts = _scope_facts(node, module_facts["producers"])
            facts["paths"] = _path_facts([call for call, _p, _l, _c in calls])
            facts["module_paths"] = module_paths
            for call, path_name, index, line, column in _numbered(calls):
                found.append(
                    {
                        "id": f"{path.name}:{node.name}:{call}#{index}",
                        "file": path.name,
                        "scope": node.name,
                        "call": call,
                        "path": path_name,
                        "embedded": False,
                        "line": line,
                        "column": column,
                        "facts": facts,
                    }
                )
    found.sort(key=lambda item: item["id"])
    return found


SECTION = "## The checked inventory"


def _rows(text: str) -> dict[str, dict[str, str]]:
    """The checked table of the document: the id of every row and its cells.

    Only the section under `SECTION` is the table: the rest of the document
    is prose and other tables, and a row of those is not a callsite.
    """

    rows: dict[str, dict[str, str]] = {}
    lines = text.splitlines()
    start = next((index for index, line in enumerate(lines) if line.strip() == SECTION), None)
    if start is None:
        return rows
    section = []
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        section.append(line)
    for line in section:
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in stripped.strip("|").split("|")]
        if len(cells) < 3:
            continue
        if cells[0] == "callsite" or set(cells[0]) <= {"-", ":"}:
            continue
        rows[cells[0]] = {
            "class": cells[1],
            "identity": cells[2],
            "note": cells[3] if len(cells) > 3 else "",
        }
    return rows


def _named_unsupported(text: str) -> set[str]:
    """The callsites the document NAMES as not ready for a PID namespace.

    The names are the ids of the table, and the section is the one the
    document reserves for them.
    """

    named: set[str] = set()
    lines = text.splitlines()
    start = next(
        (index for index, line in enumerate(lines) if line.strip() == UNSUPPORTED_SECTION), None
    )
    if start is None:
        return named
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        for piece in line.split("`"):
            if ":" in piece and "#" in piece and piece.endswith(tuple("0123456789")):
                named.add(piece)
    return named


def checked_table(doc: Path) -> dict[str, dict[str, str]]:
    """The table of the document, parsed."""

    return _rows(Path(doc).read_text(encoding="utf-8"))


def inventory(repo: Path, doc: Path) -> dict[str, Any]:
    """The scan, the table, and the drift between them.

    The drift has TWO parts, and they are two different proofs: the table
    must COVER every callsite of the code (completeness), and the class of
    every row must be the class the CODE gives it (correctness).
    """

    found = scan(repo)
    text = Path(doc).read_text(encoding="utf-8")
    table = _rows(text)
    unsupported = _named_unsupported(text)
    scanned = {item["id"] for item in found}
    listed = set(table)
    unclassified = sorted(scanned - listed)
    stale = sorted(listed - scanned)
    wrong_class = sorted(
        item["id"]
        for item in found
        if item["id"] in table and table[item["id"]]["class"] not in CLASSES
    )
    misclassified = _semantic_errors(found, table, unsupported)
    classes = {name: 0 for name in CLASSES}
    for item in found:
        entry = table.get(item["id"])
        item["class"] = entry["class"] if entry else ""
        item.pop("facts", None)
        if entry and entry["class"] in classes:
            classes[entry["class"]] += 1
    signalling = {
        item["id"]: item["derived_reason"]
        for item in found
        if item["call"] in SIGNALLING and item.get("derived_class")
    }
    package = Path(repo) / "src" / "agent_isolation"
    return {
        "callsites": found,
        "count": len(found),
        "unclassified": unclassified,
        "stale": stale,
        "wrong_class": wrong_class,
        "misclassified": misclassified,
        "signalling": signalling,
        "classes": classes,
        "scan": {
            "root": "src/agent_isolation",
            "files": sorted(str(path.relative_to(package)) for path in package.rglob("*.py")),
        },
        "drift": bool(unclassified or stale or wrong_class or misclassified),
    }
