"""The collection settings of a consumer, read the way pytest reads them.

The checker has to know that the names of the matrix are names that the
consumer COLLECTS: a file that pytest does not collect is not a test
file, and a name that pytest does not collect is not a test name. The
settings that say so are the ones pytest reads at the root of the
consumer, with the priority of pytest and with the version of pytest the
consumer RUNS.

THE VERSION OF PYTEST IS NOT GUESSED. It is read from the lock file the
consumer's CI installs from, because that is the version that runs: the
metadata of a consumer says a RANGE, and a range that optional
dependencies and dependency groups do not even install together says
nothing about the version that runs. A lock file that is not there, and a
lock file from which the version cannot be told, leave the version
UNKNOWN - and a configuration whose reading depends on the version is
then a REFUSAL and not a set of defaults.

THE INI FILES ARE READ WITH INICONFIG, the parser pytest reads its own
INI files with, and the TOML files with `tomllib`. A file that cannot be
read is an error and not a guess.
"""

from __future__ import annotations

import fnmatch
import re
import shlex
import tomllib

import iniconfig
from packaging.version import InvalidVersion, Version

from contract_matrix.config import (
    LOCK_FILES,
    NATIVE_TOML_PYTEST,
    PYPROJECT,
    PYTEST_CONFIGS,
    PYTEST_DEFAULTS,
    PytestConfig,
)
from contract_matrix.discovery import MatrixError


def version_text(version: tuple[int, int]) -> str:
    """A version as the text of an error message."""
    return f"{version[0]}.{version[1]}"


def at_least(version: Version | None, other: tuple[int, int]) -> bool | None:
    """Whether the version is at least the other one.

    The answer is None when it is NOT certain, and there are two ways for
    it to be uncertain: a version the checker does not know at all, and a
    PRERELEASE of the other version - a `9.0.0rc1` may or may not have
    the feature that `9.0` has. An uncertain answer is a refusal and
    never a guess.
    """
    if version is None:
        return None
    target = Version(f"{other[0]}.{other[1]}")
    if version.is_prerelease and Version(version.base_version) == target:
        return None
    return version >= target


def toml_document(text: str, label: str) -> dict:
    """A TOML document, and an error that names the file."""
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise MatrixError(f"{label}: the file is not TOML: {error}") from error


# The header of a TOML table, and the multi-line strings of a TOML
# document. The strings are taken out of the text before the headers are
# looked for, so that a line inside a string is not read as a table.
_HEADER = re.compile(r"^\s*\[\s*([^\[\]]+?)\s*\]\s*(?:#.*)?$")
_MULTILINE = re.compile(r'"""(?:.|\n)*?"""|' "" + r"'''(?:.|\n)*?'''")


def declared_tables(text: str) -> set[str]:
    """The tables a TOML document declares.

    The document itself is read with `tomllib`, and this scan says only
    WHICH table headers the text holds. The two are not the same thing:
    `tomllib` merges a table and the tables under it into one mapping, so
    a `[tool.pytest]` that is declared and EMPTY cannot be told apart
    from a `[tool.pytest]` that is only there because a
    `[tool.pytest.ini_options]` was declared under it. The difference
    matters, because pytest refuses a pyproject that declares both.
    """
    scan = _MULTILINE.sub("", text)
    declared: set[str] = set()
    for line in scan.splitlines():
        match = _HEADER.match(line)
        if match is None:
            continue
        parts = [part.strip().strip("\"'") for part in match.group(1).split(".")]
        if all(parts):
            declared.add(".".join(parts))
    return declared


def ini_options(text: str, section: str, label: str) -> dict[str, str] | None:
    """The options of one section of an INI file, and None when the file
    holds no section of that name.

    The file is read with iniconfig, the parser pytest reads its own INI
    files with: a file that cannot be parsed is an error and not an
    empty configuration, and the names of the options keep their case.
    A `DEFAULT` section is an ordinary section for pytest and not a set
    of defaults for every other section, and iniconfig says so.
    """
    try:
        config = iniconfig.IniConfig(label, data=text)
    except iniconfig.ParseError as error:
        raise MatrixError(f"{label}: the file is not a readable INI file: {error}") from error
    if section not in config:
        return None
    return dict(config[section].items())


def lock_versions(text: str, label: str) -> set[Version]:
    """The versions of pytest a lock file pins.

    A lock file is a TOML file with a `[[package]]` table, and the entry
    of pytest in it says the version. A lock file that pins pytest twice
    - once for one platform and once for another - says more than one
    version, and the checker does not choose between them.
    """
    document = toml_document(text, label)
    packages = document.get("package", [])
    if not isinstance(packages, list):
        raise MatrixError(f"{label}: the packages of the lock file are not a table")
    versions: set[Version] = set()
    for package in packages:
        if not isinstance(package, dict):
            continue
        if package.get("name") != "pytest":
            continue
        text_version = package.get("version")
        if not isinstance(text_version, str):
            raise MatrixError(f"{label}: the entry of pytest has no version")
        try:
            versions.add(Version(text_version))
        except InvalidVersion as error:
            raise MatrixError(f"{label}: {text_version} is not a version: {error}") from error
    return versions


def pytest_version(sources: dict[str, str], label: str) -> Version | None:
    """The version of pytest a consumer runs, and None when the checker
    does not know it.

    The answer comes from the lock file of the consumer and from nothing
    else: the metadata of the consumer says a range, and a range that
    optional dependencies and dependency groups do not install together
    is no answer at all. No lock file, a lock file without pytest in it
    and lock files that disagree are all a version the checker does not
    know - and a configuration that depends on the version is then a
    refusal.
    """
    versions: set[Version] = set()
    for name in LOCK_FILES:
        text = sources.get(name)
        if text is None:
            continue
        versions |= lock_versions(text, f"{label}: {name}")
    if len(versions) != 1:
        return None
    return versions.pop()


def empty_matches(config: PytestConfig, version: Version | None, label: str) -> bool:
    """Whether the file is the configuration even without a section of its
    own, for the pytest the consumer runs."""
    if config.empty_from is None:
        return True
    known = at_least(version, config.empty_from)
    if known is False:
        return False
    if known is None:
        raise MatrixError(
            f"{label}: only pytest {version_text(config.empty_from)} and later read this "
            f"file as the configuration, and the pytest the consumer runs is not known"
        )
    return True


def ini_table(table: object, label: str) -> dict:
    """A table of the INI flavour, and an error when it is not a table."""
    if not isinstance(table, dict):
        raise MatrixError(f"{label}: the table of the settings is not a table")
    return table


def pyproject_values(text: str, label: str, version: Version | None) -> tuple[str, dict] | None:
    """The configuration of a `pyproject.toml`, and None when the file
    holds no pytest table at all.

    A `pyproject.toml` holds its configuration in
    `[tool.pytest.ini_options]` - the INI flavour, a string or a list of
    strings - or in `[tool.pytest]` - the native TOML flavour, of pytest
    9. pytest does not allow both tables in one file - see
    https://docs.pytest.org/en/stable/reference/customize.html - and the
    checker refuses a file that declares both of them: the tables are
    DECLARED or they are not, and a table that is declared and empty is
    still a table that is declared. The checker is STRICTER than pytest
    here on purpose, and in the safe direction: a file it cannot read
    faithfully is a REFUSAL and never a guess.
    """
    document = toml_document(text, label)
    tool = document.get("tool", {})
    if not isinstance(tool, dict):
        raise MatrixError(f"{label}: the [tool] table is not a table")
    table = tool.get("pytest")
    if table is None:
        return None
    if not isinstance(table, dict):
        raise MatrixError(f"{label}: the [tool.pytest] table is not a table")
    ini_options = table.get("ini_options")
    native = {key: value for key, value in table.items() if key != "ini_options"}
    declared = declared_tables(text)
    native_declared = bool(native) or "tool.pytest" in declared
    ini_declared = ini_options is not None
    if native_declared and ini_declared:
        raise MatrixError(
            f"{label}: both [tool.pytest] and [tool.pytest.ini_options] are declared, and "
            f"pytest does not allow both tables in one pyproject.toml"
        )
    if native_declared:
        if not native:
            # a [tool.pytest] table with nothing in it is no configuration
            return None
        known = at_least(version, NATIVE_TOML_PYTEST)
        if known is False:
            # the pytest the consumer runs does not read the native table,
            # and the file holds nothing else for pytest to read
            return None
        if known is None:
            raise MatrixError(
                f"{label}: only pytest {version_text(NATIVE_TOML_PYTEST)} and later read the "
                f"[tool.pytest] table, and the pytest the consumer runs is not known"
            )
        return "toml", native
    if ini_declared:
        return "ini", ini_table(ini_options, label)
    return None


def config_values(
    config: PytestConfig, text: str, label: str, version: Version | None
) -> tuple[str, dict] | None:
    """The settings of one file of the configuration of pytest, and None
    when the file is not a configuration at all.

    The mode is the way the values are read: "ini" for a string or a list
    of strings, and "toml" for the native types of pytest 9.
    """
    if config.kind == "ini":
        options = ini_options(text, "pytest", label)
        if options is None:
            if not config.matches_empty:
                return None
            if not empty_matches(config, version, label):
                return None
            return "ini", {}
        return "ini", options
    if config.kind == "cfg":
        options = ini_options(text, "tool:pytest", label)
        if options is None:
            if ini_options(text, "pytest", label) is not None:
                raise MatrixError(
                    f"{label}: a [pytest] section in a setup.cfg is not a configuration of pytest"
                )
            return None
        return "ini", options
    if config.kind == "toml":
        document = toml_document(text, label)
        table = document.get("pytest")
        if table is None:
            if any(not isinstance(value, dict) for value in document.values()):
                raise MatrixError(
                    f"{label}: the configuration of pytest must be under a [pytest] table"
                )
            if not config.matches_empty:
                return None
            if not empty_matches(config, version, label):
                return None
            return "toml", {}
        if not isinstance(table, dict):
            raise MatrixError(f"{label}: the [pytest] table is not a table")
        return "toml", table
    return pyproject_values(text, label, version)


def config_of_consumer(
    repo: str, sources: dict[str, str], version: Version | None
) -> tuple[str, str, dict] | None:
    """The configuration pytest reads at the root of a consumer: the
    file, the mode its values are read in, and the values themselves.

    The file is the FIRST one that matches, in the order of pytest itself:
    a file that pytest would NOT read - a `tox.ini` without a
    `[pytest]` section - is not a reason to refuse, and a file that
    pytest WOULD read and the checker cannot read is a refusal.
    """
    for config in PYTEST_CONFIGS:
        if config.name not in sources:
            continue
        label = f"{repo}: {config.name}"
        if config.known_from is not None:
            known = at_least(version, config.known_from)
            if known is False:
                # the pytest the consumer runs does not know this file
                continue
            if known is None:
                raise MatrixError(
                    f"{label}: only pytest {version_text(config.known_from)} and later read "
                    f"this file, and the pytest the consumer runs is not known"
                )
        found = config_values(config, sources[config.name], label, version)
        if found is None:
            continue
        mode, values = found
        return config.name, mode, values
    if PYPROJECT in sources:
        # pytest falls back to the `pyproject.toml` of the root when no
        # file of the configuration matches, and reads it with no settings
        # at all.
        return PYPROJECT, "ini", {}
    return None


def option_values(label: str, value: object, mode: str) -> list[str]:
    """The patterns of one option of the collection.

    The value is read the way pytest reads it: a list of strings in the
    native TOML mode, and a string that is split into words - or a list
    of strings - in the INI mode. A value of another shape is an error and
    not a guess: pytest itself refuses it, and a string is never a list
    of its own characters.
    """
    if mode == "toml":
        if not isinstance(value, list):
            raise MatrixError(
                f"{label}: pytest wants a list of strings and not {type(value).__name__}"
            )
        if not all(isinstance(item, str) for item in value):
            raise MatrixError(f"{label}: pytest wants a list of strings")
        if not value:
            raise MatrixError(f"{label}: the list is empty and pytest would collect nothing")
        return list(value)
    if isinstance(value, list):
        if not all(isinstance(item, str) for item in value):
            raise MatrixError(f"{label}: pytest wants a list of strings")
        items = list(value)
    else:
        text = value if isinstance(value, str) else str(value)
        try:
            items = shlex.split(text)
        except ValueError as error:
            raise MatrixError(f"{label}: the value is not a list of patterns: {error}") from error
    if not items:
        raise MatrixError(f"{label}: the value is empty and pytest would collect nothing")
    return items


def collection_settings(repo: str, sources: dict[str, str]) -> dict[str, list[str]]:
    """The collection settings of a consumer, as pytest reads them.

    A consumer may say which files, which classes and which functions it
    collects, and the checker has to know that the names of the matrix are
    names the consumer collects: a file that pytest does not collect
    is not a test file, and a name that pytest does not collect is not a
    test name.

    The settings are read from the file pytest reads at the root of the
    consumer, with the priority of pytest and with the version of pytest
    the consumer RUNS: a configuration the checker cannot read faithfully
    is a REFUSAL and not a set of defaults.

    The settings a consumer does NOT say are the DEFAULTS of pytest: a
    repository that says nothing collects the way pytest collects.
    """
    version = pytest_version(sources, repo)
    config = config_of_consumer(repo, sources, version)
    if config is None:
        return dict(PYTEST_DEFAULTS)
    name, mode, values = config
    settings = dict(PYTEST_DEFAULTS)
    for key in PYTEST_DEFAULTS:
        if key in values:
            settings[key] = option_values(f"{repo}: {name}: {key}", values[key], mode)
    return settings


def matches_file(pattern: str, path: str) -> bool:
    """Whether pytest would collect this file under this pattern: a
    pattern with no slash in it is matched against the NAME of the file."""
    name = path if "/" in pattern else path.rsplit("/", 1)[-1]
    return fnmatch.fnmatch(name, pattern)


def matches_name(option: str, name: str) -> bool:
    """Whether pytest collects this name under this option: a plain option
    is a PREFIX of the name, and an option with a wildcard is a glob."""
    if name.startswith(option):
        return True
    if any(wildcard in option for wildcard in "*?["):
        return fnmatch.fnmatch(name, option)
    return False


def check_collection_settings(
    repo: str, settings: dict[str, list[str]], paths: set[str], names: set[str]
) -> None:
    """The consumer collects what the matrix names.

    A consumer that collects other files, other classes or other
    functions than the ones the checker assumes is a consumer whose names
    the checker would read wrong, and that is a failure and not a silent
    difference.
    """
    files = settings.get("python_files", PYTEST_DEFAULTS["python_files"])
    for path in sorted(paths):
        if not any(matches_file(pattern, path) for pattern in files):
            raise MatrixError(f"{repo}: {path} is not a file pytest collects: {files}")
    classes = settings.get("python_classes", PYTEST_DEFAULTS["python_classes"])
    for name in sorted(names):
        if "::" not in name:
            continue
        class_name = name.split("::")[0]
        if not any(matches_name(option, class_name) for option in classes):
            raise MatrixError(f"{repo}: {class_name} is not a class pytest collects: {classes}")
    functions = settings.get("python_functions", PYTEST_DEFAULTS["python_functions"])
    for name in sorted(names):
        function = name.split("::")[-1]
        if not any(matches_name(option, function) for option in functions):
            raise MatrixError(f"{repo}: {function} is not a function pytest collects: {functions}")
