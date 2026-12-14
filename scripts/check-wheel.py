#!/usr/bin/env python3
"""Check the metadata of a process-kit wheel before it is published."""

from __future__ import annotations

import sys
import zipfile
from email.parser import Parser
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(f"error: {message}")


def main() -> None:
    if len(sys.argv) != 3:
        fail("usage: check-wheel.py WHEEL VERSION")

    wheel = Path(sys.argv[1])
    version = sys.argv[2]

    try:
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist()
            metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
            if len(metadata_names) != 1:
                fail(f"{wheel} does not contain exactly one METADATA file")

            raw_metadata = archive.read(metadata_names[0]).decode("utf-8")
    except (OSError, zipfile.BadZipFile) as error:
        fail(f"cannot read {wheel}: {error}")

    metadata = Parser().parsestr(raw_metadata)
    if metadata.get("Name") != "process-kit":
        fail(f"the wheel name is {metadata.get('Name')!r}, not 'process-kit'")
    if metadata.get("Version") != version:
        fail(f"the wheel version is {metadata.get('Version')!r}, not {version!r}")

    requires_python = metadata.get("Requires-Python")
    if requires_python is None:
        fail("the wheel metadata has no Requires-Python")
    if ">=3.12" not in requires_python or "<3.16" not in requires_python:
        fail(f"Requires-Python does not cover 3.12 through 3.15: {requires_python!r}")

    classifiers = metadata.get_all("Classifier", [])
    if "Operating System :: POSIX :: Linux" not in classifiers:
        fail("the wheel metadata does not declare Linux support")
    if not any(f"Programming Language :: Python :: 3.{minor}" in classifiers for minor in (12, 13, 14, 15)):
        fail("the wheel metadata does not declare Python 3.12 through 3.15")

    if metadata.get("License-Expression") != "MIT":
        fail(f"License-Expression is {metadata.get('License-Expression')!r}, not 'MIT'")
    license_files = metadata.get_all("License-File", [])
    if not any(name.endswith("src/process_kit/LICENSE") for name in license_files):
        fail("the wheel metadata does not point at the package licence file")

    if f"-{version}-" not in wheel.name:
        fail(f"the wheel filename does not contain version {version!r}")


if __name__ == "__main__":
    main()
