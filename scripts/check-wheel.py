#!/usr/bin/env python3
"""Check the metadata of a process-kit wheel before it is published."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

from packaging.metadata import Metadata

SUPPORTED_PYTHON = "<3.16,>=3.12"
SUPPORTED_CLASSIFIERS = (
    "Programming Language :: Python :: 3.12",
    "Programming Language :: Python :: 3.13",
    "Programming Language :: Python :: 3.14",
    "Programming Language :: Python :: 3.15",
)


def fail(message: str) -> None:
    raise SystemExit(f"error: {message}")


def main() -> None:
    if len(sys.argv) != 3:
        fail("usage: check-wheel.py WHEEL VERSION")

    wheel = Path(sys.argv[1])
    version = sys.argv[2]

    if not wheel.name.endswith(".whl"):
        fail(f"{wheel} is not a wheel file")

    try:
        with zipfile.ZipFile(wheel) as archive:
            metadata_names = [
                name for name in archive.namelist()
                if name.endswith(".dist-info/METADATA")
            ]
            if len(metadata_names) != 1:
                fail(f"{wheel} does not contain exactly one METADATA file")
            raw_metadata = archive.read(metadata_names[0])
    except (OSError, zipfile.BadZipFile, KeyError) as error:
        fail(f"cannot read {wheel}: {error}")

    try:
        metadata = Metadata.from_email(raw_metadata, validate=False)
    except Exception as error:
        fail(f"cannot parse metadata in {wheel}: {error}")

    if metadata.name != "process-kit":
        fail(f"the wheel name is {metadata.name!r}, not 'process-kit'")
    if str(metadata.version) != version:
        fail(f"the wheel version is {metadata.version!r}, not {version!r}")

    if metadata.requires_python is None or str(metadata.requires_python) != SUPPORTED_PYTHON:
        fail(f"Requires-Python is {metadata.requires_python!r}, not {SUPPORTED_PYTHON!r}")

    classifiers = metadata.classifiers
    if "Operating System :: POSIX :: Linux" not in classifiers:
        fail("the wheel metadata does not declare Linux support")
    for classifier in SUPPORTED_CLASSIFIERS:
        if classifier not in classifiers:
            fail(f"the wheel metadata is missing classifier {classifier!r}")

    if metadata.license_expression != "MIT":
        fail(f"License-Expression is {metadata.license_expression!r}, not 'MIT'")
    if "src/process_kit/LICENSE" not in metadata.license_files:
        fail("the wheel metadata does not point at src/process_kit/LICENSE")

    if not wheel.name.startswith(f"process_kit-{version}-"):
        fail(f"the wheel filename {wheel.name!r} does not match version {version!r}")


if __name__ == "__main__":
    main()
