#!/usr/bin/env python3
"""Check the metadata of a process-kit wheel before it is published."""

from __future__ import annotations

import sys
import zipfile
from email.parser import Parser
from pathlib import Path

SUPPORTED_PYTHON = ">=3.12,<3.16"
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
            names = archive.namelist()
            metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
            if len(metadata_names) != 1:
                fail(f"{wheel} does not contain exactly one METADATA file")

            raw_metadata = archive.read(metadata_names[0]).decode("utf-8")
    except (OSError, zipfile.BadZipFile, KeyError, UnicodeDecodeError) as error:
        fail(f"cannot read {wheel}: {error}")

    try:
        metadata = Parser().parsestr(raw_metadata)
    except Exception as error:  # Parser can raise a variety of malformed-input errors.
        fail(f"cannot parse metadata in {wheel}: {error}")

    if metadata.get("Name") != "process-kit":
        fail(f"the wheel name is {metadata.get('Name')!r}, not 'process-kit'")
    if metadata.get("Version") != version:
        fail(f"the wheel version is {metadata.get('Version')!r}, not {version!r}")

    requires_python = metadata.get("Requires-Python")
    if sorted((requires_python or "").split(",")) != ["<3.16", ">=3.12"]:
        fail(
            f"Requires-Python is {requires_python!r}, not an exact spelling of {SUPPORTED_PYTHON!r}"
        )

    classifiers = metadata.get_all("Classifier", [])
    if "Operating System :: POSIX :: Linux" not in classifiers:
        fail("the wheel metadata does not declare Linux support")
    for classifier in SUPPORTED_CLASSIFIERS:
        if classifier not in classifiers:
            fail(f"the wheel metadata is missing classifier {classifier!r}")

    if metadata.get("License-Expression") != "MIT":
        fail(f"License-Expression is {metadata.get('License-Expression')!r}, not 'MIT'")
    license_files = metadata.get_all("License-File", [])
    if "src/process_kit/LICENSE" not in license_files:
        fail("the wheel metadata does not point at src/process_kit/LICENSE")

    if not wheel.name.startswith(f"process_kit-{version}-"):
        fail(f"the wheel filename {wheel.name!r} does not match version {version!r}")


if __name__ == "__main__":
    main()
