"""The entry point of the release audit: python -m release_audit."""

from __future__ import annotations

import sys

from release_audit.cli import main

sys.exit(main())
