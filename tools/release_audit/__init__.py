"""The release audit: the compatibility snapshot and the checks on it.

The audit holds the machine-readable manifest of the compatibility, reads
the facts that can be DISCOVERED (the metadata of the package, the digest
of an artifact, the pins of the consumers), renders the human-readable
matrix out of them and proposes the pin updates that a reviewed change
may carry.

It runs NO code of a consumer to find out what a consumer holds: it reads
the metadata of the consumer and it runs the consumer's OWN tests, in the
consumer's OWN environment, when it is told to.
"""

from __future__ import annotations

from release_audit.manifest import MANIFEST, ROOT, Manifest, ManifestError, load

__all__ = ["MANIFEST", "ROOT", "Manifest", "ManifestError", "load"]
