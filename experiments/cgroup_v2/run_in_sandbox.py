"""Run one scenario inside the sandbox: the namespaces the privilege model needs."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sandbox import (
    SANDBOX_BROKEN_EXIT,
    SANDBOX_UNAVAILABLE_EXIT,
    SandboxBroken,
    SandboxUnavailable,
    exec_in_sandbox,
    run_in_sandbox,
)


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "--supervisor":
        # The supervisor IS this process: the namespaces are entered here
        # and the scenario replaces this process.
        script = str(Path(__file__).resolve().parent / "scenarios.py")
        try:
            exec_in_sandbox([sys.executable, script, argv[1]])
        except SandboxUnavailable as exc:
            # This host does not give the namespaces, and the supervisor
            # is the process the experiment is about: a supervisor
            # without them is not the supervisor the experiment
            # measures.  The scenario does not run, and the host is
            # named as the reason.
            print(
                json.dumps({"sandbox": "unavailable", "reason": str(exc)}),
                flush=True,
            )
            print(f"sandbox: {exc}", file=sys.stderr)
            os._exit(SANDBOX_UNAVAILABLE_EXIT)
        except SandboxBroken as exc:
            # The namespaces are entered and the process cannot use them:
            # running plainly from here would run the scenario as an
            # unmapped uid with no capability, and report a failure that
            # says nothing about the host.
            print(json.dumps({"sandbox": "broken", "reason": str(exc)}), flush=True)
            print(f"sandbox: {exc}", file=sys.stderr)
            os._exit(SANDBOX_BROKEN_EXIT)
        return 0
    if len(argv) != 1:
        print("usage: run_in_sandbox.py [--supervisor] SCENARIO", file=sys.stderr)
        return 2
    script = str(Path(__file__).resolve().parent / "scenarios.py")
    return run_in_sandbox([sys.executable, script, argv[0]])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
