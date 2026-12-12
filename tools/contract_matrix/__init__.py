"""The check of the contract matrix: the map against the two consumers.

The package is in four parts, and the names live in ONE of them
(`config`):

- `config`: the pins, the budget, the convention of the names and the
  contracts and the gaps of the map;
- `discovery`: the parsing of the document and the declarations of the
  files it names, read with the parser of Python and not with a guess;
- `transport`: the network of the check, and the rules that tell a wrong
  answer from a busy server;
- `checker`: the check itself, and what it does with each failure.

NOTHING HERE EXECUTES THE CODE OF A CONSUMER, and nothing here changes
the runtime of the library. NOTHING HERE READS THE CONFIGURATION OF
PYTEST either: the checker is a static inventory and not a simulator of
pytest.
"""

from __future__ import annotations

from contract_matrix import checker, config, discovery, transport

__all__ = ["checker", "config", "discovery", "transport"]
