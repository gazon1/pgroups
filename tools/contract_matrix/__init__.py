"""The check of the contract matrix: the map against the two consumers.

The package is in five parts, and the names of pytest's own files live in
ONE of them (`config`):

- `config`: the pins, the budget, the files pytest may read at the root
  of a consumer, the order it reads them in, and the contracts and the
  gaps of the map;
- `discovery`: the parsing of the document and the names of the tests it
  holds, read with the parser of Python and not with a guess;
- `collection`: the settings of the collection of a consumer, read the
  way pytest reads them;
- `transport`: the network of the check, and the rules that tell a wrong
  answer from a busy server;
- `checker`: the check itself, and what it does with each failure.

NOTHING HERE EXECUTES THE CODE OF A CONSUMER, and nothing here changes
the runtime of the library.
"""

from __future__ import annotations

from contract_matrix import checker, collection, config, discovery, transport

__all__ = ["checker", "collection", "config", "discovery", "transport"]
