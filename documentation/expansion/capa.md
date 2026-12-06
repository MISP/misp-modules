# capa Attachment Analysis

Analyze a PE or ELF attachment locally using the
[capa CLI](https://github.com/mandiant/capa/blob/master/doc/usage.md). Install
capa on the module server PATH or set `MISP_CAPA_BINARY` to its absolute
executable path. The module runs it in JSON mode with a temporary copy of the
attachment and a 45-second timeout. The attachment limit is 10 MiB.

The result includes a `file` object and a linked `annotation`. The annotation
contains up to 100 static capability matches, including rule namespace,
match count and available ATT&CK and MBC metadata. The module validates the
reported SHA-256 against the attachment before adding objects. Returned
objects inherit any `first_seen` and `last_seen` dates from the original
attribute.

Run `pytest tests/test_capa.py` for the CLI and MISP mapping tests.
