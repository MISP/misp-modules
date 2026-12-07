# YARA File Scan

Expand an attachment by matching its bytes against local YARA rules. Set
`MISP_YARA_RULES` to an absolute `.yar` or `.yara` path, or a directory
containing those files, on the module server. The module compiles the chosen
files with includes disabled. It scans attachments of at most 10 MiB and
uses the YARA library's ten-second match timeout.

Each match returns an existing `yara` object with the rule name, namespace,
tags, attachment SHA-256 and a reference to the source. Observation bounds
are inherited from the source attachment when available. Up to 100 matches
are included, along with a truncation annotation when needed.

Run `pytest tests/test_yara_file_scan.py` to compile local test rules and scan
benign test attachments.
