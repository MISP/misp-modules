# NIST NSRL Lookup

Set `MISP_NSRL_DB` on the module server to the absolute path of an extracted
[NIST RDSv3 SQLite database](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0).
The expansion reads the published `FILE` table or view locally in read-only
mode. It looks up filenames with case-insensitive exact matching and hashes
with exact MD5, SHA-1 or SHA-256 matching.

A hit returns a linked `file` object for each database row. The original
attribute is retained when the lookup has no matches. The NSRL delivers
reference data without observation windows, and a filename match indicates
a catalog entry for the same name.

`max_results` accepts 1–100 results and defaults to 25. SQLite queries have
a five-second budget. For a large deployment, use an appropriately indexed
copy of the database or a smaller RDS subset.
