# LOLDrivers Hash Lookup

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security), [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation), [Vulnerabilities and advisories](../mkdocs/topics.md#vulnerabilities-and-advisories)

Download the [LOLDrivers JSON catalog](https://www.loldrivers.io/api/drivers.json) to a file readable by the module service. Set `LOLDRIVERS_CATALOG_PATH` in the service environment to the absolute path and restart the service after changing the environment. To refresh the data, download a new copy to a temporary file on the same filesystem and rename it over the old copy. Each worker builds its hash index on first use and reloads it when the file changes.

Run the expansion on a SHA-256 attribute or on a file object containing a SHA-256. Each exact match produces an annotation referencing the original attribute or file. The annotation contains the matched hash, the catalog record's driver names and classification, any published filenames for the matching sample, and a link to the driver record. An empty name list means the catalog supplied no name. A hash can appear in more than one catalog record.

A miss returns an empty object list. Missing or unreadable catalogs return an error. Lookups run locally and the submitted hash stays on the module server.

The index excludes records and individual samples that LOLDrivers marks with a top-level `DetectionScope` of `context-only`. A scope inside `ResearchEvidence` applies to that nested metadata.
