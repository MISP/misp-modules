# Kaspersky Security Center Execution

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Find endpoint execution history for a file hash or exact filename in KSC. Run `ksc_execution` on `md5`, `sha256`, `filename` attributes.

Reads ACHostExeFilesSrvViewName and links each file instance to its device. Results include the file path and launch count when reported. Returns file and device objects.

Enter the filename as it appears on disk, without a directory. The module matches the final component of `FILE_PATH` case-insensitively and preserves its original spelling in MISP. If KSC omits the path, a hash lookup still returns the hashes and leaves the filename unset. The embedded VersionInfo name can differ after a rename.

## Configuration

Set `MISP_KSC_URL` in the misp-modules service environment to the Administration Server HTTPS origin, for example `https://ksc.example.org:13299`. The client adds `/api/v1.0/`. For a private CA, set `REQUESTS_CA_BUNDLE` to the trusted PEM bundle.

Use a read-only account with access to the relevant KSC records. Configure `token` with a KSC token without the `KSCT` prefix. Alternatively, leave `token` empty and configure `username` and `password` for an internal KSC account. The module opens and closes a session for each lookup.

## Results

Maps `FIRST_START_TIME` and `LAST_START_TIME` to `first_seen` and `last_seen` for each host separately. The database insertion time is excluded. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to KSC. Use exact values without wildcards. Empty searches return a linked annotation. More than 100 matches produce an error so results are never silently truncated. Derived attributes have `to_ids=false`. Review local data before sharing.

[KSC 15.1 Open API](https://support.kaspersky.com/ksc/15.1/211453) · [KSC field reference](https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00153.html)
