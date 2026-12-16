# Kaspersky Security Center File

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up an Application Control file by MD5, SHA-256 or exact filename. Run `ksc_file` on `md5`, `sha256`, `filename` attributes.

Reads ACExeFilesSrvViewName and links the file to its product, publisher and version when available. Returns file and software objects.

## Configuration

Set `MISP_KSC_URL` in the misp-modules service environment to the Administration Server HTTPS origin, for example `https://ksc.example.org:13299`. The client adds `/api/v1.0/`. For a private CA, set `REQUESTS_CA_BUNDLE` to the trusted PEM bundle.

Use a read-only account with access to the relevant KSC records. Configure `token` with a KSC token without the `KSCT` prefix. Alternatively, leave `token` empty and configure `username` and `password` for an internal KSC account. The module opens and closes a session for each lookup.

## Results

Maps `FIRST_APPEAR` to `first_seen`. A file's first launch does not establish a last sighting. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to KSC. Use exact values without wildcards. Empty searches return a linked annotation. More than 100 matches produce an error so results are never silently truncated. Derived attributes have `to_ids=false`. Review local data before sharing.

[KSC 15.1 Open API](https://support.kaspersky.com/ksc/15.1/211453) · [KSC field reference](https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00152.html)
