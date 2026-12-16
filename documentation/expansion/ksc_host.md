# Kaspersky Security Center Host

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a KSC host by exact DNS name, NetBIOS name or IPv4 address. Run `ksc_host` on `hostname`, `ip-src`, `ip-dst` attributes.

Uses HostGroup.FindHosts on the current Administration Server. Returns the device name, KSC identifier, DNS name, IPv4 address and operating system. Returns device objects.

## Configuration

Set `MISP_KSC_URL` in the misp-modules service environment to the Administration Server HTTPS origin, for example `https://ksc.example.org:13299`. The client adds `/api/v1.0/`. For a private CA, set `REQUESTS_CA_BUNDLE` to the trusted PEM bundle.

Use a read-only account with access to the relevant KSC records. Configure `token` with a KSC token without the `KSCT` prefix. Alternatively, leave `token` empty and configure `username` and `password` for an internal KSC account. The module opens and closes a session for each lookup.

## Results

Uses the most recent valid `KLHST_WKS_LAST_VISIBLE` or `KLHST_WKS_CEDR_LAST_SEEN` value for `last_seen`. Record creation and antivirus updates are excluded. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to KSC. Use exact values without wildcards. Empty searches return a linked annotation. More than 100 matches produce an error so results are never silently truncated. Derived attributes have `to_ids=false`. Review local data before sharing.

[KSC 15.1 Open API](https://support.kaspersky.com/ksc/15.1/211453) · [KSC field reference](https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00011.html)
