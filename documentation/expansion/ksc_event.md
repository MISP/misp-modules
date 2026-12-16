# Kaspersky Security Center Event

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve a KSC event by numeric event database ID or exact NetBIOS hostname. Run `ksc_event` on `counter`, `hostname` attributes.

Queries EventsSrvViewName for event type, severity, product and endpoint details. Virus and suspicious object events can include a linked antivirus signature. Returns edr-report and av-signature objects.

## Configuration

Set `MISP_KSC_URL` in the misp-modules service environment to the Administration Server HTTPS origin, for example `https://ksc.example.org:13299`. The client adds `/api/v1.0/`. For a private CA, set `REQUESTS_CA_BUNDLE` to the trusted PEM bundle.

Use a read-only account with access to the relevant KSC records. Configure `token` with a KSC token without the `KSCT` prefix. Alternatively, leave `token` empty and configure `username` and `password` for an internal KSC account. The module opens and closes a session for each lookup.

## Results

Uses the event publication time `rise_time` for both bounds of the individual event. The server registration time is excluded. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to KSC. Use exact values without wildcards. Empty searches return a linked annotation. More than 100 matches produce an error so results are never silently truncated. Derived attributes have `to_ids=false`. Review local data before sharing.

[KSC 15.1 Open API](https://support.kaspersky.com/ksc/15.1/211453) · [KSC field reference](https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00213.html)
