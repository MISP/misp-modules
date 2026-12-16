# HarfangLab Endpoint Containment

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Select one MISP event and supply the exact `agent_id` from HarfangLab EDR.
The `operation` parameter accepts `isolate`, `release`, or `status`. The
default `dry_run=true` previews locally. Set it to `false` to call the API.

Configure `HARFANGLAB_URL` as the EDR console's HTTPS origin and
`HARFANGLAB_API_TOKEN` as an API token with access to the selected agent on
the module server. Use the agent's policy to authorize containment.

The response reports `requested` when the EDR acknowledges a containment
change. Use `status` to read the agent's reported isolation state. A linked
MISP annotation records `first_seen` and `last_seen` for the API exchange.
[HarfangLab responder API reference](https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/HarfangLab)
