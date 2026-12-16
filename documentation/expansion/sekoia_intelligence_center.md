# Sekoia Intelligence Center

**Topics** [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Configure `api_key` for the
[Sekoia Intelligence Center API](https://docs.sekoia.com/cti/features/integrations/api/).
The default `context` mode retrieves contextual threat intelligence for
the typed observable. Select `indicators` for indicator records or
`observables` for observable search, which verifies matching values locally.
The query sends the selected value to Sekoia.

Results become linked MISP annotations carrying their STIX context and
explicit observation dates. STIX `first_observed`, `last_observed`,
`first_seen` and `last_seen` can set native MISP fields. Indicator
validity times and record creation dates remain part of the STIX context.

`max_results` accepts 1–100 and defaults to 25.
