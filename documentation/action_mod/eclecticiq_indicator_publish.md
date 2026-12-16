# EclecticIQ Indicator Publish

**Topics** [Indicator sharing](../mkdocs/topics.md#indicator-sharing)

Set `MISP_ECLECTICIQ_URL` to the HTTPS Intelligence Center instance root
and `MISP_ECLECTICIQ_TOKEN` to a token with permission to modify entities.
Set the workflow's `source_id` to an EclecticIQ group source UUID.

The default preview returns the planned indicators locally. Set
`dry_run` to false to publish active IDS-marked IP addresses, domains,
hostnames, URLs and MD5, SHA-1 or SHA-256 hashes. The action accepts up to
100 indicators per event and sends one
[Public API v2 entity upsert](https://developers.eclecticiq.com/reference/put_entities).
Each entity uses a stable external ID based on its MISP attribute UUID.
The action uses the most restrictive TLP tag from the event or attribute,
including legacy `EventTag` and `AttributeTag` wrappers.

Source dates appear in the indicator description and in the confirmed
annotation's native observation fields. The latest known source date also
populates EclecticIQ's estimated observed time.
