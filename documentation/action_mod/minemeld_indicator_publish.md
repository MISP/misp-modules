# MineMeld LocalDB Indicator Publish

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Indicator sharing](../mkdocs/topics.md#indicator-sharing)

Use this action with an existing self-hosted MineMeld deployment. In a MISP
event workflow, set `operation` to the indicator type `ip`, `domain`, or
`url` and set `value` to the selected indicator. The default `dry_run=true`
previews locally. Set it to `false` to publish.

Configure `MINEMELD_URL` as the HTTPS origin and set `MINEMELD_USERNAME`,
`MINEMELD_PASSWORD`, and `MINEMELD_LOCALDB_NODE` on the module server. Use a
LocalDB miner dedicated to MISP-supplied indicators. MineMeld keys entries
by indicator and type, so resubmission updates the same entry and refreshes
its expiration. `MINEMELD_INDICATOR_TTL` sets the lifetime in seconds and
defaults to 86,400 with a supported range of 1–604,800.
[MineMeld LocalDB implementation](https://github.com/PaloAltoNetworks/minemeld-core/blob/master/minemeld/flask/configdataapi.py)

The request includes the explicit indicator, MISP event UUID, and a
`share_level` of `red`. The linked MISP annotation records the time when
MineMeld acknowledged the LocalDB update. MineMeld's upstream repository is
archived. [MineMeld project](https://github.com/PaloAltoNetworks/minemeld)
