# NERD IP Reputation

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation)

Check an IPv4 address in the [Network Entity Reputation Database](https://github.com/CESNET/NERD).
Configure `apikey` with a NERD token. The default service is CESNET NERD.
Administrators can select a different HTTPS installation by setting
`MISP_NERD_URL` on the module server.

A lookup returns an annotation with the available reputation, ASN,
geolocation, blacklist and threat category context. A reported hostname
also becomes a linked `domain-ip` object. Set `mode` to `full` to include
the latest recorded IP activity as `last_seen` when available. Any explicit
first observation is preserved separately. Registry maintenance times remain
separate from activity times.

A confirmed no-match response returns a linked annotation with `listed: false`.
