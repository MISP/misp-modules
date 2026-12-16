# Zscaler ZIA Block List Update

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Firewalls and access control](../mkdocs/topics.md#firewalls-and-access-control)

Select one MISP event and supply a domain, hostname, or HTTP(S) URL as
`value`. Use `block` or `unblock` for the ATP denylist, or
`add_to_category` or `remove_from_category` for a configured custom block
category. `include_subdomains=true` requires an exact registered domain
and uses ZIA's leading-dot syntax. The default `dry_run=true` previews locally.

Set `ZSCALER_ZIA_VANITY_DOMAIN`, `ZSCALER_ZIA_CLIENT_ID`, and
`ZSCALER_ZIA_CLIENT_SECRET` on the module server for the organization's
commercial ZIdentity OneAPI tenant. For category changes, set
`ZSCALER_ZIA_BLOCK_CATEGORY_ID` to an existing custom URL category ID assigned
to a blocking policy. Give the API client read and write permissions for the
selected resource. [Zscaler OneAPI](https://help.zscaler.com/oneapi)

Use `dry_run=false` to stage one incremental entry change. The action returns
`staged_for_activation` when the API accepts it. Review and activate pending
changes in the ZIA administration console. A linked MISP annotation records
the API observation time.
