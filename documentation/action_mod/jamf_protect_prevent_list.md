# Jamf Protect Prevent List

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Select one MISP event and supply a `sha256` digest. Use `operation=block_hash`
to create a single-hash prevent list, or `operation=unblock_hash` to remove
that MISP-managed list. The default `dry_run=true` previews locally. Set it
to `false` to call the API.

Configure `JAMF_PROTECT_URL` as the HTTPS tenant origin and set
`JAMF_PROTECT_CLIENT_ID` and `JAMF_PROTECT_PASSWORD` on the module server.
Grant the client read/write access to Prevent Lists. Assign created lists to
the intended plans in Jamf Protect for enforcement.

Each list is named `MISP SHA256 <digest>`. Before removing a list, the action
checks the name, ownership description, file-hash type, and exact single
entry. Existing matches can be retried and return `already_present` or
`already_absent` as appropriate. The module examines up to ten list pages
and serializes changes within each module process. Use one publishing
instance per tenant if coordinating simultaneous updates to the same hash.

The workflow returns the list ID when available and a linked MISP annotation.
Its observation dates record when Jamf reported the list state.
[Jamf Protect API](https://docs.jamf.com/jamf-protect/documentation/Jamf_Protect_API.html)
