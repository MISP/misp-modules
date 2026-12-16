# Cisco Umbrella Destination Enforcement

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Domains and WHOIS](../mkdocs/topics.md#domains-and-whois), [Firewalls and access control](../mkdocs/topics.md#firewalls-and-access-control)

Select one MISP event and supply `operation=block` or `operation=unblock`
with `value` set to a domain, hostname, or HTTP(S) URL. For a URL, the action
uses only its hostname. The default `dry_run=true` previews locally.

Set `CISCO_UMBRELLA_ENFORCEMENT_KEY` and `CISCO_UMBRELLA_ENFORCEMENT_SECRET`
to a scoped Cisco Umbrella Policies API client ID and secret on the module
server. Set `CISCO_UMBRELLA_BLOCK_LIST_ID` to the ID of an existing block
destination list assigned to the intended policy. The action uses the
current Policies API destination list operations.
[Cisco Umbrella API authentication](https://developer.cisco.com/docs/cloud-security/umbrella-api-authentication/)

With `dry_run=false`, the module checks list access, adds a missing hostname,
or removes one matching MISP-managed entry. It checks the resulting list
state before reporting success. Lookups examine up to ten destination
pages. The linked MISP annotation records when the resulting state was seen.
