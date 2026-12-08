# Cloudflare Account IP Block

Select one MISP event and enter `operation=block` or `operation=unblock`
with an IPv4 or IPv6 `value`. The default `dry_run=true` previews locally.
Set it to `false` to request the change.

On the module server, set `CLOUDFLARE_IP_BLOCK_ACCOUNT_ID` to the intended
Cloudflare account ID and `CLOUDFLARE_IP_BLOCK_API_TOKEN` to a token scoped
to that account with Firewall Access Rules write permission. Account-level
IP access rules apply to the zones in that account.
[Cloudflare IP access rule API](https://developers.cloudflare.com/api/resources/firewall/subresources/access_rules/)

The action recognizes an existing block and removes only a matching block
with the module's ownership note. It reports the rule ID after creation or
removal. If another matching rule remains, `other_block_rules` records the
count. A linked MISP annotation records the observation time.

For IPv6, the action lists account-level block rules and compares addresses
locally. If the search cannot finish within five pages, the action reports an
error before sending a create or delete request.
[Cloudflare list access rules](https://developers.cloudflare.com/api/resources/firewall/subresources/access_rules/methods/list/)
