# VantaPrism Domain Infostealer Exposure

**Topics** [Data breaches and exposure](../mkdocs/topics.md#data-breaches-and-exposure)

Enable the `vantaprism` expansion module. It works without an account.
Set `api_key` only if you have a VantaPrism API key and need a higher
rate limit.

Run the module on a MISP `domain` or `hostname` attribute. The module
sends that one value to the free VantaPrism API, which answers for the
registrable domain: `vpn.example.com` is looked up as `example.com`.

The result is a `domain-infostealer-exposure` object that references the
original attribute:

- `compromised-employees`: infected computers with a saved employee login
  for the domain.
- `compromised-users`: infected computers with a saved end-user login.
- `last-employee-compromised` and `last-user-compromised`: the day of the
  latest infection in each group. The API gives no time of day, so the
  time is midnight UTC.

The module copies only these counts and dates, and sets `to_ids` to
false for the enrichment fields. When the API has no public record for a domain, the
module says so and adds nothing.

The object template is bundled under
`misp_modules/data/domain-infostealer-exposure/definition.json`.
To register it in MISP, place the same definition under
`objects/domain-infostealer-exposure/definition.json` in the MISP server's
`misp-objects` checkout and refresh its object templates.

[VantaPrism free API documentation](https://docs.vantaprism.io/free-osint-api/overview)
