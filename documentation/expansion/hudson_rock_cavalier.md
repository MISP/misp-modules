# Hudson Rock Cavalier Domain Overview

**Topics** [Data breaches and exposure](../mkdocs/topics.md#data-breaches-and-exposure)

Enable the `hudson_rock_cavalier` expansion module. Set `api_key` to a
Cavalier v3 API key scoped to `search-by-domain`. Use a key that has no
permissions for credential feeds. Configure `allowed_domains` as a
comma-separated list of organization-owned root domains.

Run the module on a matching MISP `domain` attribute. The module sends one
domain to the Domains Overview endpoint. Cavalier aggregates exposure
across the domain and its subdomains.

The bundled `domain-infostealer-exposure` MISP object template groups the
employee and end-user counts with each group's latest compromise and
upload dates. The result preserves reported zero counts and omits missing
fields. It contains domain-level statistics, the provider name, and a
documentation link. It references the original attribute and sets
`to_ids` to false for the enrichment fields.

The template JSON is bundled under
`misp_modules/data/domain-infostealer-exposure/definition.json`.
To register it in MISP, place the same definition under
`objects/domain-infostealer-exposure/definition.json` in the MISP server's
`misp-objects` checkout and refresh its object templates.

[Cavalier Domains Overview](https://docs.hudsonrock.com/reference/domains-overview)
