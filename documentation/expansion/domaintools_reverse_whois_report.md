# DomainTools Reverse WHOIS Report

**Topics** [Domains and WHOIS](../mkdocs/topics.md#domains-and-whois)

Use **DomainTools Reverse WHOIS Report** to retrieve matching domains
through the DomainTools
[Reverse WHOIS purchase API](https://docs.domaintools.com/api/lookups/reverse-whois/).
Each invocation can consume an Enterprise query allowance or incur a
charge. Administrators enable the expansion with
`MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES=1` on the module server.
Configure a DomainTools `api_key` and set `purchase=true` to request a
report. Set `username` to sign requests for a legacy Enterprise account.

The expansion accepts a single WHOIS registrant name, email address or
telephone number. Use `scope=current` (the default) for current matches
or `scope=historic` for current and historical matches. For pricing and
counts, use the existing **DomainTools Reverse Lookups** quote mode.
Check the account before retrying a request with an uncertain outcome.

Each matching domain becomes a linked `domain-ip` object, and an
`annotation` retains provider counts and any returned price metadata.
The report lists domain names without individual observation dates.
`max_results` accepts 1–100 linked domain objects and defaults to 25.
The expansion accepts reports up to 16 MiB.
