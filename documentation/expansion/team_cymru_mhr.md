# Team Cymru Malware Hash Registry

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation)

Look up an MD5, SHA-1 or SHA-256 hash using the DNS interface to
[Team Cymru Malware Hash Registry](https://www.team-cymru.com/mhr). The
configured recursive resolver receives the hash in the DNS query name.
MD5 and SHA-1 use one DNS label. SHA-256 uses two 32-character labels.
See the [Team Cymru DNS query format](https://hash.cymru.com/docs_dns).

A match yields a `file` object and a linked report `annotation` with
the registry's antivirus detection percentage. Both objects carry the
provider's latest observation in `last_seen`. NXDOMAIN, empty answers and
the provider's no-data marker preserve the original attribute and yield
an empty object list.
