# Team Cymru Malware Hash Registry

Look up an MD5, SHA-1 or SHA-256 hash using the DNS interface to
[Team Cymru Malware Hash Registry](https://www.team-cymru.com/mhr). The
configured recursive resolver receives the hash in the DNS query name.

A match yields a `file` object and a linked report `annotation` with
the registry's antivirus detection percentage. Both objects carry the
provider's latest observation in `last_seen`. NXDOMAIN, empty answers and
the provider's no-data marker preserve the original attribute and yield
an empty object list.
