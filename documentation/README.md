# MISP modules documentation

[Browse by topic](mkdocs/topics.md)

## Expansion Modules

#### [Abuse IPDB](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/abuseipdb.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `abuseipdb`

AbuseIPDB MISP expansion module
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/abuseipdb.py)]

- **features**:
>

- **config**:
> - api_key
> - max_age_in_days
> - abuse_threshold

-----

#### [alphaMountain_risk](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/alphaMountain.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `alphaMountain`

alphaMountain threat intelligence lookup for IPs, domains, hostnames, and URLs - adds risk score tags
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/alphaMountain.py)]

- **features**:
>

- **config**:
> - license
> - scan_depth
> - partner_type

-----

#### [ANY.RUN Threat Intelligence Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/anyrun_lookup.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `anyrun_lookup`

Search ANY.RUN threat intelligence for existing observations without submitting a sandbox task. lookup_days defaults to 180 (1–365). Each result section is capped by max_results. Returned summaries preserve provider threat levels, tags and observation dates.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/anyrun_lookup.py)] · [Guide](expansion/anyrun_lookup.md)

- **features**:
>Search ANY.RUN threat intelligence for existing observations without submitting a sandbox task. lookup_days defaults to 180 (1–365). Each result section is capped by max_results. Returned summaries preserve provider threat levels, tags and observation dates.

- **config**:
> - api_key
> - lookup_days
> - max_results

- **data-source**:
>external

- **input**:
>domain, hostname, ip-src, ip-dst, url, md5, sha1, sha256

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://github.com/anyrun/anyrun-sdk

- **requirements**:
> - requests
> - pymisp

-----

#### [ANYRUN Sandbox Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/anyrun_sandbox_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `anyrun_sandbox_submit`

A module designed to submit URLs or files to the ANY.RUN Sandbox for analysis and return the unique analysis link and ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/anyrun_sandbox_submit.py)]

- **features**:
>Supports submission of URLs and files via the ANY.RUN API; requires an API key for authentication; returns the task ID and permanent URL for tracking analysis progress; integrates seamlessly with MISP events by enriching attributes with submission results.

- **config**:
> - api_key
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password
> - os_type
> - opt_timeout
> - opt_network_connect
> - opt_network_fakenet
> - opt_network_tor
> - opt_network_geo
> - opt_network_mitm
> - opt_network_residential_proxy
> - opt_network_residential_proxy_geo
> - opt_privacy_type
> - obj_ext_extension
> - obj_ext_browser
> - env_locale
> - env_version
> - env_bitness
> - env_type
> - obj_ext_startfolder
> - obj_ext_cmd
> - obj_force_elevation
> - run_as_root

- **input**:
>Attachment, malware-sample or url to submit to ANY.RUN Sandbox.

- **output**:
>ANY.RUN Sandbox analysis URL and UUID.

- **references**:
>https://any.run

- **requirements**:
> - anyrun-sdk: ANY.RUN API python3 library
> - ANY.RUN Sandbox API-KEY

-----

#### [APIFreaks Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apifreaks.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `apifreaks`

<img src=logos/apifreaks.png height=60>

An expansion module for https://apifreaks.com/ that provides an enriched analysis of a domain, hostname, IP address, ASN or email address, including WHOIS, DNS, subdomains and domain-availability information.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apifreaks.py)]

- **features**:
>The module takes a domain, hostname, IP address, ASN or email attribute as input and queries the relevant APIFreaks WHOIS, Domain and DNS endpoints with it. The results of the queries are then parsed to extract as much information as possible and mapped into compatible MISP attributes.

- **config**:
> - apikey
> - do_whois
> - do_dns
> - do_subdomains
> - do_availability
> - do_history
> - do_reverse_dns

- **input**:
>A domain, hostname, IP address (ip-src/ip-dst), ASN (AS) or email (email-src/email-dst/target-email/whois-registrant-email) attribute.

- **output**:
>MISP attributes resulting from the queries on the APIFreaks API, included in the following list:
>- domain
>- hostname
>- ip-src
>- ip-dst
>- AS
>- whois-registrant-email
>- whois-registrant-phone
>- whois-registrant-name
>- whois-registrar
>- whois-creation-date
>- dns-soa-email
>- email-src
>- datetime
>- text

- **references**:
> - https://apifreaks.com/
> - https://apifreaks.com/api

- **requirements**:
>An access to the APIFreaks API (apikey)

-----

#### [OSINT DigitalSide](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apiosintds.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `apiosintds`

On demand query API for OSINT.digitalside.it project.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apiosintds.py)]

- **features**:
>The module simply queries the API of OSINT.digitalside.it with a domain, ip, url or hash attribute.
>
>The result of the query is then parsed to extract additional hashes or urls. A module parameters also allows to parse the hashes related to the urls.
>
>Furthermore, it is possible to cache the urls and hashes collected over the last 7 days by OSINT.digitalside.it

- **config**:
> - STIX2_details
> - import_related
> - cache
> - cache_directory
> - cache_timeout_h
> - local_directory

- **input**:
>A domain, ip, url or hash attribute.

- **output**:
>Hashes and urls resulting from the query to OSINT.digitalside.it

- **references**:
>https://osint.digitalside.it/#About

- **requirements**:
>The apiosintDS python library to query the OSINT.digitalside.it API.

-----

#### [APIVoid](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apivoid.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `apivoid`

<img src=logos/apivoid.png height=60>

Query APIVoid v2 for DNS records, SSL certificates and email verification.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apivoid.py)]

- **features**:
>This module queries APIVoid v2 for DNS records and SSL certificates of domains and hostnames, or verifies email addresses. Results are returned as MISP objects.
>
>Configure `apikey` with a key from the APIVoid v2 dashboard (https://dash.apivoid.com/); v1 keys must be replaced. Each successful API call costs 1 credit: domain and hostname enrichment uses 2 calls, and email verification uses 1. Account overage settings apply.

- **config**:
>apikey

- **input**:
>A domain, hostname or email attribute.

- **output**:
>DNS records, X.509 certificates or an APIVoid email verification object.

- **references**:
> - https://www.apivoid.com/
> - https://docs.apivoid.com/

- **requirements**:
>An APIVoid v2 API key with 2 credits for domain lookups or 1 credit for email verification

-----

#### [AssemblyLine Query](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/assemblyline_query.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `assemblyline_query`

<img src=logos/assemblyline.png height=60>

A module to query the AssemblyLine API with a submission ID to get the submission report and parse it.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/assemblyline_query.py)] · [Guide](expansion/assemblyline_query.md)

- **features**:
>The module requires the address of the AssemblyLine server you want to query as well as your credentials used for this instance. Credentials include the used-ID and an API key or the password associated to the user-ID.
>
>The submission ID extracted from the submission link is then used to query AssemblyLine and get the full submission report. This report is parsed to extract file objects and the associated IPs, domains or URLs the files are connecting to.
>
>Some more data may be parsed in the future.
>
>The optional debug flag logs the full parsed MISP event, including indicators and classification tags, to the service logger. It is disabled by default. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/assemblyline_query.md.

- **config**:
> - apiurl
> - user_id
> - apikey
> - password
> - verifyssl
> - debug

- **input**:
>Link of an AssemblyLine submission report.

- **output**:
>MISP attributes & objects parsed from the AssemblyLine submission.

- **references**:
>https://www.cyber.gc.ca/en/assemblyline

-----

#### [AssemblyLine Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/assemblyline_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `assemblyline_submit`

<img src=logos/assemblyline.png height=60>

A module to submit samples and URLs to AssemblyLine for advanced analysis, and return the link of the submission.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/assemblyline_submit.py)]

- **features**:
>The module requires the address of the AssemblyLine server you want to query as well as your credentials used for this instance. Credentials include the user-ID and an API key or the password associated to the user-ID.
>
>If the sample or url is correctly submitted, you get then the link of the submission.

- **config**:
> - apiurl
> - user_id
> - apikey
> - password
> - verifyssl

- **input**:
>Sample, or url to submit to AssemblyLine.

- **output**:
>Link of the report generated in AssemblyLine.

- **references**:
>https://www.cyber.gc.ca/en/assemblyline

-----

#### [RIPE Atlas Collect](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_collect.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `atlas_collect`

Collect the results of a RIPE Atlas measurement described by a ripe-atlas-measurement object, either launched from MISP by the RIPE Atlas launcher modules or created elsewhere. Collecting only reads from RIPE Atlas and spends no credits.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_collect.py)] · [Guide](expansion/atlas_collect.md)

- **features**:
>Reads the msm-id of the enriched object, fetches the measurement status and results, and returns a new ripe-atlas-result object with the probes scheduled and reached, the IP addresses the probes measured, an RTT summary and the raw results as an attachment. Its msm-id is tagged ripe-atlas:status="collected", "partial" or "failed", and the object references the measurement with a derived-from relationship. For DNS measurements the result object also counts the response codes and the Extended DNS Errors (RFC 8914) of the resolvers, and a dns-record object holds every distinct record the probes got. For TLS certificate measurements (RIPE Atlas type sslcert) it counts the certificates the servers presented and the reasons probes got none, and an x509 object describes each distinct certificate, without its chain. The enriched object is left untouched, so every collection adds its own result object. Ping, DNS and TLS certificate measurements are supported for now.

- **config**:
>{'api_key': 'Required. RIPE Atlas API key, created at atlas.ripe.net under API keys, with the permission to get results from a non-public measurement. Collecting spends no credits.'}

- **data-source**:
>external

- **input**:
>A ripe-atlas-measurement object.

- **output**:
>A ripe-atlas-result object referencing the enriched measurement object, plus a dns-record object for DNS measurements and x509 objects for TLS certificate measurements.

- **references**:
> - https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/
> - https://ripe-atlas-sagan.readthedocs.io/

- **requirements**:
> - A RIPE Atlas API key allowed to read non-public results.
> - ripe.atlas.sagan, dnspython and cryptography, to parse the results.

-----

#### [RIPE Atlas DNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_dns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `atlas_dns`

Launch one-off DNS measurements on RIPE Atlas for a name, asked to the resolvers each probe uses, to see what the name resolves to from several places and whether some resolvers block or filter it. Running this module spends credits, and the resolvers of the probes query the name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_dns.py)] · [Guide](expansion/atlas_dns.md)

- **features**:
>Creates one measurement per query type (A and AAAA by default, set with query_types) and returns one ripe-atlas-measurement object per measurement, holding its id tagged ripe-atlas:status="launched" and its query type. The probes ask their own resolvers and send EDNS, so that resolvers can report Extended DNS Errors such as Blocked. The results are collected afterwards by the atlas_collect module. For a domain|ip attribute the domain is queried. Measurements are private unless the allow_public setting says otherwise.

- **config**:
>{'api_key': 'Required. RIPE Atlas API key, created at atlas.ripe.net under API keys. The launchers need the permissions to schedule a new measurement and to get results from a non-public measurement.', 'opsec_ack': 'Required. Launching a measurement sends traffic from RIPE Atlas probes to the target, which can see it, and spends credits. To acknowledge that, set this to exactly: I understand that the target will see traffic from RIPE Atlas probes', 'query_types': 'Optional. DNS query types to measure, comma-separated, one measurement per query type: A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT (default: A,AAAA).', 'probes_requested': 'Optional. Number of probes per measurement, a whole number (default: 5).', 'probe_source_type': 'Optional. Where the probes come from: area, country, region, prefix, asn, probes or msm (default: area). Any type other than the default needs probe_source_value.', 'probe_source_value': 'Optional. Value for probe_source_type, such as WW, West, North-Central, South-Central, North-East or South-East for area, a country code such as UY for country, an ASN such as 28000 for asn, or comma-separated probe ids for probes (default: WW, probes from the whole world, when the type is area).', 'max_credits': 'Optional. Most credits one run may spend, as a whole number (default: 200). The module estimates the worst case (cost per result x probes x measurements) and refuses to launch above this limit.', 'allow_public': 'Optional. true to create public measurements, which anyone can see on RIPE Atlas, or false to keep them private (default: false). A private measurement can be made public later, never the other way round.'}

- **data-source**:
>external

- **input**:
>A hostname, domain or domain|ip attribute.

- **output**:
>One ripe-atlas-measurement object per query type, referencing the enriched attribute.

- **references**:
> - https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/
> - https://www.rfc-editor.org/rfc/rfc8914

- **requirements**:
>A RIPE Atlas API key allowed to schedule measurements and read non-public results.

-----

#### [RIPE Atlas Ping](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_ping.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `atlas_ping`

Launch a one-off ping measurement on RIPE Atlas towards an IP address or a name, to see how the target answers from several vantage points. Running this module sends real traffic from RIPE Atlas probes to the target and spends credits.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_ping.py)] · [Guide](expansion/atlas_ping.md)

- **features**:
>Creates a one-off ping measurement and returns a ripe-atlas-measurement object holding the measurement id, tagged ripe-atlas:status="launched". The results are collected afterwards by the atlas_collect module, which adds a separate ripe-atlas-result object. A target given as a name is resolved by each probe and measured over both IPv4 and IPv6, which creates two measurements and therefore two objects. For a domain|ip attribute the address is measured; run the module on the domain attribute to measure where the name resolves from each probe. Measurements are private unless the allow_public setting says otherwise.

- **config**:
>{'api_key': 'Required. RIPE Atlas API key, created at atlas.ripe.net under API keys. The launchers need the permissions to schedule a new measurement and to get results from a non-public measurement.', 'opsec_ack': 'Required. Launching a measurement sends traffic from RIPE Atlas probes to the target, which can see it, and spends credits. To acknowledge that, set this to exactly: I understand that the target will see traffic from RIPE Atlas probes', 'probes_requested': 'Optional. Number of probes per measurement, a whole number (default: 5).', 'probe_source_type': 'Optional. Where the probes come from: area, country, region, prefix, asn, probes or msm (default: area). Any type other than the default needs probe_source_value.', 'probe_source_value': 'Optional. Value for probe_source_type, such as WW, West, North-Central, South-Central, North-East or South-East for area, a country code such as UY for country, an ASN such as 28000 for asn, or comma-separated probe ids for probes (default: WW, probes from the whole world, when the type is area).', 'max_credits': 'Optional. Most credits one run may spend, as a whole number (default: 100). The module estimates the worst case (cost per result x probes x measurements) and refuses to launch above this limit.', 'allow_public': 'Optional. true to create public measurements, which anyone can see on RIPE Atlas, or false to keep them private (default: false). A private measurement can be made public later, never the other way round.'}

- **data-source**:
>external

- **input**:
>An IP address, a hostname, a domain, or a domain|ip attribute.

- **output**:
>One ripe-atlas-measurement object per measurement created, referencing the input attribute.

- **references**:
> - https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/creating-measurements/
> - https://atlas.ripe.net/docs/apis/rest-api-manual/credits/

- **requirements**:
> - A RIPE Atlas API key allowed to schedule measurements and to read non-public results.
> - RIPE Atlas credits: a one-off ping result costs 6 credits per probe.

-----

#### [RIPE Atlas TLS certificate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_tls.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `atlas_tls`

Launch a one-off TLS certificate measurement on RIPE Atlas, to see which TLS certificate a site presents to probes in several places. Running this module sends real traffic from RIPE Atlas probes to the target and spends credits.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/atlas_tls.py)] · [Guide](expansion/atlas_tls.md)

- **features**:
>Creates a one-off TLS certificate measurement (RIPE Atlas type sslcert) and returns a ripe-atlas-measurement object holding the measurement id, tagged ripe-atlas:status="launched", with the port and the name sent as SNI. A name is resolved by each probe and measured over both IPv4 and IPv6, which creates two measurements. A domain|ip attribute asks that address for that site, even if the name no longer points there. An IP address alone is asked without SNI and returns the default certificate of the server. The results are collected afterwards by the atlas_collect module, which describes each certificate in an x509 object. The TLS client of the probes supports up to TLS 1.2, so a server that only accepts TLS 1.3 fails the handshake. Measurements are private unless the allow_public setting says otherwise.

- **config**:
>{'api_key': 'Required. RIPE Atlas API key, created at atlas.ripe.net under API keys. The launchers need the permissions to schedule a new measurement and to get results from a non-public measurement.', 'opsec_ack': 'Required. Launching a measurement sends traffic from RIPE Atlas probes to the target, which can see it, and spends credits. To acknowledge that, set this to exactly: I understand that the target will see traffic from RIPE Atlas probes', 'port': 'Optional. TCP port the probes connect to, from 1 to 65535 (default: 443).', 'probes_requested': 'Optional. Number of probes per measurement, a whole number (default: 5).', 'probe_source_type': 'Optional. Where the probes come from: area, country, region, prefix, asn, probes or msm (default: area). Any type other than the default needs probe_source_value.', 'probe_source_value': 'Optional. Value for probe_source_type, such as WW, West, North-Central, South-Central, North-East or South-East for area, a country code such as UY for country, an ASN such as 28000 for asn, or comma-separated probe ids for probes (default: WW, probes from the whole world, when the type is area).', 'max_credits': 'Optional. Most credits one run may spend, as a whole number (default: 200). The module estimates the worst case (cost per result x probes x measurements) and refuses to launch above this limit.', 'allow_public': 'Optional. true to create public measurements, which anyone can see on RIPE Atlas, or false to keep them private (default: false). A private measurement can be made public later, never the other way round.'}

- **data-source**:
>external

- **input**:
>An IP address, a hostname, a domain, or a domain|ip attribute.

- **output**:
>One ripe-atlas-measurement object per measurement created, referencing the input attribute.

- **references**:
> - https://atlas.ripe.net/docs/apis/rest-api-manual/measurements/creating-measurements/
> - https://atlas.ripe.net/docs/apis/rest-api-manual/credits/

- **requirements**:
> - A RIPE Atlas API key allowed to schedule measurements and to read non-public results.
> - RIPE Atlas credits: a one-off TLS certificate result costs 20 credits per probe.

-----

#### [Backscatter.io](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/backscatter_io.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `backscatter_io`

<img src=logos/backscatter_io.png height=60>

Backscatter.io module to bring mass-scanning observations into MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/backscatter_io.py)]

- **features**:
>The module takes a source or destination IP address as input and displays the information known by backscatter.io.

- **config**:
>api_key

- **input**:
>IP addresses.

- **output**:
>Text containing a history of the IP addresses especially on scanning based on backscatter.io information .

- **references**:
>https://pypi.org/project/backscatter/

- **requirements**:
>backscatter python library

-----

#### [BeaconBeagle Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/beaconbeagle.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `beaconbeagle`

Look up Cobalt Strike beacon and C2 infrastructure, configurations and configuration-field pivots.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/beaconbeagle.py)] · [Guide](expansion/beaconbeagle.md)

- **features**:
>Queries beacon and C2 details for IPs, C2 details and configuration search for domains/URLs, configuration hashes, ASN/country network facets and arbitrary exact configuration-field pivots. Returns decoded malware-config and ip-port objects plus full source JSON. See documentation/expansion/beaconbeagle.md.

- **config**:
>{'max_configs': 'Maximum decoded configurations per lookup, 1–20 (default 10).'}

- **input**:
>IP, domain, hostname, URL, configuration SHA-256, AS or text JSON {path, value} / {countries: [FR]}.

- **output**:
>Observed infrastructure, decoded configurations, raw evidence and explicit lookup coverage.

- **references**:
> - https://beaconbeagle.com/
> - https://beaconbeagle.com/api/

- **requirements**:
> - requests
> - PyMISP
> - No API key required

-----

#### [BGP Ranking](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bgpranking.py)

**Topics** [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `bgpranking`

Query CIRCL BGP Ranking for the daily ranking of an Autonomous System number.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bgpranking.py)] · [Guide](expansion/bgpranking.md)

- **features**:
>Queries the public BGP Ranking API without an API key. Returns linked asn and bgp-ranking objects using existing templates. The optional date (YYYY-MM-DD) defaults to yesterday in UTC; address_family defaults to v4 and also accepts v6. ASNs without a ranking entry return ASN context only, not a clean verdict. See documentation/expansion/bgpranking.md.

- **config**:
> - date
> - address_family

- **input**:
>An AS attribute, such as AS13335 or 13335.

- **output**:
>An asn object linked to the source attribute and, when ranked, a daily bgp-ranking object.

- **references**:
> - https://bgpranking.circl.lu/
> - https://github.com/D4-project/BGP-Ranking/

- **requirements**:
> - requests
> - PyMISP

-----

#### [binGraph](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bingraph.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `bingraph`

Create entropy and byte histogram PNG plots of an attachment or malware sample.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bingraph.py)] · [Guide](expansion/bingraph.md)

- **features**:
>Local static analysis inspired by geekscrapy/binGraph. Returns an image object referencing the source attribute. graph_type: all (default), ent or hist. chunks: maximum entropy windows (default 750). max_size_mb: maximum input and unpacked sample size (default 10, maximum 50 MiB). MISP malware-sample ZIPs use password infected; the unpacked MD5 is verified.

- **config**:
> - graph_type
> - chunks
> - max_size_mb

- **input**:
>An attachment or malware-sample attribute with UUID and base64-encoded data.

- **output**:
>An image MISP object containing a PNG, analysis metadata and a visualizes reference to the source.

- **references**:
>https://github.com/geekscrapy/binGraph

- **requirements**:
> - matplotlib
> - numpy
> - pymisp

-----

#### [Bitdefender GravityZone File Blocklist](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_blocklist.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `bitdefender_blocklist`

Check exact MD5, SHA-256 and application path entries in the GravityZone blocklist.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_blocklist.py)] · [Guide](expansion/bitdefender_blocklist.md)

- **features**:
>Use a filename attribute with the full path for a literal, case-sensitive path match. The API lists rules without a lookup filter, so the module compares them locally. Connection rules and wildcard expansion are excluded. The query value stays local.

- **config**:
> - apikey
> - service_key

- **input**:
>md5, sha256, filename

- **output**:
>Linked MISP objects (file, annotation).

- **references**:
> - https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
> - https://www.bitdefender.com/business/support/en/77209-135328-getblocklistitems.html

- **requirements**:
> - requests
> - pymisp
> - GravityZone Control Center API read access

-----

#### [Bitdefender GravityZone Endpoint](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_endpoint.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `bitdefender_endpoint`

Look up a GravityZone endpoint by exact name, MAC address or managed endpoint ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_endpoint.py)] · [Guide](expansion/bitdefender_endpoint.md)

- **features**:
>Use a text attribute for the 24-character hexadecimal endpoint ID. Name and MAC searches use recursive inventory filters and verify exact matches locally. A name must contain at least three characters. The returned device alias holds the endpoint ID.

- **config**:
> - apikey
> - service_key

- **input**:
>hostname, mac-address, text

- **output**:
>Linked MISP objects (device).

- **references**:
> - https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
> - https://www.bitdefender.com/business/support/en/77209-128483-getendpointslist.html
> - https://www.bitdefender.com/business/support/en/77209-128484-getmanagedendpointdetails.html

- **requirements**:
> - requests
> - pymisp
> - GravityZone Control Center API read access

-----

#### [Bitdefender GravityZone Endpoint Incidents](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_endpoint_incidents.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `bitdefender_endpoint_incidents`

Find endpoint and organization incidents involving one GravityZone endpoint.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_endpoint_incidents.py)] · [Guide](expansion/bitdefender_endpoint_incidents.md)

- **features**:
>Supply the 24-character hexadecimal endpoint ID as text. The server filters incidents by endpointId. Each result includes the incident ID, priority, severity, status, attack types and main action when available.

- **config**:
> - apikey
> - service_key

- **input**:
>text

- **output**:
>Linked MISP objects (incident).

- **references**:
> - https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
> - https://www.bitdefender.com/business/support/en/77209-1463999-getincidentslist.html

- **requirements**:
> - requests
> - pymisp
> - GravityZone Control Center API read access

-----

#### [Bitdefender GravityZone Exchange Quarantine](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_exchange_quarantine.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `bitdefender_exchange_quarantine`

Look up GravityZone Exchange quarantine records by exact threat name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_exchange_quarantine.py)] · [Guide](expansion/bitdefender_exchange_quarantine.md)

- **features**:
>Supply a threat name as text. The module checks exact matches after filtering and links the detection to its email metadata. This service requires Security for Exchange.

- **config**:
> - apikey
> - service_key

- **input**:
>text

- **output**:
>Linked MISP objects (email, ip-port, av-signature).

- **references**:
> - https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
> - https://www.bitdefender.com/business/support/en/77209-140256-getquarantineitemslist.html

- **requirements**:
> - requests
> - pymisp
> - GravityZone Control Center API read access

-----

#### [Bitdefender GravityZone Incident](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_incident.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `bitdefender_incident`

Retrieve a GravityZone endpoint or organization incident and linked evidence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_incident.py)] · [Guide](expansion/bitdefender_incident.md)

- **features**:
>Supply the 24-character hexadecimal incident ID as text or use the HTTPS console link ending in #!/incidents/view/ID. Only the ID goes to the configured API. The module maps incident status, priority, severity, attack types and selected endpoint, file, process, IP and URL nodes. It omits command lines, user accounts and raw alert payloads.

- **config**:
> - apikey
> - service_key

- **input**:
>text, link, url

- **output**:
>Linked MISP objects (incident, device, file, process, domain-ip, url).

- **references**:
> - https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
> - https://www.bitdefender.com/business/support/en/77209-1464000-getincident.html

- **requirements**:
> - requests
> - pymisp
> - GravityZone Control Center API read access

-----

#### [Bitdefender GravityZone Computer Quarantine](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_quarantine.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `bitdefender_quarantine`

Look up files quarantined by GravityZone on computers and virtual machines.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_quarantine.py)] · [Guide](expansion/bitdefender_quarantine.md)

- **features**:
>Search by SHA-256, filename without a directory, endpoint IP or exact threat name as text. The module checks partial API matches locally and links files to endpoint devices and detection signatures. It ignores malformed SHA-256 values.

- **config**:
> - apikey
> - service_key

- **input**:
>sha256, filename, ip-src, ip-dst, text

- **output**:
>Linked MISP objects (file, device, av-signature).

- **references**:
> - https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
> - https://www.bitdefender.com/business/support/en/77209-140256-getquarantineitemslist.html

- **requirements**:
> - requests
> - pymisp
> - GravityZone Control Center API read access

-----

#### [Bitdefender GravityZone Similar Emails](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_similar_emails.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `bitdefender_similar_emails`

Find emails similar to a reference message in the same GravityZone company.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bitdefender_similar_emails.py)] · [Guide](expansion/bitdefender_similar_emails.md)

- **features**:
>Supply the external mailId as text. This provider identifier differs from the RFC Message-ID. The module labels the reference email when it is returned and includes the similarity hash in the comment.

- **config**:
> - apikey
> - service_key

- **input**:
>text

- **output**:
>Linked MISP objects (email).

- **references**:
> - https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
> - https://www.bitdefender.com/business/support/en/77209-1471093-getsimilaremails.html

- **requirements**:
> - requests
> - pymisp
> - GravityZone Control Center API read access

-----

#### [Blockchair Bitcoin Wallet](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/blockchair.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance) · **Module** `blockchair`

Retrieve aggregate Bitcoin address statistics from Blockchair.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/blockchair.py)] · [Guide](expansion/blockchair.md)

- **features**:
>Requests only the address summary with both transaction and UTXO lists disabled. Set apikey for commercial use and higher limits. Check provider terms before using keyless access. The optional key is a query parameter and may be logged.

- **config**:
>apikey

- **input**:
>btc

- **output**:
>Returns a btc-wallet with received, spent and balance amounts in BTC and available activity dates.

- **references**:
>https://github.com/Blockchair/Blockchair.Support/blob/master/API_DOCUMENTATION_EN.md#link_300

- **requirements**:
> - requests
> - pymisp

-----

#### [BotsArchive Telegram Bot](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/botsarchive.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `botsarchive`

Check a public Telegram bot link against the BotsArchive directory.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/botsarchive.py)] · [Guide](expansion/botsarchive.md)

- **features**:
>Only the public handle from a t.me or telegram.me link is sent. Start parameters and fragments are discarded. The module does not contact the bot. A directory listing does not establish trust.

- **input**:
>url, link

- **output**:
>Returns an annotation with the listed bot name, directory ID and any available description and categories.

- **references**:
>https://botsarchive.com/docs.html

- **requirements**:
> - requests
> - pymisp

-----

#### [BreachSpider Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/breachspider.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `breachspider`

<img src=logos/breachspider.png height=60>

An expansion and hover module to find the CVEs that affect an industrial (ICS/OT) or IT product at its exact version, or to look up one CVE, with BreachSpider.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/breachspider.py)]

- **features**:
>The module takes a CPE or a vulnerability attribute as input and queries the [BreachSpider API](https://breachspider.com/developers).
>
>A CPE must name a product and its version, for example `cpe:2.3:o:moxa:eds-518a_firmware:3.5:*:*:*:*:*:*:*`. The module returns an annotation with the assessment, and a vulnerability object for each CVE that is confirmed or may apply to that version. The comment of each object gives the affected range with its source, the fix, and whether CISA lists the CVE as known exploited. CVEs that likely do not affect the version are left out. An assessment without CVEs never means that the product is secure, and a product that could not be identified is reported as not assessed.
>
>A vulnerability attribute must be a CVE id, and returns one vulnerability object.
>
>The first_seen and last_seen of every object are the observation time of the lookup: the time the BreachSpider API answered, from its Date header (UTC). They are not the publication or modification dates of the CVE, which are kept in the published and modified attributes.

- **config**:
>{'api_key': 'BreachSpider API key. Required. Get one at https://breachspider.com/developers', 'max_cves': 'Maximum number of CVEs returned for a CPE, most urgent first: 1 to 250 (default: 50).'}

- **input**:
>A CPE attribute with a version, or a vulnerability attribute (CVE id).

- **output**:
>Vulnerability objects, and for a CPE an annotation object with the assessment.

- **references**:
> - https://breachspider.com/developers
> - https://breachspider.com/docs/

- **requirements**:
>A BreachSpider API key

-----

#### [BTC Scam Check](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/btc_scam_check.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance) · **Module** `btc_scam_check`

<img src=logos/bitcoin.png height=60>

An expansion hover module to query a special dns blacklist to check if a bitcoin address has been abused.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/btc_scam_check.py)]

- **features**:
>The module queries a dns blacklist directly with the bitcoin address and get a response if the address has been abused.

- **input**:
>btc address attribute.

- **output**:
>A reputation object when the BTC address is listed as a scam address.

- **references**:
>https://btcblack.it/

- **requirements**:
>dnspython3: dns python library

-----

#### [BTC Steroids](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/btc_steroids.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance) · **Module** `btc_steroids`

<img src=logos/bitcoin.png height=60>

An expansion hover module to get a blockchain balance from a BTC address in MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/btc_steroids.py)]

- **features**:
>

- **input**:
>btc address attribute.

- **output**:
>A btc-wallet object and one btc-transaction object per transaction the address took part in.

-----

#### [BulkSearch WHOIS Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bulksearch.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `bulksearch`

An expansion module for the BulkSearch API (https://bulksearch.domains). It returns the WHOIS or RDAP registration of a domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/bulksearch.py)]

- **features**:
>The module takes a domain or a hostname and queries the /v1/domain endpoint of the BulkSearch API. A hostname is looked up as its registrable domain.
>
>The response is mapped to a whois object (registrar, creation, update and expiry dates, nameservers and the registrant contact where the registry publishes it). The text attribute of the object has the state of the domain, its registry status codes and when the registry was last asked.
>
>The answers come from a database. When it holds no recent registry answer for the domain, a lookup is queued and the module says so: query again after a few minutes.

- **config**:
>apikey

- **input**:
>A domain or a hostname.

- **output**:
>A whois object describing the registration of the domain.

- **references**:
> - https://bulksearch.domains/docs
> - https://api.bulksearch.domains/openapi.json

- **requirements**:
>A BulkSearch API key (free at https://bulksearch.domains/account with 1,000 lookups a month).

-----

#### [CAPE Sandbox Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cape_sandbox.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `cape_sandbox`

Submit supplied samples to CAPEv2 or retrieve a completed JSON report by numeric task ID. Set api_url to the API v2 base, for example https://cape.example/apiv2. api_key is optional when the server permits unauthenticated requests. submit_samples defaults to false. max_size_mb defaults to 25 (1–100). Submission returns task IDs; use a text attribute containing a task ID for a later report lookup. Completed reports yield file hashes, network pivots and extracted configurations.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cape_sandbox.py)] · [Guide](expansion/cape_sandbox.md)

- **features**:
>Submit supplied samples to CAPEv2 or retrieve a completed JSON report by numeric task ID. Set api_url to the API v2 base, for example https://cape.example/apiv2. api_key is optional when the server permits unauthenticated requests. submit_samples defaults to false. max_size_mb defaults to 25 (1–100). Submission returns task IDs; use a text attribute containing a task ID for a later report lookup. Completed reports yield file hashes, network pivots and extracted configurations.

- **config**:
> - api_url
> - api_key
> - submit_samples
> - max_size_mb
> - max_results

- **data-source**:
>external

- **input**:
>text, attachment, malware-sample

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://capev2.readthedocs.io/en/latest/usage/api.html

- **requirements**:
> - requests
> - pymisp

-----

#### [Carbon Black Cloud Alert](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_alert.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `carbonblack_cloud_alert`

Retrieve a Carbon Black Cloud alert by its alert ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_alert.py)] · [Guide](expansion/carbonblack_cloud_alert.md)

- **features**:
>Returns an EDR report with the device, alert type, severity and workflow status. Links the process and executable hashes when available. Excludes user details and alert notes.

- **config**:
>{'org_key': 'Required organization key from the Carbon Black Cloud API Access page.', 'api_id': 'Required API ID of a custom API key from the Carbon Black Cloud API Access page.', 'api_secret': 'Required API secret issued with the Carbon Black Cloud API ID.'}

- **input**:
>uuid, text

- **output**:
>Linked MISP objects (edr-report, process, file) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/alerts-api/
> - https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black Cloud API access

-----

#### [Carbon Black Cloud Device](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_device.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `carbonblack_cloud_device`

Look up a Carbon Black Cloud device by ID, hostname or IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_device.py)] · [Guide](expansion/carbonblack_cloud_device.md)

- **features**:
>Returns a device with its ID as an alias, operating system, status, MAC address and last reported IP addresses. Registration and last contact define the observation window.

- **config**:
>{'org_key': 'Required organization key from the Carbon Black Cloud API Access page.', 'api_id': 'Required API ID of a custom API key from the Carbon Black Cloud API Access page.', 'api_secret': 'Required API secret issued with the Carbon Black Cloud API ID.'}

- **input**:
>text, hostname, ip-src, ip-dst

- **output**:
>Linked MISP objects (device) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/devices-api/
> - https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black Cloud API access

-----

#### [Carbon Black Cloud Observation](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_observation.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `carbonblack_cloud_observation`

Find the oldest Carbon Black Cloud observation for an executable hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_observation.py)] · [Guide](expansion/carbonblack_cloud_observation.md)

- **features**:
>Queries the observation detail API by process hash and verifies the returned digest. Links the observation ID, type and device to process and file metadata where available.

- **config**:
>{'org_key': 'Required organization key from the Carbon Black Cloud API Access page.', 'api_id': 'Required API ID of a custom API key from the Carbon Black Cloud API Access page.', 'api_secret': 'Required API secret issued with the Carbon Black Cloud API ID.'}

- **input**:
>md5, sha256

- **output**:
>Linked MISP objects (edr-report, process, file) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/observations-api/
> - https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black Cloud API access

-----

#### [Carbon Black Cloud Process](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_process.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `carbonblack_cloud_process`

Retrieve a Carbon Black Cloud process by its process GUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_cloud_process.py)] · [Guide](expansion/carbonblack_cloud_process.md)

- **features**:
>Uses an Enterprise EDR process detail job to link process and parent identifiers to executable hashes. Omits command lines, user accounts and directory paths.

- **config**:
>{'org_key': 'Required organization key from the Carbon Black Cloud API Access page.', 'api_id': 'Required API ID of a custom API key from the Carbon Black Cloud API Access page.', 'api_secret': 'Required API secret issued with the Carbon Black Cloud API ID.'}

- **input**:
>text

- **output**:
>Linked MISP objects (process, file) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/
> - https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black Cloud API access

-----

#### [Carbon Black EDR Alert](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_alert.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `carbonblack_edr_alert`

Retrieve an on-premises Carbon Black EDR alert by its unique ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_alert.py)] · [Guide](expansion/carbonblack_edr_alert.md)

- **features**:
>Checks the alert UUID and returns its type, severity, status, sensor and hostname in an EDR report. Includes the affected process and file digest when present.

- **config**:
>{'api_token': 'Required API token from the on-premises Carbon Black EDR user profile.'}

- **input**:
>uuid

- **output**:
>Linked MISP objects (edr-report, process, file) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/
> - https://developer.carbonblack.com/reference/enterprise-response/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black EDR API access

-----

#### [Carbon Black EDR Binary](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_binary.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `carbonblack_edr_binary`

Retrieve on-premises Carbon Black EDR binary metadata by MD5.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_binary.py)] · [Guide](expansion/carbonblack_edr_binary.md)

- **features**:
>Checks the returned MD5 and extracts the first observed basename and original size into a file object. Only the summary endpoint is read. No executable is downloaded.

- **config**:
>{'api_token': 'Required API token from the on-premises Carbon Black EDR user profile.'}

- **input**:
>md5

- **output**:
>Linked MISP objects (file) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/
> - https://developer.carbonblack.com/reference/enterprise-response/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black EDR API access

-----

#### [Carbon Black EDR Process](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_process.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `carbonblack_edr_process`

Retrieve an on-premises Carbon Black EDR process by its internal process ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_process.py)] · [Guide](expansion/carbonblack_edr_process.md)

- **features**:
>Reads the aggregate summary across process segments. Returns process identifiers, parent context and executable hashes without command lines or directory paths.

- **config**:
>{'api_token': 'Required API token from the on-premises Carbon Black EDR user profile.'}

- **input**:
>uuid, text

- **output**:
>Linked MISP objects (process, file) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/
> - https://developer.carbonblack.com/reference/enterprise-response/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black EDR API access

-----

#### [Carbon Black EDR Sensor](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_sensor.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `carbonblack_edr_sensor`

Look up an on-premises Carbon Black EDR sensor by ID, hostname or IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/carbonblack_edr_sensor.py)] · [Guide](expansion/carbonblack_edr_sensor.md)

- **features**:
>Checks hostnames and adapter IPs for exact matches. Returns a device with its sensor ID, OS, sensor version, status, adapter IPs and the first adapter MAC address.

- **config**:
>{'api_token': 'Required API token from the on-premises Carbon Black EDR user profile.'}

- **input**:
>text, hostname, ip-src, ip-dst

- **output**:
>Linked MISP objects (device) or an annotation for an empty search.

- **references**:
> - https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/
> - https://developer.carbonblack.com/reference/enterprise-response/authentication/

- **requirements**:
> - requests
> - pymisp
> - Carbon Black EDR API access

-----

#### [CCCS YARA Metadata Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cccs_yara.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `cccs_yara`

<img src=logos/yara.png height=60>

Validate YARA rule metadata against the CCCS YARA specification.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cccs_yara.py)] · [Guide](expansion/cccs_yara.md)

- **features**:
>Checks every rule in a YARA attribute using the upstream CCCS specification and returns errors and warnings per rule. Metadata generation is disabled and the original attribute is preserved. YARA file includes are disabled. Install the ATT&CK dataset before starting the module server; see the [setup and examples](https://github.com/MISP/misp-modules/blob/main/documentation/expansion/cccs_yara.md).

- **input**:
>A YARA attribute containing one or more rules.

- **output**:
>Text describing CCCS metadata validity, errors and warnings for each rule.

- **references**:
>https://github.com/CybercentreCanada/CCCS-Yara

- **requirements**:
> - cccs-yara Python library
> - Local MITRE ATT&CK STIX data (MITRE_STIX_DATA_PATH)

-----

#### [Censys Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/censys_enrich.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `censys_enrich`

An expansion module to enrich attributes in MISP by quering the censys.io API
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/censys_enrich.py)]

- **features**:
>This module takes an IP, hostname or a certificate fingerprint and attempts to enrich it by querying the Censys API.

- **config**:
> - api_id
> - api_secret

- **input**:
>IP, domain or certificate fingerprint (md5, sha1 or sha256)

- **output**:
>MISP objects retrieved from censys, including open ports, ASN, Location of the IP, x509 details

- **references**:
>https://www.censys.io

- **requirements**:
>API credentials to censys.io

-----

#### [Censys Enrichment APIs](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/censys_enrichmentapis.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `censys_enrichmentapis`

Retrieve Censys host enrichment, web properties on ports 80 and 443, or certificate metadata. Configure a platform API token and organization ID. Host service results are bounded; the annotation retains provider fields including scores and labels when present. Web property and certificate requests may consume standard credits under the account plan.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/censys_enrichmentapis.py)] · [Guide](expansion/censys_enrichmentapis.md)

- **features**:
>Retrieve Censys host enrichment, web properties on ports 80 and 443, or certificate metadata. Configure a platform API token and organization ID. Host service results are bounded; the annotation retains provider fields including scores and labels when present. Web property and certificate requests may consume standard credits under the account plan.

- **config**:
> - api_token
> - organization_id
> - max_results

- **data-source**:
>external

- **input**:
>ip-src, ip-dst, domain, hostname, x509-fingerprint-sha256

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://docs.censys.com/reference/v3-globaldata-asset-host-enrichment

- **requirements**:
> - requests
> - pymisp

-----

#### [CERT.at Passive DNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/certat_passivedns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `certat_passivedns`

Retrieve passive DNS observations from the CERT.at restricted WHOIS service.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/certat_passivedns.py)] · [Guide](expansion/certat_passivedns.md)

- **features**:
>Look up domains or reverse IP observations and preserve first and last dates from CERT.at records.

- **config**:
>limit

- **input**:
>A domain, hostname or IP address.

- **output**:
>Linked passive-dns objects.

- **references**:
> - https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/analyzers/CERTatPassiveDNS
> - https://2014.peeringdays.eu/media/document/passive_dns_otmar_lendl.pdf#page=6

- **requirements**:
> - pymisp
> - CERT.at authorization and TCP access to pdns.cert.at:43

-----

#### [CIRCL Passive DNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/circl_passivedns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `circl_passivedns`

<img src=logos/passivedns.png height=60>

Module to access CIRCL Passive DNS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/circl_passivedns.py)]

- **features**:
>This module takes a hostname, domain or ip-address (ip-src or ip-dst) attribute as input, and queries the CIRCL Passive DNS REST API and returns the associated passive DNS entries as MISP objects. The object first_seen and last_seen fields contain the record's UTC observation dates when available. A username and password are required.

- **config**:
> - username
> - password

- **input**:
>Hostname, domain, or ip-address attribute.

- **output**:
>Passive DNS objects related to the input attribute.

- **references**:
> - https://www.circl.lu/services/passive-dns/
> - https://datatracker.ietf.org/doc/draft-dulaunoy-dnsop-passive-dns-cof/

- **requirements**:
> - requests
> - A CIRCL passive DNS account with username & password

-----

#### [CIRCL Passive SSL](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/circl_passivessl.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys) · **Module** `circl_passivessl`

<img src=logos/passivessl.png height=60>

Modules to access CIRCL Passive SSL.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/circl_passivessl.py)]

- **features**:
>This module takes an ip-address (ip-src or ip-dst) attribute as input, and queries the CIRCL Passive SSL REST API to gather the related certificates and return the corresponding MISP objects.
>
>To make it work a username and a password are required to authenticate to the CIRCL Passive SSL API.

- **config**:
> - username
> - password

- **input**:
>IP address attribute.

- **output**:
>x509 certificate objects seen by the IP address(es).

- **references**:
>https://www.circl.lu/services/passive-ssl/

- **requirements**:
> - pypssl: Passive SSL python library
> - A CIRCL passive SSL account with username & password

-----

#### [Cisco PSIRT](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cisco_psirt.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `cisco_psirt`

Retrieve Cisco PSIRT security advisories by CVE, Cisco advisory ID or Cisco bug ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cisco_psirt.py)] · [Guide](expansion/cisco_psirt.md)

- **features**:
>Uses OAuth client credentials and the openVuln v2 API. Returns linked vulnerability and annotation objects with advisory details, CVEs, CVSS, UTC dates, product names, bug IDs, CWEs and CSAF links. Filters partial bug-ID matches. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/cisco_psirt.md.

- **config**:
> - client_id
> - client_secret
> - max_advisories
> - timeout

- **data-source**:
>external

- **input**:
>A vulnerability attribute containing a CVE, or a text attribute containing a CVE, cisco-sa-* or CSCxx12345 ID.

- **output**:
>The original attribute, advisory vulnerability objects and referenced context annotations; new attributes are non-IDS.

- **references**:
> - https://developer.cisco.com/docs/psirt/introduction/
> - https://developer.cisco.com/docs/psirt/authentication/
> - https://developer.cisco.com/docs/psirt/obtain-advisory-by-identifiers/

- **requirements**:
>Cisco API Console client credentials authorized for the PSIRT openVuln API.

-----

#### [Cisco Umbrella Investigate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cisco_umbrella.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `cisco_umbrella`

Enrich a domain with Cisco Umbrella Investigate categorization and risk scores.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cisco_umbrella.py)] · [Guide](expansion/cisco_umbrella.md)

- **features**:
>Uses the Umbrella v2 OAuth client credentials flow. Returns a referenced annotation with domain status, security/content categories, risk score and contributing features. Partial results identify failed lookups. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/cisco_umbrella.md.

- **config**:
> - api_key
> - api_secret
> - timeout

- **data-source**:
>external

- **input**:
>A domain or hostname attribute with a UUID and a fully qualified DNS name.

- **output**:
>The original attribute and a non-IDS annotation containing the Umbrella report.

- **references**:
> - https://developer.cisco.com/docs/cloud-security/umbrella-api-getting-started/
> - https://developer.cisco.com/docs/cloud-security/umbrella-api-reference-investigate-api-overview/

- **requirements**:
>An Umbrella Investigate entitlement and an API key with investigate.investigate:read access.

-----

#### [ClaamAV](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/clamav.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `clamav`

Submit file to ClamAV
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/clamav.py)]

- **features**:
>

- **config**:
>connection

-----

#### [Cluster25 Expand](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cluster25_expand.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `cluster25_expand`

<img src=logos/cluster25.png height=60>

Module to query Cluster25 CTI.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cluster25_expand.py)]

- **features**:
>This module takes a MISP attribute value as input to query the Cluster25CTI API. The result is then mapped into compatible MISP Objects and relative attributes.
>

- **config**:
> - api_id
> - apikey
> - base_url

- **input**:
>An Indicator value of type included in the following list:
>- domain
>- email-src
>- email-dst
>- filename
>- md5
>- sha1
>- sha256
>- ip-src
>- ip-dst
>- url
>- vulnerability
>- btc
>- xmr
> ja3-fingerprint-md5

- **output**:
>A series of c25 MISP Objects with colletion of attributes mapped from Cluster25 CTI query result.

- **references**:
>

- **requirements**:
>A Cluster25 API access (API id & key)

-----

#### [Content fingerprint](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/content_fingerprint.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `content_fingerprint`

Fingerprint text, images and video, and compare supplied content with a reference item.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/content_fingerprint.py)] · [Guide](expansion/content_fingerprint.md)

- **features**:
>Offline SHA-256, Unicode-normalised text hashes, word-shingle SimHash and perceptual image/video frame hashes. Records algorithm versions, parameters, decoder version and sample timestamps. An optional reference returns distances, shared text shingles or aligned video frames. All derived attributes use to_ids=false. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/content_fingerprint.md.

- **config**:
> - content_type
> - reference
> - sample_interval
> - max_frames
> - timeout

- **input**:
>A text attribute or base64 image/video/text attachment; optional reference attribute.

- **output**:
>content-fingerprint objects and an optional annotation object containing pairwise similarity evidence.

- **references**:
> - https://ffmpeg.org/ffmpeg.html
> - https://doi.org/10.1145/509907.509965

- **requirements**:
> - pymisp
> - FFmpeg and ffprobe >= 5 on PATH for image/video input
> - Bundled content-fingerprint object template

-----

#### [Markdown to PDF converter](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/convert_markdown_to_pdf.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `convert_markdown_to_pdf`

Render the markdown (under GFM) into PDF. Requires pandoc (https://pandoc.org/), wkhtmltopdf (https://wkhtmltopdf.org/) and mermaid dependencies.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/convert_markdown_to_pdf.py)]

- **features**:
>

- **references**:
>
1. Install pandoc for your distribution
2. Install wkhtmltopdf
    - Ensure You have install the version with patched qt
    - Ensure it supports margin options
    - You can check the above by inspecting the extended help `wkhtmltopdf --extended-help`
3. Install mermaid
    - `npm install --global @mermaid-js/mermaid-cli`
4. Install the pandoc-mermaid-filter from https://github.com/DavidCruciani/pandoc-mermaid-filter
    - Easiest is to install the following:
    ```bash
        pip3 install git+https://github.com/DavidCruciani/pandoc-mermaid-filter
    ```


- **requirements**:
>pandoc

-----

#### [Cortex XDR IOC Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cortex_xdr_ioc_lookup.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Endpoint security](mkdocs/topics.md#endpoint-security), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `cortex_xdr_ioc_lookup`

Look up exact hash, domain and IP IOC rules in a Cortex XDR tenant.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cortex_xdr_ioc_lookup.py)] · [Guide](expansion/cortex_xdr_ioc_lookup.md)

- **features**:
>Queries indicators/get with indicator and type filters. Supports Standard and Advanced API keys, IDNA2008 domain normalization and bounded results. Returns a referenced annotation without modifying Cortex XDR. IOC rule presence is not evidence of an endpoint detection. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/cortex_xdr_ioc_lookup.md.

- **config**:
> - url
> - api_key
> - api_key_id
> - auth_type
> - limit
> - timeout

- **data-source**:
>external

- **input**:
>md5, sha256, domain, hostname, ip-src or ip-dst attribute with UUID.

- **output**:
>Original attribute and a non-IDS annotation of matching IOC rules and completeness.

- **references**:
> - https://cortex-docs.paloaltonetworks.com/xdr-api/make-your-first-api-call
> - https://cortex-docs.paloaltonetworks.com/xdr-api/cortex-platform/iocs

- **requirements**:
>A Cortex XDR API key with Rules Edit permission, as required by the IOC lookup endpoint.

-----

#### [Cortex XSOAR Indicator Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cortex_xsoar_indicator_lookup.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `cortex_xsoar_indicator_lookup`

Look up a MISP observable in Cortex XSOAR 8's indicator store with reputation and expiration metadata.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cortex_xsoar_indicator_lookup.py)] · [Guide](expansion/cortex_xsoar_indicator_lookup.md)

- **features**:
>Uses /xsoar/public/v1/indicators/search with escaped value/type queries and local identity checks, including merged File hash fields and legacy hash indicator types. Supports Standard/Advanced API keys, bounded results, multi-account error checks and a referenced non-IDS annotation. This searches XSOAR indicators rather than XDR IOC rules. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/cortex_xsoar_indicator_lookup.md.

- **config**:
> - url
> - api_key
> - api_key_id
> - auth_type
> - limit
> - timeout

- **data-source**:
>external

- **input**:
>Hash, domain/hostname, IP, URL, email or CVE attribute with a UUID.

- **output**:
>Original attribute and referenced non-IDS annotation with verified indicators and completeness.

- **references**:
> - https://cortex-docs.paloaltonetworks.com/cortex-xsoar-8-saas/troubleshoot-and-reference/reference/cortex-xsoar-api
> - https://cortex-docs.paloaltonetworks.com/xsoar-8-api/make-your-first-api-call
> - https://cortex-docs.paloaltonetworks.com/xsoar-8-api/cortex-xsoar-8.x-apis/indicators

- **requirements**:
>Cortex XSOAR 8 API credentials with permission to search indicators.

-----

#### [Country Code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/countrycode.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `countrycode`

Module to expand country codes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/countrycode.py)]

- **features**:
>The module takes a domain or a hostname as input, and returns the country it belongs to.
>
>For non country domains, a list of the most common possible extensions is used.

- **input**:
>Hostname or domain attribute.

- **output**:
>Text with the country code the input belongs to.

-----

#### [CPE Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cpe.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `cpe`

<img src=logos/cve.png height=60>

An expansion module to query the CVE search API with a cpe code to get its related vulnerabilities.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cpe.py)]

- **features**:
>The module takes a cpe attribute as input and queries the CVE search API to get its related vulnerabilities.
>The list of vulnerabilities is then parsed and returned as vulnerability objects.
>
>Users can use their own CVE search API url by defining a value to the custom_API_URL parameter. If no custom API url is given, the default vulnerability.circl.lu api url is used.
>
>In order to limit the amount of data returned by CVE serach, users can also the limit parameter. With the limit set, the API returns only the requested number of vulnerabilities, sorted from the highest cvss score to the lowest one.

- **config**:
> - custom_API_URL
> - limit

- **input**:
>CPE attribute.

- **output**:
>The vulnerabilities related to the CPE.

- **references**:
>https://vulnerability.circl.lu/api/

-----

#### [Criminal IP Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/criminal_ip.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `criminal_ip`

Retrieve IPv4 risk and infrastructure reports, existing domain scan listings, or a completed domain scan by numeric text ID. Provider JSON retains risk scores, flags and available vulnerability data. submit_unknown defaults to false; true submits a domain only when its report listing is empty. Submission returns a scan receipt without polling. Use its scan_id as text input to retrieve the full report.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/criminal_ip.py)] · [Guide](expansion/criminal_ip.md)

- **features**:
>Retrieve IPv4 risk and infrastructure reports, existing domain scan listings, or a completed domain scan by numeric text ID. Provider JSON retains risk scores, flags and available vulnerability data. submit_unknown defaults to false; true submits a domain only when its report listing is empty. Submission returns a scan receipt without polling. Use its scan_id as text input to retrieve the full report.

- **config**:
> - api_key
> - submit_unknown
> - max_results

- **data-source**:
>external

- **input**:
>ip-src, ip-dst, domain, hostname, text

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://www.criminalip.io/developer/api

- **requirements**:
> - requests
> - pymisp

-----

#### [CrowdSec CTI](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdsec.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `crowdsec`

<img src=logos/crowdsec.png height=60>

Module to access CrowdSec CTI API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdsec.py)]

- **features**:
>Look up IPv4 and IPv6 addresses using the CrowdSec CTI API. Results include background noise score, classifications, false-positive categories, reputation, behaviors, MITRE ATT&CK techniques, CVEs and scores over time when available. Each tag category can be enabled or disabled in the module configuration.

- **config**:
> - api_key
> - add_reputation_tag
> - add_behavior_tag
> - add_classification_tag
> - add_mitre_technique_tag
> - add_cve_tag

- **input**:
>An IP address.

- **output**:
>IP Lookup information from CrowdSec CTI API

- **references**:
> - https://www.crowdsec.net/
> - https://docs.crowdsec.net/docs/cti_api/getting_started
> - https://app.crowdsec.net/

- **requirements**:
>A CrowdSec CTI API key. Get yours by following https://docs.crowdsec.net/docs/cti_api/getting_started/#getting-an-api-key

-----

#### [CrowdStrike Falcon Actors](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_actor.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `crowdstrike_actor`

<img src=logos/crowdstrike.png height=60>

Search Falcon Intelligence for threat actor profiles.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_actor.py)] · [Guide](expansion/crowdstrike_actor.md)

- **features**:
>Set api_id to the OAuth2 client ID and apikey to its secret. Returns up to ten full-text matches with aliases, objectives and first and last activity dates when available.

- **config**:
> - api_id
> - apikey

- **input**:
>A threat-actor or text attribute.

- **output**:
>An intrusion-set object for each matching actor.

- **references**:
>https://developer.crowdstrike.com/api-reference/collections/intel/#queryintelactorentities

- **requirements**:
> - crowdstrike-falconpy
> - Actors (Falcon Intelligence) Read

-----

#### [CrowdStrike Falcon Alert](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_alert.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `crowdstrike_alert`

<img src=logos/crowdstrike.png height=60>

Retrieve a Falcon alert, detection details and device by composite ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_alert.py)] · [Guide](expansion/crowdstrike_alert.md)

- **features**:
>Set api_id to the OAuth2 client ID and apikey to its secret. Retrieves one alert without changing its state. Review command lines and internal device details before sharing.

- **config**:
> - api_id
> - apikey

- **input**:
>A text attribute containing one Falcon alert composite ID.

- **output**:
>An edr-report with optional crowdstrike-report and device objects.

- **references**:
>https://developer.crowdstrike.com/api-reference/collections/alerts/#postentitiesalertsv2

- **requirements**:
> - crowdstrike-falconpy
> - Alerts Read

-----

#### [CrowdStrike Falcon](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_falcon.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `crowdstrike_falcon`

<img src=logos/crowdstrike.png height=60>

Query CrowdStrike Falcon Intelligence indicators on demand.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_falcon.py)] · [Guide](expansion/crowdstrike_falcon.md)

- **features**:
>Run enrichment or hover on a supported attribute to query Falcon Intelligence and return related indicators and threat metadata. Set api_id to the OAuth2 client ID and apikey to the client secret. Publishing a MISP event does not run this lookup or create CrowdStrike sightings. See the [setup and verification guide](https://github.com/MISP/misp-modules/blob/main/documentation/expansion/crowdstrike_falcon.md).

- **config**:
> - api_id
> - apikey

- **input**:
>A MISP attribute included in the following list:
>- domain
>- email-attachment
>- email-dst
>- email-reply-to
>- email-src
>- email-subject
>- filename
>- hostname
>- ip-src
>- ip-dst
>- md5
>- mutex
>- regkey
>- sha1
>- sha256
>- uri
>- url
>- user-agent
>- whois-registrant-email
>- x509-fingerprint-md5

- **output**:
>MISP attributes mapped after the CrowdStrike API has been queried, included in the following list:
>- hostname
>- email-src
>- email-subject
>- filename
>- md5
>- sha1
>- sha256
>- ip-dst
>- ip-dst
>- mutex
>- regkey
>- url
>- user-agent
>- x509-fingerprint-md5

- **references**:
>https://www.falconpy.io/Service-Collections/Intel.html

- **requirements**:
>A Falcon OAuth2 API client with the Intel: Read scope and access to Falcon Intelligence

-----

#### [CrowdStrike Falcon Malware Families](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_malware.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `crowdstrike_malware`

<img src=logos/crowdstrike.png height=60>

Search Falcon Intelligence for malware family profiles.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_malware.py)] · [Guide](expansion/crowdstrike_malware.md)

- **features**:
>Set api_id to the OAuth2 client ID and apikey to its secret. Returns up to ten full-text matches with community aliases, descriptions and capabilities.

- **config**:
> - api_id
> - apikey

- **input**:
>A malware-type or text attribute.

- **output**:
>A malware object with is_family set for each match.

- **references**:
>https://developer.crowdstrike.com/api-reference/collections/intel/#querymalwareentities

- **requirements**:
> - crowdstrike-falconpy
> - Malware Families (Falcon Intelligence) Read

-----

#### [CrowdStrike Falcon Intelligence Reports](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_report.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `crowdstrike_report`

<img src=logos/crowdstrike.png height=60>

Search Falcon Intelligence reports and link the actors and malware families they mention.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_report.py)] · [Guide](expansion/crowdstrike_report.md)

- **features**:
>Set api_id to the OAuth2 client ID and apikey to its secret. Returns up to ten matching reports with summaries and links. No PDFs or attachments are downloaded.

- **config**:
> - api_id
> - apikey

- **input**:
>A text, threat-actor, malware-type or campaign-name attribute.

- **output**:
>Report objects with references to intrusion-set and malware objects.

- **references**:
>https://developer.crowdstrike.com/api-reference/collections/intel/#queryintelreportentities

- **requirements**:
> - crowdstrike-falconpy
> - Reports (Falcon Intelligence) Read

-----

#### [Cuckoo Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cuckoo_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `cuckoo_submit`

<img src=logos/cuckoo.png height=60>

Submit files and URLs to Cuckoo Sandbox
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cuckoo_submit.py)]

- **features**:
>The module takes a malware-sample, attachment, url or domain and submits it to Cuckoo Sandbox.
> The returned task id can be used to retrieve results when the analysis completed.

- **config**:
> - api_url
> - api_key

- **input**:
>A malware-sample or attachment for files. A url or domain for URLs.

- **output**:
>A text field containing 'Cuckoo task id: <id>'

- **references**:
> - https://cuckoosandbox.org/
> - https://cuckoo.sh/docs/

- **requirements**:
>Access to a Cuckoo Sandbox API and an API key if the API requires it. (api_url and api_key)

-----

#### [CVE Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cve.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `cve`

<img src=logos/vulnerability_lookup.png height=60>

An expansion hover module to expand information about CVE id.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cve.py)]

- **features**:
>The module takes a vulnerability attribute as input and queries Vulnerability Lookup to get additional information based on the Vulnerability ID.

- **input**:
>Vulnerability attribute.

- **output**:
>Additional information on the vulnerability, gathered from the Vulnerability Lookup API.

- **references**:
> - https://cve.circl.lu/
> - https://cve.mitre.org/

-----

#### [CVE Advanced Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cve_advanced.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `cve_advanced`

<img src=logos/cve.png height=60>

An expansion module to query the CIRCL CVE search API for more information about a vulnerability (CVE).
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cve_advanced.py)]

- **features**:
>The module takes a vulnerability attribute as input and queries the CIRCL CVE search API to gather additional information.
>
>The result of the query is then parsed to return additional information about the vulnerability, like its cvss score or some references, as well as the potential related weaknesses and attack patterns.
>
>The vulnerability additional data is returned in a vulnerability MISP object, and the related additional information are put into weakness and attack-pattern MISP objects.

- **config**:
>custom_API

- **input**:
>Vulnerability attribute.

- **output**:
>Additional information about the vulnerability, such as its cvss score, some references, or the related weaknesses and attack patterns.

- **references**:
> - https://vulnerability.circl.lu
> - https://cve/mitre.org/

-----

#### [CyberChef Decode](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cyberchef_decode.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `cyberchef_decode`

Decode Base64, hexadecimal or decimal character codes locally.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cyberchef_decode.py)] · [Guide](expansion/cyberchef_decode.md)

- **features**:
>Provides the three CyberChef decoding operations represented in Cortex. Set encoding to base64, hex or charcode. Output is linked to the source as an annotation. UTF-8 data with control characters and other binary output are retained as an attachment. Existing source observation bounds are preserved.

- **config**:
>encoding

- **input**:
>A text attribute encoded as Base64, hexadecimal or decimal characters.

- **output**:
>A linked annotation with decoded text or a binary attachment.

- **references**:
>https://gchq.github.io/CyberChef/

- **requirements**:
>pymisp

-----

#### [Cytomic Orion Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cytomic_orion.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `cytomic_orion`

<img src=logos/cytomic_orion.png height=60>

An expansion module to enrich attributes in MISP by quering the Cytomic Orion API
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cytomic_orion.py)]

- **features**:
>This module takes an MD5 hash and searches for occurrences of this hash in the Cytomic Orion database. Returns observed files and machines.

- **config**:
> - api_url
> - token_url
> - clientid
> - clientsecret
> - clientsecret
> - username
> - password
> - upload_timeframe
> - upload_tag
> - delete_tag
> - upload_ttlDays
> - upload_threat_level_id
> - limit_upload_events
> - limit_upload_attributes

- **input**:
>MD5, hash of the sample / malware to search for.

- **output**:
>MISP objects with sightings of the hash in Cytomic Orion. Includes files and machines.

- **references**:
> - https://www.vanimpe.eu/2020/03/10/integrating-misp-and-cytomic-orion/
> - https://www.cytomicmodel.com/solutions/

- **requirements**:
>Access (license) to Cytomic Orion

-----

#### [DarkEye](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/darkeye.py)

**Topics** [Data breaches and exposure](mkdocs/topics.md#data-breaches-and-exposure) · **Module** `darkeye`

Look up domain exposure metadata in HaveIBeenRansom and Breach House.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/darkeye.py)] · [Guide](expansion/darkeye.md)

- **features**:
>Returns one DarkEye JSON report as a non-IDS text attribute. Only listing metadata is retained.

- **config**:
> - haveibeenransom_api_key
> - breachhouse_api_key
> - max_pages
> - max_records
> - limit
> - timeout

- **data-source**:
>external

- **input**:
>A domain or hostname attribute.

- **output**:
>One text attribute with product-labelled records, errors and truncation status.

- **references**:
> - https://darkeye.io/
> - https://haveibeenransom.com/howapi
> - https://breach.house/docs

- **requirements**:
>An API key for HaveIBeenRansom, Breach House, or both.

-----

#### [DBL Spamhaus Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dbl_spamhaus.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `dbl_spamhaus`

<img src=logos/spamhaus.jpg height=60>

Checks Spamhaus DBL for a domain name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dbl_spamhaus.py)]

- **features**:
>This modules takes a domain or a hostname in input and queries the Domain Block List provided by Spamhaus to determine what kind of domain it is.
>
>DBL then returns a response code corresponding to a certain classification of the domain we display. If the queried domain is not in the list, it is also mentionned.
>
>Please note that composite MISP attributes containing domain or hostname are supported as well.

- **input**:
>Domain or hostname attribute.

- **output**:
>A reputation object holding the classification Spamhaus DBL gives the input.

- **references**:
>https://www.spamhaus.org/faq/section/Spamhaus%20DBL

- **requirements**:
>dnspython3: DNS python3 library

-----

#### [DECTRAX DentiGrid Threat Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dectrax.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `dectrax`

Enrich IP observables against DECTRAX DentiGrid honeypot telemetry, decoy interactions, and EDL interdiction status.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dectrax.py)]

- **features**:
>Enriches IP observables by checking against DECTRAX DentiGrid deception decoys (SSH, HTTP, Redis, RDP, Active Directory LDAP, Modbus, DNP3 SCADA). Returns high-confidence MISP attributes, decoy breach objects, MITRE ATT&CK technique tags, and firewall interdiction status.

- **config**:
> - api_url
> - api_key
> - add_threat_level_tag
> - add_decoy_tag
> - add_mitre_tag
> - add_interdiction_tag
> - timeout

- **input**:
>An IP address observable (ip-src, ip-dst, or ip).

- **output**:
>Enriched MISP attributes, objects, and tags indicating honeypot engagement and interdiction.

- **references**:
> - https://dectrax.com
> - https://www.dectrax.com/docs
> - https://attack.mitre.org

- **requirements**:
>DECTRAX API endpoint and optional API authorization token.

-----

#### [DNS Resolver](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `dns`

Simple DNS expansion service to resolve IP address from MISP attributes
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dns.py)]

- **features**:
>The module takes a domain of hostname attribute as input, and tries to resolve it. If no error is encountered, the A and AAAA records resolving the domain are returned as a dns-record object, otherwise the origin of the error is displayed.
>
>The address of the DNS resolver to use is also configurable, but if no configuration is set, we use the Google public DNS address (8.8.8.8).
>
>Please note that composite MISP attributes containing domain or hostname are supported as well.

- **config**:
>nameserver

- **data-source**:
>external

- **input**:
>Domain or hostname attribute.

- **output**:
>A dns-record object holding the A and AAAA records the input resolves to.

- **requirements**:
>dnspython3: DNS python3 library

-----

#### [DNS Record Enumeration](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dns_query.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `dns_query`

Enumerate DNS record types and extract domain, IP, email and URL pivots.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dns_query.py)] · [Guide](expansion/dns_query.json)

- **features**:
>Query each dnspython-known DNS data type explicitly, including SOA, TXT, MX, NS, SRV, CAA and DNSSEC. Return complete dns-resource-record objects with owner, type, class, TTL, RDATA and typed pivots. Accept DNS names, URLs, email addresses and IPs (reverse DNS). Query common mail-policy TXT names and optionally resolve discovered names to A/AAAA. Eight workers share a total time budget; failures retain successful results. Google Public DNS over HTTPS is available as an opt-in resolver. See documentation/expansion/dns_query.json.

- **config**:
>{'resolver': 'system (default) or google_doh (Google Public DNS over HTTPS).', 'nameserver': 'Recursive DNS server IP address (IPv4 or IPv6). Leave empty to use the system resolver.', 'record_types': 'Record types to query: all (default), or up to 128 comma-separated types, e.g. A,AAAA,SOA,TXT. Reserved, meta, transfer and authentication types are excluded. Address follow-ups and mail-policy TXT queries are controlled separately.', 'query_timeout': 'Per-query lifetime in seconds, including retries: 0.1 to 10 (default: 2), capped by the remaining total DNS time budget.', 'max_time': 'Total DNS time budget in seconds for initial queries and address follow-ups: 1 to 120 (default: 30). Result serialization adds processing time.', 'max_pivots': 'Maximum discovered domain names to resolve in one A/AAAA follow-up stage: 0 to 64 (default: 16). Set 0 to disable address follow-ups.', 'mail_policy': 'Query _dmarc, _mta-sts and _smtp._tls TXT names for non-IP input: true/false or 1/0 (default: true). Uses the exact input domain, without guessing an organizational domain.'}

- **input**:
>A supported MISP attribute containing type, value and UUID.

- **output**:
>Linked dns-resource-record objects; newly generated attributes have to_ids=false.

- **references**:
> - https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml
> - https://developers.google.com/speed/public-dns/docs/doh

- **requirements**:
> - dnspython
> - requests
> - PyMISP

-----

#### [DNSDumpster Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dnsdumpster.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `dnsdumpster`

Retrieve recorded domain and DNS relationships through the DNSDumpster API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dnsdumpster.py)] · [Guide](expansion/dnsdumpster.md)

- **features**:
>Look up existing DNSDumpster domain records through the authenticated domain API. Page defaults to 1. max_results defaults to 50 and limits the returned objects (1-200). Results preserve DNS record types, host and IP relationships, and reported ASN and country context.

- **config**:
> - apikey
> - page
> - max_results

- **input**:
>A domain or hostname attribute.

- **output**:
>Linked domain-ip, dns-record and annotation objects.

- **references**:
>https://dnsdumpster.com/developer/

- **requirements**:
> - requests
> - pymisp
> - DNSDumpster API key

-----

#### [DNSlytics Domain Search](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dnslytics.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `dnslytics`

Run an explicit DNSlytics domain dataset query supplied as a text attribute. One request retrieves page 1; at most max_results domains are imported. Domain metadata preserves active or dropped status when supplied. The premium endpoint consumes credits; a local cap does not reduce the provider charge. This initial module does not perform additional DNS or IP2ASN requests.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dnslytics.py)] · [Guide](expansion/dnslytics.md)

- **features**:
>Run an explicit DNSlytics domain dataset query supplied as a text attribute. One request retrieves page 1; at most max_results domains are imported. Domain metadata preserves active or dropped status when supplied. The premium endpoint consumes credits; a local cap does not reduce the provider charge. This initial module does not perform additional DNS or IP2ASN requests.

- **config**:
> - api_key
> - max_results

- **data-source**:
>external

- **input**:
>text

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://dnslytics.com/api

- **requirements**:
> - requests
> - pymisp

-----

#### [DNSTwist Domain Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dnstwist.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `dnstwist`

Generate domain permutations locally with optional DNS resolution. Install dnstwist in the module server Python environment. resolve defaults to false and performs no DNS checks. Set resolve=true to return DNS-resolving candidates with available A, AAAA, NS and MX observations. timeout defaults to 30 seconds (1–120); threads defaults to 4 (1–16). An isolated subprocess prevents changes to the module server argument list and bounds runtime. Generated candidates and resolving domains are investigation leads, not maliciousness assertions. Each result preserves its mutation algorithm.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dnstwist.py)] · [Guide](expansion/dnstwist.md)

- **features**:
>Generate domain permutations locally with optional DNS resolution. Install dnstwist in the module server Python environment. resolve defaults to false and performs no DNS checks. Set resolve=true to return DNS-resolving candidates with available A, AAAA, NS and MX observations. timeout defaults to 30 seconds (1–120); threads defaults to 4 (1–16). An isolated subprocess prevents changes to the module server argument list and bounds runtime. Generated candidates and resolving domains are investigation leads, not maliciousness assertions. Each result preserves its mutation algorithm.

- **config**:
> - resolve
> - timeout
> - threads
> - max_results

- **data-source**:
>external

- **input**:
>domain, hostname

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://github.com/elceef/dnstwist

- **requirements**:
> - requests
> - pymisp
> - dnstwist

-----

#### [DOCX Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/docx_enrich.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `docx_enrich`

<img src=logos/docx.png height=60>

Module to extract freetext from a .docx document.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/docx_enrich.py)]

- **features**:
>The module reads the text contained in a .docx document. The result is passed to the freetext import parser so IoCs can be extracted out of it.

- **input**:
>Attachment attribute containing a .docx document.

- **output**:
>Text and freetext parsed from the document.

- **requirements**:
>docx python library

-----

#### [DomainTools Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `domaintools`

<img src=logos/domaintools.png height=60>

Legacy DomainTools WHOIS, reputation and reverse lookup expansion module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools.py)] · [Guide](expansion/domaintools.md)

- **features**:
>Use domaintools_iris_enrich, domaintools_iris_investigate or domaintools_iris_pivot for Iris services. See https://misp.github.io/misp-modules/domaintools/ for API coverage and the provider-supported MISP integration.
>
>This module takes a MISP attribute as input to query the Domaintools API. The API returns then the result of the query with some types we map into compatible types we add as MISP attributes.
>
>Please note that composite attributes composed by at least one of the input types mentionned below (domains, IPs, hostnames) are also supported.

- **config**:
> - username
> - api_key

- **input**:
>A MISP attribute included in the following list:
>- domain
>- hostname
>- email-src
>- email-dst
>- target-email
>- whois-registrant-email
>- whois-registrant-name
>- whois-registrant-phone
>- ip-src
>- ip-dst

- **output**:
>MISP attributes mapped after the Domaintools API has been queried, included in the following list:
>- whois-registrant-email
>- whois-registrant-phone
>- whois-registrant-name
>- whois-registrar
>- whois-creation-date
>- text
>- domain

- **references**:
>https://www.domaintools.com/

- **requirements**:
> - Domaintools python library
> - A Domaintools API access (username & apikey)

-----

#### [DomainTools History](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_history.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `domaintools_history`

Retrieve historical WHOIS records or hosting observations from DomainTools.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_history.py)] · [Guide](expansion/domaintools_history.md)

- **features**:
>Returns dated WHOIS snapshots or dated IP and nameserver changes for a domain.

- **config**:
> - api_key
> - username
> - mode
> - max_results

- **input**:
>A domain name or hostname.

- **output**:
>WHOIS snapshots, domain/IP observations and annotations linked to the source attribute.

- **references**:
> - https://docs.domaintools.com/api/lookups/whois-history/
> - https://docs.domaintools.com/api/lookups/hosting-history/

- **requirements**:
> - requests
> - pymisp
> - publicsuffixlist
> - DomainTools Enterprise API key

-----

#### [DomainTools Iris Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_iris_enrich.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `domaintools_iris_enrich`

<img src=logos/domaintools.png height=60>

Retrieve DomainTools Iris Enrich results using the provider reference field and query conventions.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_iris_enrich.py)] · [Guide](mkdocs/domaintools.md)

- **features**:
>See https://misp.github.io/misp-modules/domaintools/ for services, account requirements, limits and result mapping.

- **config**:
> - username
> - api_key
> - results_limit

- **data-source**:
>external

- **input**:
>domain

- **output**:
>Referenced domain, WHOIS, DNS, certificate and annotation objects; new attributes use to_ids=false.

- **references**:
>https://github.com/DomainTools/domaintools_misp

- **requirements**:
> - requests
> - PyMISP

-----

#### [DomainTools Iris Investigate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_iris_investigate.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `domaintools_iris_investigate`

<img src=logos/domaintools.png height=60>

Retrieve DomainTools Iris Investigate results using the provider reference field and query conventions.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_iris_investigate.py)] · [Guide](mkdocs/domaintools.md)

- **features**:
>See https://misp.github.io/misp-modules/domaintools/ for services, account requirements, limits and result mapping.

- **config**:
> - username
> - api_key
> - results_limit

- **data-source**:
>external

- **input**:
>domain

- **output**:
>Referenced domain, WHOIS, DNS, certificate and annotation objects; new attributes use to_ids=false.

- **references**:
>https://github.com/DomainTools/domaintools_misp

- **requirements**:
> - requests
> - PyMISP

-----

#### [DomainTools Iris Pivot](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_iris_pivot.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `domaintools_iris_pivot`

<img src=logos/domaintools.png height=60>

Retrieve DomainTools Iris Pivot results using the provider reference field and query conventions.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_iris_pivot.py)] · [Guide](mkdocs/domaintools.md)

- **features**:
>See https://misp.github.io/misp-modules/domaintools/ for services, account requirements, limits and result mapping.

- **config**:
> - username
> - api_key
> - results_limit
> - guided_pivot_threshold

- **data-source**:
>external

- **input**:
>domain, hostname, ip-src, ip-dst, whois-registrant-email, email-src, email-dst, whois-registrar, whois-registrant-name, x509-fingerprint-sha1

- **output**:
>Referenced domain, WHOIS, DNS, certificate and annotation objects; new attributes use to_ids=false.

- **references**:
>https://github.com/DomainTools/domaintools_misp

- **requirements**:
> - requests
> - PyMISP

-----

#### [DomainTools Reverse Lookups](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_reverse.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `domaintools_reverse`

Retrieve reverse IP, nameserver or IP WHOIS context from DomainTools.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_reverse.py)] · [Guide](expansion/domaintools_reverse.md)

- **features**:
>Supports Reverse IP and Host Domains, Reverse Name Server, cached IP WHOIS and Reverse WHOIS quote. Returns structured objects and preserves archived IP WHOIS record dates.

- **config**:
> - api_key
> - username
> - mode
> - scope
> - max_results

- **input**:
>A domain, hostname, IP address or WHOIS registrant attribute.

- **output**:
>Linked domain-ip, whois and annotation objects.

- **references**:
>https://docs.domaintools.com/api/lookups/

- **requirements**:
> - pymisp
> - requests
> - DomainTools Enterprise API key

-----

#### [DomainTools Reverse WHOIS Report](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_reverse_whois_report.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `domaintools_reverse_whois_report`

Retrieve the DomainTools report for an explicitly selected WHOIS registrant term.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools_reverse_whois_report.py)] · [Guide](expansion/domaintools_reverse_whois_report.md)

- **features**:
>Requests a current or historic Reverse WHOIS report using DomainTools purchase mode. Enable purchases on the module server and in the module configuration.

- **config**:
> - api_key
> - username
> - scope
> - purchase
> - max_results

- **input**:
>One WHOIS registrant name, email or telephone attribute.

- **output**:
>Linked domain-ip objects and a report annotation with available provider counts.

- **references**:
>https://docs.domaintools.com/api/lookups/reverse-whois/

- **requirements**:
> - pymisp
> - requests
> - DomainTools account entitled to Reverse WHOIS reports

-----

#### [Dralvia URL Analysis](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dralvia.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `dralvia`

Have Dralvia visit a URL, domain or hostname and return where it leads, with the phishing verdict and its reasons as an analyst note.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dralvia.py)]

- **features**:
>The complete value of the attribute, including the path and query of a URL, is sent to Dralvia over HTTPS. Nothing else from the event is sent. Dralvia may open the address, which the site can notice, so do not query addresses that must stay confidential. The request carries the fixed label `misp-url-expansion`, which shows in the scan history of the workspace the key belongs to.
>
>The assessed address comes back as a url object, and a final address on another URL as a second url object linked with `redirects-to`. The verdict (Safe, Caution or Avoid), the reasons and the limits of the scan are in an analyst note on the first object, limited to your own organisation. A one-line summary is also in the text attribute of that object. When Dralvia reaches no verdict, the note says so and gives the reason; it is never shown as a low score.
>
>No returned attribute is flagged for detection. A request normally uses one of the monthly scans of the workspace. The module never repeats a request on its own.

- **config**:
>{'api_key': 'Dralvia workspace API key with the scan permission. Required. Create it at https://app.dralvia.tech under API keys.'}

- **data-source**:
>external

- **input**:
>A URL, domain or hostname attribute.

- **output**:
>One or two url objects and an analyst note.

- **references**:
> - https://dralvia.tech
> - https://dralvia.tech/docs/api/web2-scanner

- **requirements**:
>A Dralvia API key with the `scan` permission

-----

#### [DShield SANS ISC](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dshield.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `dshield`

Look up IP reports, target counts, network ownership and threat-feed observations in DShield / SANS ISC.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dshield.py)] · [Guide](expansion/dshield.md)

- **features**:
>Queries the public ISC IP API without an API key. Set `user_agent` to identify your deployment and include a contact address, as requested by ISC. IPv4 and IPv6 are accepted; private and reserved addresses are rejected. Returns reported packet and unique target counts, first/last seen dates and per-feed observations as a referenced annotation, plus an ASN object and an abuse-contact email when available. Zero reports do not establish that an address is benign. HTTP 429 is returned as an error without automatic retries; wait at least five minutes and respect Retry-After before another lookup. All enrichment has to_ids disabled.

- **config**:
>user_agent

- **input**:
>ip-src, ip-dst MISP attribute.

- **output**:
>A referenced annotation and ASN object, and an abuse-contact email attribute.

- **references**:
>https://www.dshield.org/api/#ip

- **requirements**:
>requests

-----

#### [DuckDuckGo Instant Answer](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/duckduckgo_instant.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `duckduckgo_instant`

Retrieve a short public reference for a threat, campaign or organization name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/duckduckgo_instant.py)] · [Guide](expansion/duckduckgo_instant.md)

- **features**:
>Requests the Instant Answer JSON abstract for a single name. Unlike duckduckgo_search, this uses no search library and returns no web result list. Only use public names. Results may describe namesakes. Empty answers return an annotation.

- **input**:
>malware-type, threat-actor, campaign-name, target-org

- **output**:
>Returns a linked annotation with an abstract and source URL when available.

- **references**:
>https://duckduckgo.com/api

- **requirements**:
> - requests
> - pymisp

-----

#### [DuckDuckGo Search](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/duckduckgo_search.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `duckduckgo_search`

Search DuckDuckGo for web references to an attribute without an API key.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/duckduckgo_search.py)] · [Guide](expansion/duckduckgo_search.json)

- **features**:
>Searches the attribute value using the ddgs DuckDuckGo backend, without automatic provider fallback. Returns annotation objects containing result links, titles and snippets, related to the input attribute. max_results defaults to 5 (1-25); timeout defaults to 10 seconds (1-60) per search request. Blank settings use defaults. Searches use the library's us-en region and moderate safe search. This unofficial search integration can be rate-limited or broken by upstream changes. The attribute value is sent to DuckDuckGo; result pages are not downloaded. Search results are references for review, not maliciousness verdicts.

- **config**:
> - max_results
> - timeout

- **input**:
>A URL, domain, hostname or text attribute.

- **output**:
>Related annotation objects with search result links, titles and snippets; to_ids is false.

- **references**:
> - https://github.com/deedy5/ddgs
> - https://github.com/MISP/misp-modules/issues/601

- **requirements**:
> - ddgs>=9.16.1,<10
> - pymisp

-----

#### [EclecticIQ Observable Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eclecticiq.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `eclecticiq`

Look up an observable and related entities in EclecticIQ Intelligence Center.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eclecticiq.py)] · [Guide](expansion/eclecticiq.md)

- **features**:
>Queries the administrator-configured Intelligence Center instance. Confirms the type and value of matching observables, then returns annotations about their parent entities.

- **config**:
> - apikey
> - max_results

- **input**:
>A supported IP, DNS, URL, email, hash, filename or user-agent attribute.

- **output**:
>Linked observable and entity annotations with source context.

- **references**:
> - https://developers.eclecticiq.com/reference/get_observables
> - https://developers.eclecticiq.com/reference/get_entities

- **requirements**:
> - requests
> - pymisp
> - EclecticIQ API token

-----

#### [Email Authentication](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/email_authentication.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `email_authentication`

Gather published SPF, DKIM and DMARC DNS records for a hostname, domain or EML sender.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/email_authentication.py)] · [Guide](expansion/email_authentication.json)

- **features**:
>Collect SPF TXT records at the exact input name, DMARC at _dmarc, and DKIM keys at configured selectors. For an EML attachment, use its From domain or that of one unambiguous attached original message. Return one email-authentication object per record, retaining the query name, resolved owner, TTL and observation time. Uses a bundled version-2 extension of the object introduced in misp-objects PR #579. DNS records do not establish message authentication results. DKIM selector discovery is incomplete; no result does not establish that DKIM is disabled. See documentation/expansion/email_authentication.json.

- **config**:
> - nameserver
> - dkim_selectors
> - query_timeout
> - max_time

- **input**:
>A hostname, domain or EML attachment attribute with type, value and UUID.

- **output**:
>Linked email-authentication objects with published DNS records and to_ids=false.

- **references**:
> - https://github.com/MISP/misp-objects/pull/579
> - https://www.rfc-editor.org/rfc/rfc7208
> - https://www.rfc-editor.org/rfc/rfc6376
> - https://www.rfc-editor.org/rfc/rfc7489

- **requirements**:
> - dnspython
> - PyMISP

-----

#### [Email Security Check](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/email_security_check.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `email_security_check`

Check email security posture (SPF, DKIM, DMARC, MTA-STS) for a domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/email_security_check.py)]

- **features**:
>The module takes a domain or hostname attribute as input and queries DNS for email security records: SPF (TXT), DMARC (_dmarc), DKIM (common selectors), and MTA-STS (_mta-sts). Returns structured MISP attributes with a domain-ip object linking the findings to the queried domain.

- **input**:
>A domain or hostname attribute.

- **output**:
>Domain-ip MISP object with email security assessment attributes.

- **references**:
> - https://tools.ietf.org/html/rfc7208
> - https://tools.ietf.org/html/rfc7489

- **requirements**:
>dnspython

-----

#### [EQL Query Generator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eql.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `eql`

<img src=logos/eql.png height=60>

EQL query generation for a MISP attribute.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eql.py)]

- **features**:
>This module adds a new attribute to a MISP event containing an EQL query for a network or file attribute.

- **input**:
>A filename or ip attribute.

- **output**:
>Attribute containing EQL for a network or file attribute.

- **references**:
>https://eql.readthedocs.io/en/latest/

-----

#### [ESET Connect Installed Applications](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_applications.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_applications`

List applications reported by ESET for a device UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_applications.py)] · [Guide](expansion/eset_connect_applications.md)

- **features**:
>Returns one software object per reported application with its publisher and version. Coverage depends on what the device reports.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns software objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/device_management_v1_devices_deviceUuid_applications_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Blocked Executable](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_blocked_executable.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_blocked_executable`

Look up a blocked executable by UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_blocked_executable.py)] · [Guide](expansion/eset_connect_blocked_executable.md)

- **features**:
>Reads the block record, hashes and application name. It never changes a blocking scope.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns file objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/application_control_v1_blocked-executables_executableUuid_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Detection](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_detection.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_detection`

Retrieve an ESET detection by UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_detection.py)] · [Guide](expansion/eset_connect_detection.md)

- **features**:
>Links the detection report to the scanned file and URL when available.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns edr-report, file and url objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/incident_management_v2_detections_detectionUuid_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Detection Group](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_detection_group.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_detection_group`

Retrieve an ESET detection group by UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_detection_group.py)] · [Guide](expansion/eset_connect_detection_group.md)

- **features**:
>Links the detection report to the scanned file and URL when available. Includes group size, resolved count and occurrence UUIDs.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns edr-report, file and url objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/incident_management_v2_detection-groups_detectionGroupUuid_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Device](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_device.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_device`

Look up a managed device by device UUID, system hostname or primary local IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_device.py)] · [Guide](expansion/eset_connect_device.md)

- **features**:
>Uses exact hostname or local address filters and includes the operating system, public address and device status when available.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid, hostname, ip-src, ip-dst

- **output**:
>Returns device objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/device_management_v1_devices_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Executable](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_executable.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_executable`

Look up an ESET Inspect executable by UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_executable.py)] · [Guide](expansion/eset_connect_executable.md)

- **features**:
>Returns the filename, hashes, size and blocking state and links the file to its application, version and developer.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns file and software objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/application_management_v1_executables_executableUuid_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Incident](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_incident.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_incident`

Retrieve an ESET incident by UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_incident.py)] · [Guide](expansion/eset_connect_incident.md)

- **features**:
>Maps the incident name, severity, status and description and preserves ATT&CK technique IDs, affected asset IDs and indicator UUIDs in the incident context.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns incident objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Incident Indicators](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_incident_indicators.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_incident_indicators`

List indicators associated with an ESET incident by incident UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_incident_indicators.py)] · [Guide](expansion/eset_connect_incident_indicators.md)

- **features**:
>Requests the full indicator view and links event reports to file, URL, network and threat intelligence evidence.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns edr-report, file, url and ip-port objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_indicators_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Indicator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_indicator.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_indicator`

Retrieve an ESET indicator by indicator UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_indicator.py)] · [Guide](expansion/eset_connect_indicator.md)

- **features**:
>Requests the full indicator view and links event reports to file, URL, network and threat intelligence evidence.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid

- **output**:
>Returns edr-report, file, url and ip-port objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/incident_management_v3_indicators_indicatorUuid_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Connect Quarantined Object](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_quarantine.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `eset_connect_quarantine`

Look up quarantined items by object UUID or exact email Message-ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_connect_quarantine.py)] · [Guide](expansion/eset_connect_quarantine.md)

- **features**:
>Reads email metadata and file or attachment hashes. It excludes message bodies and headers and never downloads or releases content.

- **config**:
> - region
> - username
> - password
> - access_token

- **input**:
>uuid, email-message-id

- **output**:
>Returns email and file objects.

- **references**:
> - https://help.eset.com/protect_cloud/en-US/eset_connect.html
> - https://help.eset.com/eset_connect/en-US/quarantine_management_v1_quarantined-objects_objectUuid_get.html

- **requirements**:
> - requests
> - pymisp
> - ESET Connect API read access

-----

#### [ESET Threat Intelligence Report](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_report.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `eset_report`

Download an ESET ETI PDF from a supported report download link and return a report object with its PDF attachment and SHA-256. Only HTTPS report paths on eti.eset.com, www.eset.com or eset.com are accepted. The complete generated api_token is forwarded unchanged as the provider Bearer credential. Redirects are rejected to keep credentials on the selected host. max_size_mb defaults to 25 (1–100); streamed responses are capped before importing. The report content hash supports duplicate detection when reviewing enrichment results.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eset_report.py)] · [Guide](expansion/eset_report.md)

- **features**:
>Download an ESET ETI PDF from a supported report download link and return a report object with its PDF attachment and SHA-256. Only HTTPS report paths on eti.eset.com, www.eset.com or eset.com are accepted. The complete generated api_token is forwarded unchanged as the provider Bearer credential. Redirects are rejected to keep credentials on the selected host. max_size_mb defaults to 25 (1–100); streamed responses are capped before importing. The report content hash supports duplicate detection when reviewing enrichment results.

- **config**:
> - api_token
> - max_size_mb
> - max_results

- **data-source**:
>external

- **input**:
>link

- **output**:
>A report object with title, type, source links and PDF attachment, linked to the original attribute.

- **references**:
>https://help.eset.com/eti_portal/en-US/

- **requirements**:
> - requests
> - pymisp

-----

#### [Etherscan ETH Balance](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/etherscan.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance) · **Module** `etherscan`

Read the current ETH balance of a supplied Ethereum mainnet address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/etherscan.py)] · [Guide](expansion/etherscan.md)

- **features**:
>Use the address-crypto relation of a coin-address object. Verify the network before use because other chains share the address format. The snapshot contains no transaction history. The API key is in the query string and may appear in HTTP debug logs.

- **config**:
>apikey

- **input**:
>text

- **output**:
>Returns a coin-address object with the supplied address, ETH symbol and balance in ether.

- **references**:
>https://docs.etherscan.io/api-reference/endpoint/balance

- **requirements**:
> - requests
> - pymisp
> - Etherscan ETH Balance credentials

-----

#### [EUPI Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eupi.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `eupi`

<img src=logos/eupi.png height=60>

A module to query the Phishing Initiative service (https://phishing-initiative.lu).
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eupi.py)]

- **features**:
>This module takes a domain, hostname or url MISP attribute as input to query the Phishing Initiative API. The API returns then the result of the query with some information about the value queried.
>
>Please note that composite attributes containing domain or hostname are also supported.

- **config**:
> - apikey
> - url

- **input**:
>A domain, hostname or url MISP attribute.

- **output**:
>Text containing information about the input, resulting from the query on Phishing Initiative.

- **references**:
>https://phishing-initiative.eu/?lang=en

- **requirements**:
> - pyeupi: eupi python library
> - An access to the Phishing Initiative API (apikey & url)

-----

#### [URL Components Extractor](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/extract_url_components.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `extract_url_components`

Extract URL components
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/extract_url_components.py)]

- **features**:
>

-----

#### [Extuno Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/extuno.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `extuno`

<img src=logos/extuno.png height=60>

Query Extuno for the reputation of a browser extension, an IDE extension or a package, identified by its store id or its listing URL.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/extuno.py)]

- **features**:
>The module takes a store listing URL, or a `store:id` pair in a text attribute, and reports what Extuno knows about that artifact: whether it appears in the known-malicious catalog, with the threat type and the advisory it came from, and whether Extuno's own static and sandbox analysis reached a verdict on it.
>
>It covers browser extensions (Chrome, Firefox, Edge), IDE extensions (VS Code, JetBrains, Eclipse), Discord client mods and the npm, PyPI, Packagist, Maven, WordPress and Open VSX registries. Browser and IDE extensions are the reason the module exists: they are not covered by OSV or any other public advisory database, so an extension id found on a workstation cannot be checked against one.
>
>Only the identifier being looked up leaves the MISP instance. The lookup is read-only and never submits the artifact for analysis.

- **config**:
> - api_key
> - api_url

- **input**:
>A store listing URL, or a text attribute holding `store:id` (e.g. `chrome:cjpalhd...`).

- **output**:
>A reputation object holding the Extuno verdict, its risk score and the advisory it came from.

- **references**:
> - https://extuno.com
> - https://extuno.com/pip-scanner

- **requirements**:
>An Extuno API key

-----

#### [Farsight DNSDB Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/farsight_passivedns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `farsight_passivedns`

<img src=logos/farsight.png height=60>

Module to access Farsight DNSDB Passive DNS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/farsight_passivedns.py)] · [Guide](expansion/farsight_passivedns.md)

- **features**:
>This module takes a domain, hostname or IP address MISP attribute as input to query the Farsight Passive DNS API.
>  The results of rdata and rrset lookups are then returned and parsed into passive-dns objects.
>
>An API key is required to submit queries to the API.
>  It is also possible to define a custom server URL, and to set a limit of results to get.
>  This limit is set for each lookup, which means we can have an up to the limit number of passive-dns objects resulting from an rdata query about an IP address, but an up to the limit number of passive-dns objects for each lookup queries about a domain or a hostname (== twice the limit).
>  SOA contact emails are also returned as dns-soa-email attributes. For unescaped mailbox names, the Public Suffix List is used to infer the email domain; this is a heuristic. Raw SOA records are preserved.

- **config**:
> - apikey
> - server
> - limit
> - flex_queries

- **input**:
>A domain, hostname or IP address MISP attribute.

- **output**:
>Passive-dns objects, resulting from the query on the Farsight Passive DNS API.

- **references**:
> - https://www.farsightsecurity.com/
> - https://docs.dnsdb.info/dnsdb-api/

- **requirements**:
>An access to the Farsight Passive DNS API (apikey)

-----

#### [FDIC BankFind Institutions](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/fdic_institution.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance), [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `fdic_institution`

Find US bank records by registered organization name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/fdic_institution.py)] · [Guide](expansion/fdic_institution.md)

- **features**:
>Uses a quoted legal name, for example Bank of America, National Association. Multiple historical institutions can share a name. Verify the certificate before attributing a match. No API key is required.

- **input**:
>target-org, whois-registrant-org

- **output**:
>Returns a summary annotation and up to five linked ftm-Organization candidates, active banks first, with FDIC certificate IDs, addresses, activity status and BankFind links.

- **references**:
>https://banks.data.fdic.gov/docs/

- **requirements**:
> - requests
> - pymisp

-----

#### [File and Media Metadata](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/file_metadata.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `file_metadata`

Extract selected file, document and media metadata locally with ExifTool.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/file_metadata.py)] · [Guide](expansion/file_metadata.md)

- **features**:
>Preserves grouped EXIF, XMP, PDF, Office and media-container tags and raw parser values. Records the ExifTool version and SHA-256, flags embedded time and location claims for corroboration and links the results to the original attachment. Correlates selected names, identifiers and software across files. Optional embedded stream scanning. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/expansion/file_metadata.md).

- **config**:
>scan_embedded

- **data-source**:
>internal

- **input**:
>A MISP attachment with base64 data.

- **output**:
>Linked file and file-metadata objects.

- **references**:
> - https://exiftool.org/exiftool_pod.html
> - https://exiftool.org/TagNames/

- **requirements**:
> - PyMISP
> - ExifTool 13.00 or later on PATH
> - Perl Archive::Zip for Office Open XML and OpenDocument metadata

-----

#### [FireHOL Blocklist Check](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/firehol_blocklists.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `firehol_blocklists`

Check an IP address for exact membership in local FireHOL blocklist snapshots.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/firehol_blocklists.py)] · [Guide](expansion/firehol_blocklists.md)

- **features**:
>Set MISP_FIREHOL_LISTS on the module server. Each matching snapshot becomes an annotation with the matched network and available source dates. max_age_days defaults to 365; 0 includes dated snapshots of any age. Observation bounds describe membership in the dated snapshot.

- **config**:
>max_age_days

- **input**:
>One ip-src or ip-dst attribute.

- **output**:
>Linked annotations for matching FireHOL snapshots.

- **references**:
> - https://iplists.firehol.org/
> - https://github.com/firehol/blocklist-ipsets

- **requirements**:
>A directory containing FireHOL .ipset or .netset snapshots

-----

#### [FIRST EPSS Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/first_epss.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `first_epss`

Query FIRST directly for a CVE EPSS probability, percentile and score date without requiring another vulnerability service. EPSS estimates exploitation probability over the next 30 days. Values remain in the provider range 0–1. The module reuses the bundled epss-score template. An empty response does not become a zero score.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/first_epss.py)] · [Guide](expansion/first_epss.md)

- **features**:
>Query FIRST directly for a CVE EPSS probability, percentile and score date without requiring another vulnerability service. EPSS estimates exploitation probability over the next 30 days. Values remain in the provider range 0–1. The module reuses the bundled epss-score template. An empty response does not become a zero score.

- **config**:
>max_results

- **data-source**:
>external

- **input**:
>vulnerability

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://www.first.org/epss/api

- **requirements**:
> - requests
> - pymisp

-----

#### [Flowintel case lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/flowintel.py)

**Topics** [Case management](mkdocs/topics.md#case-management) · **Module** `flowintel`

Find Flowintel cases containing the queried attribute value.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/flowintel.py)] · [Guide](expansion/flowintel.md)

- **features**:
>Queries standalone and object attributes by exact value, including completed cases. Returns one link per case visible to the configured Flowintel API user. Configure url as the Flowintel application root, apikey, and optionally verify_ssl (default true) and timeout in seconds (default 30).

- **config**:
> - url
> - apikey
> - verify_ssl
> - timeout

- **input**:
>A MISP attribute value to look up in Flowintel.

- **output**:
>Links to matching Flowintel cases, with case titles in the comments.

- **references**:
> - https://github.com/flowintel/flowintel
> - https://github.com/MISP/misp-modules/blob/main/documentation/expansion/flowintel.md

- **requirements**:
> - requests
> - A Flowintel API key and the case attribute lookup API

-----

#### [Flowtriq DDoS Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/flowtriq.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network traffic](mkdocs/topics.md#network-traffic) · **Module** `flowtriq`

<img src=logos/flowtriq.png height=60>

Query Flowtriq for DDoS attack intelligence on IP addresses
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/flowtriq.py)]

- **features**:
>Queries the Flowtriq IP threat lookup API to check whether an IP has been observed as a DDoS attack source. Returns structured enrichment data including attack families, severity breakdown, peak PPS, ASN, country, risk score, and related attacker IPs.

- **config**:
> - api_key
> - api_url

- **input**:
>An IP address attribute (ip-src or ip-dst).

- **output**:
>MISP attributes and objects describing DDoS attack activity associated with the queried IP: attack types, timestamps, severity, peak traffic, related IPs, and threat intel matches.

- **references**:
>https://flowtriq.com

- **requirements**:
>Flowtriq API key and API URL

-----

#### [FortiSandbox Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/fortisandbox.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `fortisandbox`

Authenticate to a FortiSandbox appliance and retrieve an existing rating by SHA-1 or SHA-256. Set api_url to the appliance HTTPS origin, without /jsonrpc. For supplied files, calculate SHA-256 and look up the rating first. submit_samples defaults to false; true permits submission when the rating is unknown. max_size_mb defaults to 25 (1–100). A submission receipt is returned without polling. Provider ratings remain in their original vocabulary.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/fortisandbox.py)] · [Guide](expansion/fortisandbox.md)

- **features**:
>Authenticate to a FortiSandbox appliance and retrieve an existing rating by SHA-1 or SHA-256. Set api_url to the appliance HTTPS origin, without /jsonrpc. For supplied files, calculate SHA-256 and look up the rating first. submit_samples defaults to false; true permits submission when the rating is unknown. max_size_mb defaults to 25 (1–100). A submission receipt is returned without polling. Provider ratings remain in their original vocabulary.

- **config**:
> - api_url
> - username
> - password
> - submit_samples
> - max_size_mb
> - max_results

- **data-source**:
>external

- **input**:
>sha1, sha256, attachment, malware-sample

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://www.fortinet.com/products/sandbox/fortisandbox

- **requirements**:
> - requests
> - pymisp

-----

#### [GCVE CPE](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/gcve_cpe.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `gcve_cpe`

Expand CPE attributes with GCVE CPE catalog metadata, package mappings and vulnerability references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/gcve_cpe.py)] · [Guide](expansion/gcve_cpe.md)

- **features**:
>Query the public CPE Editor API without an API key. Search results are checked for an exact CPE URI match. Catalog metadata, deprecation information and PURL mappings are retained in a related annotation. Vulnerability references become vulnerability objects with their cpe_applicability and rationale preserved. Only references marked vulnerable populate vulnerable-configuration; other applicability states are context. api_url defaults to https://cpe.gcve.eu (instance root, without /api); timeout defaults to 30 seconds per request (maximum 120); max_pages defaults to 5 (1-20), with 100 search results per page. Blank or null settings use defaults. CPE 2.3 and URI bindings are looked up literally, without conversion.

- **config**:
> - api_url
> - timeout
> - max_pages

- **input**:
>CPE attribute.

- **output**:
>A catalog annotation and related vulnerability objects in MISP standard format.

- **references**:
> - https://cpe.gcve.eu/api/docs
> - https://cpe.gcve.eu/api/openapi.yaml

- **requirements**:
> - requests
> - pymisp

-----

#### [GeoIP ASN Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_asn.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `geoip_asn`

<img src=logos/maxmind.png height=60>

Query a local copy of the MaxMind GeoLite2 ASN database (MMDB format)
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_asn.py)] · [Guide](expansion/geoip_asn.md)

- **features**:
>The module takes an IP address attribute as input and queries a local copy of the MaxMind GeoLite2 ASN database to get information about the related AS number.

- **config**:
> - local_geoip_db
> - local_geolite_db

- **descrption**:
>An expansion module to query a local copy of MaxMind GeoLite2 ASN database with an IP address, in order to get information about its related AS number.

- **input**:
>An IP address MISP attribute.

- **output**:
>An asn object describing the AS the IP address is announced by.

- **references**:
>https://www.maxmind.com/en/home

- **requirements**:
>A local copy of MaxMind GeoLite2 ASN database

-----

#### [GeoIP City Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_city.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `geoip_city`

<img src=logos/maxmind.png height=60>

An expansion module to query a local copy of MaxMind GeoIP2 or GeoLite2 database with an IP address, in order to get information about the city where it is located.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_city.py)] · [Guide](expansion/geoip_city.md)

- **features**:
>The module takes an IP address attribute as input and queries a local copy of the MaxMind GeoIP2 or GeoLite2 database to get information about the city where this IP address is located.

- **config**:
> - local_geoip_db
> - local_geolite_db

- **input**:
>An IP address MISP attribute.

- **output**:
>A geolocation object describing where the IP address is located.

- **references**:
>https://www.maxmind.com/en/home

- **requirements**:
>A local MaxMind GeoIP2 or GeoLite2 City database (.mmdb)

-----

#### [GeoIP Country Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_country.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `geoip_country`

<img src=logos/maxmind.png height=60>

Query a local MaxMind GeoIP2 or GeoLite2 Country database (MMDB format)
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_country.py)] · [Guide](expansion/geoip_country.md)

- **features**:
>This module takes an IP address MISP attribute as input and queries a local copy of the MaxMind GeoIP2 or GeoLite2 database to get information about the location of this IP address.
>
>Please note that composite attributes domain|ip are also supported.

- **config**:
> - local_geoip_db
> - local_geolite_db

- **input**:
>An IP address MISP Attribute.

- **output**:
>A geolocation object holding the country the IP address is located in.

- **references**:
>https://www.maxmind.com/en/home

- **requirements**:
>A local MaxMind GeoIP2 or GeoLite2 Country database (.mmdb)

-----

#### [geoPlugin Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoplugin.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `geoplugin`

An expansion and hover module to geolocate an IP address with geoPlugin.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoplugin.py)] · [Guide](expansion/geoplugin.md)

- **features**:
>Queries the geoPlugin HTTPS API using the configured `api_key`. Returns available country, region, city, postal code, coordinates and accuracy radius in a geolocation object linked to the source attribute. Continent and timezone are included as text. Empty fields are omitted. Only public IPv4 addresses are queried, following the API's documented address support. The IP component of domain|ip is used without resolving the domain. See documentation/expansion/geoplugin.md for configuration and an example request.

- **config**:
>api_key

- **input**:
>A public IPv4 address in an ip-src, ip-dst or domain|ip attribute.

- **output**:
>A geolocation object referencing the original attribute. New attributes have to_ids=false.

- **references**:
> - https://www.geoplugin.com/docs
> - https://github.com/MISP/misp-modules/issues/438

- **requirements**:
> - A geoPlugin API key
> - requests

-----

#### [GLIMPS Malware Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/glimps_malware.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `glimps_malware`

Retrieve GLIMPS Detect results by SHA-256 or analysis UUID supplied as text. Set api_url to the service HTTPS origin. Supplied samples are hashed and looked up first. submit_samples defaults to false; true permits submitting a previously unknown sample. max_size_mb defaults to 25 (1–100). Submission returns an analysis UUID for later text lookup. Provider verdicts and analysis details are retained in a sandbox-report object. The access token for an expert view is excluded from imported report data.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/glimps_malware.py)] · [Guide](expansion/glimps_malware.md)

- **features**:
>Retrieve GLIMPS Detect results by SHA-256 or analysis UUID supplied as text. Set api_url to the service HTTPS origin. Supplied samples are hashed and looked up first. submit_samples defaults to false; true permits submitting a previously unknown sample. max_size_mb defaults to 25 (1–100). Submission returns an analysis UUID for later text lookup. Provider verdicts and analysis details are retained in a sandbox-report object. The access token for an expert view is excluded from imported report data.

- **config**:
> - api_url
> - api_token
> - submit_samples
> - max_size_mb

- **data-source**:
>external

- **input**:
>sha256, text, attachment, malware-sample

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://github.com/glimps-re/py-gdetect

- **requirements**:
> - requests
> - pymisp

-----

#### [Google Chronicle Entity](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_chronicle_entity.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Identity and OSINT](mkdocs/topics.md#identity-and-osint), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `google_chronicle_entity`

Retrieve Google SecOps entity snapshots for a MISP indicator or entity ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_chronicle_entity.py)] · [Guide](expansion/google_chronicle_entity.md)

- **features**:
>Maps device names, network indicators, hashes and account identifiers from entity snapshots. Each result references the input attribute.

- **config**:
> - project
> - location
> - instance
> - access_token

- **input**:
>hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256, text

- **output**:
>Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, url, user-account).

- **references**:
> - https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/summarizeEntity
> - https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances.entities/get

- **requirements**:
> - requests
> - pymisp
> - Google SecOps OAuth access
> - google-auth for optional ADC

-----

#### [Google Chronicle Related Entities](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_chronicle_related_entities.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `google_chronicle_related_entities`

Find entities associated with an indicator in Google SecOps.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_chronicle_related_entities.py)] · [Guide](expansion/google_chronicle_related_entities.md)

- **features**:
>Converts related assets, domains, IPs, users and files into linked MISP objects with individual sighting dates.

- **config**:
> - project
> - location
> - instance
> - access_token

- **input**:
>hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256

- **output**:
>Linked MISP objects (annotation, device, domain-ip, email, file, ip-port, url, user-account).

- **references**:
>https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/findRelatedEntities

- **requirements**:
> - requests
> - pymisp
> - Google SecOps OAuth access
> - google-auth for optional ADC

-----

#### [Google Safe Browsing Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_safe_browsing.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](mkdocs/topics.md#email-and-phishing), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `google_safe_browsing`

Google safe browsing expansion module
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_safe_browsing.py)]

- **features**:
>

- **config**:
>api_key

-----

#### [Google Threat Intelligence Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_threat_intelligence.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `google_threat_intelligence`

<img src=logos/google_threat_intelligence.png height=60>

An expansion module to have the observable's threat score assessed by Google Threat Intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_threat_intelligence.py)]

- **features**:
>GTI assessment for the given observable, this include information about level of severity, a clear verdict (malicious, suspicious, undetected and benign) and additional information provided by the Mandiant expertise combined with the VirusTotal database.
>
>[Output example screeshot](https://github.com/MISP/MISP/assets/4747608/e275db2f-bb1e-4413-8cc0-ec3cb05e0414)

- **config**:
> - apikey
> - event_limit
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password

- **input**:
>A domain, hash (md5, sha1, sha256 or sha512), hostname or IP address attribute.

- **output**:
>Text fields containing the threat score, the severity, the verdict and the threat label of the observable inspected.

- **references**:
> - https://www.virustotal.com/
> - https://gtidocs.virustotal.com/reference

- **requirements**:
>An access to the Google Threat Intelligence API (apikey), with a high request rate limit.

-----

#### [GreyNoise Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/greynoise.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups), [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `greynoise`

<img src=logos/greynoise.png height=60>

Module to query IP and CVE information from GreyNoise
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/greynoise.py)]

- **features**:
>This module supports: 1) Query an IP from GreyNoise to see if it is internet background noise or a common business service 2) Query a CVE from GreyNoise to see the total number of internet scanners looking for the CVE in the last 7 days.

- **config**:
>api_key

- **input**:
>An IP address or CVE ID

- **output**:
>IP Lookup information or CVE scanning profile for past 7 days

- **references**:
> - https://greynoise.io/
> - https://docs.greyniose.io/
> - https://www.greynoise.io/viz/account/

- **requirements**:
>A Greynoise API key. Both Enterprise (Paid) and Community (Free) API keys are supported, however Community API users will only be able to perform IP lookups.

-----

#### [GreyNoise Vulnerability Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/greynoise_vuln.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `greynoise_vuln`

Retrieve dedicated GreyNoise CVE intelligence, including available exploitation activity, exploit counts, product details and prioritization fields. Provider fields are preserved in a referenced annotation. Coverage depends on the API key entitlement. An absent CVE returns no enrichment and does not imply no exploitation.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/greynoise_vuln.py)] · [Guide](expansion/greynoise_vuln.md)

- **features**:
>Retrieve dedicated GreyNoise CVE intelligence, including available exploitation activity, exploit counts, product details and prioritization fields. Provider fields are preserved in a referenced annotation. Coverage depends on the API key entitlement. An absent CVE returns no enrichment and does not imply no exploitation.

- **config**:
>api_key

- **data-source**:
>external

- **input**:
>vulnerability

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://docs.greynoise.io/reference/getcve

- **requirements**:
> - requests
> - pymisp

-----

#### [Hashdd Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hashdd.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `hashdd`

Check an MD5 hash against the NSRL dataset using hashdd.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hashdd.py)]

- **features**:
>Displays the known level returned by hashdd. An Unknown result is inconclusive because hashdd can return Unknown for all hashes during maintenance. Check [hashdd](https://hashdd.com/) for service status.

- **input**:
>A hash MISP attribute (md5).

- **output**:
>Text describing the known level of the hash in the hashdd databases.

- **references**:
>https://hashdd.com/

-----

#### [CIRCL Hashlookup Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hashlookup.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `hashlookup`

<img src=logos/circl.png height=60>

An expansion module to query the CIRCL hashlookup services to find it if a hash is part of a known set such as NSRL.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hashlookup.py)]

- **features**:
>The module takes file hashes as input such as a MD5 or SHA1.
> It queries the public CIRCL.lu hashlookup service and return all the hits if the hashes are known in an existing dataset. The module can be configured with a custom hashlookup url if required.
> The module can be used an hover module but also an expansion model to add related MISP objects.
>

- **config**:
>custom_API

- **input**:
>File hashes (MD5, SHA1)

- **output**:
>Object with the filename associated hashes if the hash is part of a known set.

- **references**:
>https://www.circl.lu/services/hashlookup/

-----

#### [Have I Been Pwned Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hibp.py)

**Topics** [Data breaches and exposure](mkdocs/topics.md#data-breaches-and-exposure), [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `hibp`

<img src=logos/hibp.png height=60>

Module to access haveibeenpwned.com API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hibp.py)]

- **features**:
>The module takes an email address as input and queries haveibeenpwned.com API to find additional information about it. This additional information actually tells if any account using the email address has already been compromised in a data breach, and returns one breach object per breach it appears in. Results are available in hover lookups and can be imported into an event through enrichment.

- **config**:
>api_key

- **input**:
>An email address

- **output**:
>One breach object per data breach the email address appears in.

- **references**:
>https://haveibeenpwned.com/

- **requirements**:
>A Have I Been Pwned API key with access to the breached account API.

-----

#### [Host.io](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hostio.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `hostio`

Retrieve Host.io DNS, website and co-hosted domain observations.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hostio.py)] · [Guide](expansion/hostio.md)

- **features**:
>Uses Bearer authentication and GET /api/full/{domain} or /api/domains/ip/{ip}. max_results defaults to 5 (1-100), matching the free plan page size. A single page is requested; a notice identifies additional domains. DNS records become a dns-record object; website, IPinfo and related-domain metadata remain in a referenced annotation.

- **config**:
> - apikey
> - max_results

- **input**:
>domain, hostname, ip-src, ip-dst MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://host.io/docs

- **requirements**:
>requests

-----

#### [HTML to Markdown](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/html_to_markdown.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `html_to_markdown`

Expansion module to fetch the html content from an url and convert it into markdown.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/html_to_markdown.py)]

- **features**:
>The module take an URL as input and the HTML content is fetched from it. This content is then converted into markdown that is returned as text.

- **input**:
>URL attribute.

- **output**:
>Markdown content converted from the HTML fetched from the url.

- **requirements**:
>The markdownify python library

-----

#### [Hudson Rock Cavalier Domain Overview](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hudson_rock_cavalier.py)

**Topics** [Data breaches and exposure](mkdocs/topics.md#data-breaches-and-exposure) · **Module** `hudson_rock_cavalier`

Retrieve aggregate infostealer exposure counts and dates for an organization domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hudson_rock_cavalier.py)] · [Guide](expansion/hudson_rock_cavalier.md)

- **features**:
>Looks up one allowlisted domain with the Cavalier Domains Overview API. Returns employee and end-user counts plus compromise and upload dates in a domain-infostealer-exposure object.

- **config**:
>{'api_key': 'Required Cavalier API key with search-by-domain permission.', 'allowed_domains': 'Comma-separated list of organization-owned root domains eligible for lookups.'}

- **data-source**:
>external

- **input**:
>A domain attribute that matches an organization-owned root domain in allowed_domains.

- **output**:
>A template-backed domain-infostealer-exposure object linked to the source attribute.

- **references**:
>https://docs.hudsonrock.com/reference/domains-overview

- **requirements**:
> - requests
> - Cavalier API key

-----

#### [Hunt.io Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hunt_io.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `hunt_io`

Retrieve observed infrastructure context for an IP address or domain from Hunt.io API v3.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hunt_io.py)] · [Guide](expansion/hunt_io.md)

- **features**:
>Looks up one IPv4 or IPv6 address, domain, or hostname. Returns selected IP, service, DNS, tag, and registration observations with provider timestamps when available. Uses the built-in ip-port, dns-record, and whois templates for matching observations. Each IP report includes up to 20 services.

- **config**:
>{'api_key': 'Required Hunt.io v3 Bearer API key.'}

- **data-source**:
>external

- **input**:
>An ip-src, ip-dst, domain, or hostname MISP attribute.

- **output**:
>Non-IDS MISP objects linked to the source attribute, including an annotation with the Hunt.io profile.

- **references**:
> - https://a.hunt.io/
> - https://hunt.io/support/api

- **requirements**:
> - requests
> - Hunt.io API key

-----

#### [HYAS Insight Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hyasinsight.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `hyasinsight`

<img src=logos/hyas.png height=60>

HYAS Insight integration to MISP provides direct, high volume access to HYAS Insight data. It enables investigators and analysts to understand and defend against cyber adversaries and their infrastructure.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hyasinsight.py)]

- **features**:
>This Module takes the IP Address, Domain, URL, Email, Phone Number, MD5, SHA1, Sha256, SHA512 MISP Attributes as input to query the HYAS Insight API.
> The results of the HYAS Insight API are than are then returned and parsed into Hyas Insight Objects.
>
>An API key is required to submit queries to the HYAS Insight API.
>

- **config**:
>apikey

- **input**:
>A MISP attribute of type IP Address(ip-src, ip-dst), Domain(hostname, domain), Email Address(email, email-src, email-dst, target-email, whois-registrant-email), Phone Number(phone-number, whois-registrant-phone), MDS(md5, x509-fingerprint-md5, ja3-fingerprint-md5, hassh-md5, hasshserver-md5), SHA1(sha1, x509-fingerprint-sha1), SHA256(sha256, x509-fingerprint-sha256), SHA512(sha512)

- **output**:
>Hyas Insight objects, resulting from the query on the HYAS Insight API.

- **references**:
>https://www.hyas.com/hyas-insight/

- **requirements**:
>A HYAS Insight API Key.

-----

#### [Hybrid Analysis Sandbox](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hybrid_analysis.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `hybrid_analysis`

Look up Hybrid Analysis reports or submit a file or URL for sandbox analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hybrid_analysis.py)] · [Guide](expansion/hybrid_analysis.md)

- **features**:
>Hashes use GET /search/hash; text accepts a report ID (job ID or SHA256:environment-ID) and uses GET /report/{id}/summary. Files and URLs use POST /submit/file and /submit/url, returning the receipt without polling or retrying a submission. environment_id defaults to 110. max_results defaults to 25 (1-100); max_size_mb defaults to 25 (1-100). Reports and receipts become sandbox-report objects with links. Submissions send the supplied content to the service under your account sharing policy.

- **config**:
> - apikey
> - environment_id
> - max_results
> - max_size_mb

- **input**:
>md5, sha1, sha256, attachment, url, text MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://hybrid-analysis.com/docs/api/v2

- **requirements**:
>requests

-----

#### [Hygiene Warninglist Check](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hygiene.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `hygiene`

Check an observable against local MISP warninglists and record the matching lists.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hygiene.py)] · [Guide](expansion/hygiene.md)

- **features**:
>Uses the warninglists bundled with pymispwarninglists without downloading during enrichment. Optional warninglists_path points to a local repository containing lists/*/list.json. slow_search defaults to true for CIDR and hostname-aware matching; false selects exact matching. Matching-list name, version, type and description become warninglist-match objects. max_results defaults to 25 (1-100). Matches are context for analyst review, not proof of benignness; source detection flags and scores are preserved.

- **config**:
> - warninglists_path
> - slow_search
> - max_results

- **input**:
>domain, hostname, url, ip-src, ip-dst, md5, sha1, sha256, email-src, email-dst MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
> - https://github.com/MISP/misp-warninglists
> - https://github.com/MISP/PyMISPWarningLists

- **requirements**:
>pymispwarninglists>=1.7.0

-----

#### [Import External Reference](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/import_external_reference.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `import_external_reference`

Capture a public web reference as Markdown or a PDF attachment.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/import_external_reference.py)] · [Guide](expansion/import_external_reference.md)

- **features**:
>Downloads a public HTTP(S) URL on ports 80 or 443, with a 30-second wall-clock deadline and at most five redirects. Resolves and validates every hop, connects directly to the validated public address and verifies TLS against the original hostname. Private, reserved and mixed public/private DNS answers are rejected. No proxy or browser is used. max_size_mb defaults to 5 (1-25), enforced while streaming content. HTML is converted into Markdown; PDFs are preserved. Returns a page-capture object referencing the URL attribute.

- **config**:
>max_size_mb

- **input**:
>url MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://www.misp-project.org/objects.html#_page_capture

- **requirements**:
> - urllib3
> - certifi
> - beautifulsoup4
> - markdownify

-----

#### [Intel471 Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intel471.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `intel471`

<img src=logos/intel471.png height=60>

Module to access Intel 471
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intel471.py)]

- **features**:
>The module uses the Intel471 python library to query /v1/search with the value of the input attribute as global search text. This includes results from reports, malware intelligence, sources and news available to the account. Results are returned as freetext so the Freetext import parses them.

- **config**:
> - email
> - authkey

- **descrption**:
>An expansion module to query Intel471 in order to get additional information about a domain, ip address, email address, url or hash.

- **input**:
>A MISP attribute whose type is included in the following list:
>- hostname
>- domain
>- url
>- ip-src
>- ip-dst
>- email-src
>- email-dst
>- target-email
>- whois-registrant-email
>- whois-registrant-name
>- md5
>- sha1
>- sha256

- **output**:
>Freetext

- **references**:
>https://public.intel471.com/

- **requirements**:
>The intel471 python library

-----

#### [Intel 471 Hunter](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intel471_hunt.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `intel471_hunt`

Retrieve Intel 471 Hunter hunt packages, Sigma rules and analyst guidance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intel471_hunt.py)] · [Guide](expansion/intel471_hunt.md)

- **features**:
>Uses GET /es/query with Authorization: API-Key and indexes=cyborg_usecases. CVEs use exploit_or_vulns; text uses search_type, default mitre_technique_ids, with actors, threat_names, mitre_technique_names and mitre_tactic_names also supported. max_results defaults to 25 (1-100). Sigma rules become sigma objects; package metadata and runbooks are preserved in annotations. Requires a Hunter subscription, separate from Titan IOC access.

- **config**:
> - apikey
> - search_type
> - max_results

- **input**:
>vulnerability, text MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
> - https://hunter.cyborgsecurity.io/
> - https://api.hunter.cyborgsecurity.io/docs

- **requirements**:
>requests

-----

#### [InternetData Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/internetdata.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `internetdata`

<img src=logos/internetdata.png height=60>

An expansion and hover module to look up an IP address or an AS with InternetData: its location, network, the organization it is registered to, its abuse contact, and Tor, relay, VPN, proxy, hosting, anycast, carrier and satellite detection. The API key is optional.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/internetdata.py)]

- **features**:
>The module takes an IP address or an AS attribute as input and looks it up with the [InternetData API](https://internetdata.io/api).
>
>For an IP address it returns a geolocation object, an asn object with the announced prefix, and an internetdata-ip object with the address's reverse DNS hostname, the organization it is registered to, its abuse contact and the detection flags that are set, each with its provider where one is known, its confidence and the date the address was last seen as such. For an AS it returns an asn object with its name and country.
>
>The `api_key` is optional. Without one the API answers the country, the network, the hostname, and the Tor, privacy relay and anycast flags. With a key on a paid plan it also answers the organization, the abuse contact, the VPN, hosting, CDN and residential, datacenter, mobile, ISP and public proxy flags with their providers, the mobile carrier, satellite, SSH, SMTP, web, DNS resolver and BitTorrent flags, and the city, region and coordinates. Which of them it answers depends on the plan: where the answer leaves a flag out, the object's comment names it as not checked. Only the address itself is marked for detection (IDS), never its network, hostname or contacts. The key is sent in the Authorization header. Private and reserved addresses are not looked up. Terms: https://internetdata.io/terms?utm_source=github&utm_medium=referral&utm_campaign=integration-misp, privacy: https://internetdata.io/privacy?utm_source=github&utm_medium=referral&utm_campaign=integration-misp.

- **config**:
>api_key

- **input**:
>An IP address attribute (ip-src or ip-dst), or an AS attribute.

- **output**:
>For an IP address, a geolocation object, an asn object, and an internetdata-ip object with the hostname, the organization, the abuse contact and the detection flags that are set. For an AS, an asn object.

- **references**:
> - https://internetdata.io/api
> - https://docs.internetdata.io

- **requirements**:
>An InternetData API key (optional: without one the API answers the country, the network, the hostname and the Tor, privacy relay and anycast flags)

-----

#### [Intezer Sandbox](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intezer.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `intezer`

Retrieve Intezer Analyze file reports or submit an attachment for analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intezer.py)] · [Guide](expansion/intezer.md)

- **features**:
>Exchanges the API key through POST /get-access-token, then authenticates with a Bearer token. Hashes retrieve an existing report via GET /files/{hash}; text accepts an analysis UUID for GET /analyses/{id}. Attachments use POST /analyze once and return the receipt, without polling. max_size_mb defaults to 25 (1-100). Report status, verdict, family and privacy remain in sandbox-report objects. Attachment submissions send content to your Intezer account.

- **config**:
> - apikey
> - max_size_mb

- **input**:
>md5, sha1, sha256, attachment, text MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://intezer-python-sdk.readthedocs.io/

- **requirements**:
>requests

-----

#### [IP2Location.io Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ip2locationio.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping), [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `ip2locationio`

<img src=logos/ip2locationio.png height=60>

An expansion module to query IP2Location.io to gather geolocation, ASN and proxy information on a given IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ip2locationio.py)]

- **features**:
>The module takes an IP address attribute as input and queries the [IP2Location.io API](https://www.ip2location.io/ip2location-documentation). The API key is sent in the Authorization header as a Bearer token.
>
>It returns a geolocation object, an asn object when the API returns an ASN, and an ip2location-io-ip object with the IP address and every field the API returns for the key's plan: country, region, city, coordinates, ZIP code, time zone, ASN and AS name, the is_proxy flag, and on paid plans the ISP, domain, usage type and address type. On the Security plan it also adds the fraud score and the proxy details: proxy type, provider, threat, last seen, and the VPN, Tor, data center, public proxy, web proxy, crawler, residential proxy and other flags. Fields the plan does not return, and fields returned as `-`, are left out.
>
>On the Free and Starter plans, is_proxy detects public proxies, web proxies and Tor. VPN and other proxy types need a higher plan. Refer to the [pricing page](https://www.ip2location.io/pricing) for the data available on each plan.

- **config**:
>key

- **input**:
>IP address attribute (ip-src or ip-dst).

- **output**:
>A geolocation object, an asn object, and an ip2location-io-ip object with the geolocation, ASN, ISP and proxy information returned by the IP2Location.io API for the key's plan.

- **references**:
> - https://www.ip2location.io/ip2location-documentation
> - https://www.ip2location.io/pricing

- **requirements**:
>An IP2Location.io API key

-----

#### [ipapi.is Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipapi_is.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping), [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `ipapi_is`

<img src=logos/ipapi_is.png height=60>

An expansion and hover module to enrich an IP address with geolocation, ASN, company and abuse contact data, and VPN (with the provider), proxy, Tor and datacenter detection from ipapi.is.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipapi_is.py)]

- **features**:
>The module takes an IP address attribute as input and looks it up with the [ipapi.is API](https://ipapi.is/developers.html). It returns a geolocation object, an asn object and an ipapi-is-ip object with the detection flags that are set (VPN, proxy, Tor, datacenter, abuser, crawler, mobile, satellite and anycast), the VPN provider, the hosting provider, the organisation the address is registered to with its abuser score, and the abuse contact.
>
>The `api_key` is optional: a free ipapi.is account includes 1,000 requests a day. Without a key the API answers 30 requests a day per IP address with the location and the network owner only, without detection flags. The key is sent in the body of a POST request, never in the URL. Private and reserved addresses are not looked up.

- **config**:
>api_key

- **input**:
>An IP address attribute (ip-src or ip-dst).

- **output**:
>geolocation and asn objects, and an ipapi-is-ip object with the detection flags, the VPN and hosting providers, the company with its abuser score, and the abuse contact.

- **references**:
>https://ipapi.is/developers.html

- **requirements**:
>An ipapi.is API key (optional: without one the API returns location and network owner only, 30 requests a day)

-----

#### [IPASN-History Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipasn.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `ipasn`

Module to query an IP ASN history service (https://github.com/D4-project/IPASN-History).
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipasn.py)]

- **features**:
>This module takes an IP address attribute as input and queries the CIRCL IPASN service. The result of the query is the latest asn related to the IP address, that is returned as a MISP object.

- **config**:
>custom_api

- **input**:
>An IP address MISP attribute.

- **output**:
>Asn object(s) objects related to the IP address used as input.

- **references**:
>https://github.com/D4-project/IPASN-History

- **requirements**:
>pyipasnhistory: Python library to access IPASN-history instance

-----

#### [IPGeolocation.io Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipgeolocation.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping), [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `ipgeolocation`

<img src=logos/ipgeolocation.png height=60>

An expansion and hover module to enrich an IP address with geolocation, ASN, company, threat intelligence (threat score, VPN, proxy, Tor, bot and spam signals) and abuse contact information from IPGeolocation.io, either through the API or from local IPGeolocation.io MMDB databases.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipgeolocation.py)]

- **features**:
>The module takes an IP address attribute as input and answers from one of two sources:
>- `api_key`: the [IPGeolocation.io API](https://ipgeolocation.io/documentation/ip-location-api.html). Free plans return geolocation and ASN. Paid plans also return the company, threat intelligence (`include=security`), the abuse contact (`include=abuse`) and the hostname; the `include` setting chooses these modules (default `security,abuse,hostname`, `none` for the base lookup only). If the plan does not allow them, the module falls back to the base lookup. Results are cached in memory for `cache_ttl` seconds (default 3600) to save credits on repeated lookups such as hover.
>- `mmdb_paths`: comma-separated `.mmdb` files or directories of IPGeolocation.io databases: Location, Country, ISP, ASN, Company, Abuse Contact, Security (all versions), Residential Proxy and Hosting, or their combined editions. Names are returned in English. Lookups run locally and nothing is sent to IPGeolocation.io, which suits air-gapped instances and indicators that must not leave the organisation. Several databases are combined; for a field present in more than one, the first file in the list wins. Updated files are picked up automatically within a minute.
>
>When `mmdb_paths` is set, the API is never called.

- **config**:
> - api_key
> - mmdb_paths
> - include
> - cache_ttl

- **input**:
>An IP address attribute (ip-src, ip-dst, ip-src|port, ip-dst|port or domain|ip).

- **output**:
>geolocation, asn and domain-ip objects, and an ipgeolocation-ip object with the threat score, anonymisation signals, company and abuse contact.

- **references**:
> - https://ipgeolocation.io/documentation/ip-location-api.html
> - https://ipgeolocation.io/ip-security-database.html

- **requirements**:
>An IPGeolocation.io API key, or IPGeolocation.io MMDB databases stored on the misp-modules host

-----

#### [IPInfo.io Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipinfo.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping), [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `ipinfo`

<img src=logos/ipinfo.png height=60>

An expansion module to query IPinfo for geolocation, ASN and contextual IP intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipinfo.py)] · [Guide](expansion/ipinfo.md)

- **features**:
>IP address data powered by [IPinfo](https://ipinfo.io). The module accepts an IP address attribute and returns geolocation, ASN and related domain information when available.
>
>Set `api` to `lite` for the unlimited free country/continent and basic ASN API, or `lookup` for the paid Core/Plus API with city-level geolocation and network intelligence. `legacy` (the default when unset) preserves existing configurations using ipinfo.io. Tokens must match the selected API subscription. Lite does not include city, coordinates, postal code, hostname or timezone.
>
>Privacy/anonymous flags, abuse contacts, company, carrier and other contextual fields returned by the selected plan are preserved in a JSON annotation referencing the input attribute. Explicit false flags are retained; absent fields do not imply a clean address. Hosted domains included in the response are added to the domain-ip object. Select `hosted_domains` for the enterprise reverse-IP API with zero-based `page` (default 0) and `limit` (default 100, maximum 1000). Each mode calls one endpoint.

- **config**:
> - token
> - api
> - page
> - limit

- **input**:
>IP address attribute (ip-src or ip-dst).

- **output**:
>geolocation, asn and domain-ip objects, plus a referenced annotation for contextual IPinfo data.

- **references**:
> - https://ipinfo.io/developers
> - https://ipinfo.io/developers/lite-api
> - https://ipinfo.io/developers/core-api
> - https://ipinfo.io/developers/plus-api
> - https://ipinfo.io/developers/hosted-domains

- **requirements**:
>An IPinfo token for the selected API

-----

#### [IPQualityScore Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipqs_fraud_and_risk_scoring.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `ipqs_fraud_and_risk_scoring`

<img src=logos/ipqualityscore.png height=60>

IPQualityScore MISP Expansion Module for IP reputation,        Email Validation, Phone Number Validation, Malicious Domain,Malicious URL Scanner,Malicious File Scanner & Compromised username, Password, Email
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipqs_fraud_and_risk_scoring.py)]

- **features**:
>This Module takes the IP Address, Domain, URL, Email, Phone Number,
>        Username,Password, and MISP Attributes as input to query the
>        IPQualityScore API.
>        The results of the IPQualityScore API are then returned as an
>        IPQS Fraud, Risk,and Exposure Scoring Object.
>        The object contains a copy of the enriched attribute with added tags
>        presenting the verdict based on fraud score, risk score,
>        darkweb exposure status, and other attributes from IPQualityScore.
>        This module also contains IPQS Darkweb Leak, IPQS Malware
>        File Scanner API's
>        IPQS Darkweb Leak - Monitor Dark Web Activity &
>        Compromised User Accounts,
>        IPQS Malware File Scanner - Detect malicious files.
>

- **config**:
> - apikey
> - base_url
> - poll_delay

- **input**:
>A MISP attribute of type IP Address(ip-src, ip-dst),Domain(hostname, domain), URL(url, uri), Email Address(email, email-src, email-dst, target-email, whois-registrant-email) and Phone Number(phone-number, whois-registrant-phone), Username(first-name, last-name, middle-name, github-username), Password(text).

- **output**:
>IPQualityScore object, resulting from the query on the IPQualityScore API.

- **references**:
>https://www.ipqualityscore.com/

- **requirements**:
>A IPQualityScore API Key.

-----

#### [IPRep Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/iprep.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `iprep`

Module to query IPRep data for IP addresses.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/iprep.py)]

- **features**:
>This module takes an IP address attribute as input and queries the database from packetmail.net to get some information about the reputation of the IP.

- **config**:
>apikey

- **input**:
>An IP address MISP attribute.

- **output**:
>Text describing additional information about the input after a query on the IPRep API.

- **references**:
>https://github.com/mahesh557/packetmail

- **requirements**:
>An access to the packetmail API (apikey)

-----

#### [IPstack Geolocation](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipstack.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `ipstack`

Retrieve IPstack location data for one public IPv4 or IPv6 address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipstack.py)] · [Guide](expansion/ipstack.md)

- **features**:
>Requires an IPstack plan with HTTPS access. Only public unicast addresses are submitted. The access key is a query parameter and may appear in HTTP debug or proxy logs. An IP location is an estimate.

- **config**:
>apikey

- **input**:
>ip-src, ip-dst

- **output**:
>Returns an estimated geolocation with available country, region, city, postal code and coordinate pair.

- **references**:
>https://docs.apilayer.com/ipstack/docs/quickstart-guide

- **requirements**:
> - requests
> - pymisp
> - IPstack Geolocation credentials

-----

#### [IPWho.org Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipwho.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping), [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `ipwho`

Retrieve IPWho.org location and network data for one public IPv4 or IPv6 address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipwho.py)]

- **features**:
>Sends one public unicast address to the [IPWho.org API](https://www.ipwho.org/docs) and returns location and network data only: country, region, city, postal code and coordinates in a geolocation object, and the AS number, AS name and the ISP or organisation in an asn object. The API key is sent in the `X-API-Key` header, never in the URL. Private, loopback, link-local and multicast addresses are not submitted. An IP location is an estimate, and a field the API has no value for is left out. The ISP or organisation is only returned together with an AS number. The module does not return the API's security fields.

- **config**:
>{'apikey': 'IPWho.org API key. Required. Get a key at https://www.ipwho.org.'}

- **input**:
>ip-src, ip-dst

- **output**:
>A geolocation object with the estimated country, region, city, postal code and coordinate pair, and an asn object with the AS number, AS name and the ISP or organisation.

- **references**:
>https://www.ipwho.org/docs

- **requirements**:
> - requests
> - pymisp
> - An IPWho.org API key

-----

#### [isMalicious Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ismalicious.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `ismalicious`

<img src=logos/ismalicious.png height=60>

Query isMalicious for IP, domain, hostname, and URL reputation.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ismalicious.py)]

- **features**:
>The module takes an IP, domain, hostname or URL attribute (the domain side of a domain|ip) and queries GET /check on the isMalicious API. It returns a text summary that starts with the action the API recommends (block, escalate, review, monitor or allow) and the risk level, followed by the scanner malicious flag, risk score, categories and source count. The malicious flag alone is not the verdict: for an IP it is only set when scanners flag it. Only threat listings are counted: listings that describe what an indicator is (cloud and CDN ranges, Tor exits, DoH resolvers, ad lists, allowlists) are left out of the categories and of the source count. Hover and expansion share the same handler. The queried indicator is sent over TLS; nothing else leaves the MISP instance besides the configured API key.

- **config**:
> - api_key
> - api_secret
> - api_url

- **input**:
>An IP address, domain, hostname or URL.

- **output**:
>Text attributes with the isMalicious reputation summary.

- **references**:
> - https://ismalicious.com/integrations/misp
> - https://ismalicious.com/api-docs

- **requirements**:
>An isMalicious API key (free accounts are available): the X-API-KEY value, Base64 of apiKey:apiSecret, shown under API credentials on the isMalicious account page. Or the API key alone in api_key, with its secret in api_secret.

-----

#### [IVRE](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ivre.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `ivre`

Retrieve active scan observations from an IVRE web API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ivre.py)] · [Guide](expansion/ivre.md)

- **features**:
>url is the complete HTTPS view endpoint, for example https://ivre.example/cgi/view. Sends a structured f filter (host or domain) and q=limit:N, with JSON output and string dates. Optional username/password use HTTP Basic authentication. max_results defaults to 25 (1-100). Returns domain-ip and ip-port objects for open ports, with scan context in annotations. This module performs no scans and requires the IVRE view API to be exposed.

- **config**:
> - url
> - username
> - password
> - max_results

- **input**:
>ip-src, ip-dst, domain, hostname MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
> - https://doc.ivre.rocks/en/latest/usage/web-ui.html
> - https://github.com/ivre/ivre/blob/master/ivre/web/app.py

- **requirements**:
>requests

-----

#### [Ninja Template Rendering](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/jinja_template_rendering.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `jinja_template_rendering`

Render the template with the data passed
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/jinja_template_rendering.py)]

- **features**:
>

-----

#### [Joe Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/joesandbox_query.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `joesandbox_query`

<img src=logos/joesandbox.png height=60>

Query Joe Sandbox API with a submission url to get the json report and extract its data that is parsed and converted into MISP attributes and objects.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/joesandbox_query.py)]

- **features**:
>Module using the new format of modules able to return attributes and objects.
>
>The module returns the same results as the import module [joe_import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/joe_import.py) taking directly the json report as input.
>
>Even if the introspection will allow all kinds of links to call this module, obviously only the ones presenting a sample or url submission in the Joe Sandbox API will return results.
>
>To make it work you will need to fill the 'apikey' configuration with your Joe Sandbox API key and provide a valid link as input.

- **config**:
> - apiurl
> - apikey
> - import_executable
> - import_mitre_attack

- **input**:
>Link of a Joe Sandbox sample or url submission.

- **output**:
>MISP attributes & objects parsed from the analysis report.

- **references**:
> - https://www.joesecurity.org
> - https://www.joesandbox.com/

- **requirements**:
>jbxapi: Joe Sandbox API python3 library

-----

#### [Joe Sandbox Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/joesandbox_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `joesandbox_submit`

<img src=logos/joesandbox.png height=60>

A module to submit files or URLs to Joe Sandbox for an advanced analysis, and return the link of the submission.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/joesandbox_submit.py)]

- **features**:
>The module requires a Joe Sandbox API key to submit files or URL, and returns the link of the submitted analysis.
>
>It is then possible, when the analysis is completed, to query the Joe Sandbox API to get the data related to the analysis, using the [joesandbox_query module](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/joesandbox_query.py) directly on this submission link.

- **config**:
> - apiurl
> - apikey
> - accept-tac
> - report-cache
> - systems

- **input**:
>Sample, url (or domain) to submit to Joe Sandbox for an advanced analysis.

- **output**:
>Link of the report generated in Joe Sandbox.

- **references**:
> - https://www.joesecurity.org
> - https://www.joesandbox.com/

- **requirements**:
>jbxapi: Joe Sandbox API python3 library

-----

#### [Kaspersky Threat Intelligence Portal](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/kaspersky.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `kaspersky`

Retrieve Kaspersky commercial Threat Intelligence Portal reports.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/kaspersky.py)] · [Guide](expansion/kaspersky.md)

- **features**:
>Uses Bearer authentication with GET /api/hash, /api/ip, /api/domain or /api/url and explicit report sections. url defaults to https://tip.kaspersky.com. Requires a commercial TIP key; this is separate from the public OpenTIP API. File hashes, sizes and names become file objects; DNS resolutions become domain-ip objects. Zone, license/quota and report sections are retained as provider context without changing detection flags. max_results defaults to 25 (1-100) for files and DNS resolutions.

- **config**:
> - apikey
> - url
> - max_results

- **input**:
>md5, sha1, sha256, ip-src, ip-dst, domain, hostname, url MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://tip.kaspersky.com/

- **requirements**:
>requests

-----

#### [Kickbox Disposable Email](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/kickbox_disposable.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `kickbox_disposable`

Check whether Kickbox classifies an email domain as disposable.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/kickbox_disposable.py)] · [Guide](expansion/kickbox_disposable.md)

- **features**:
>Only the normalized domain is sent to the free disposable domain endpoint. The mailbox name stays local. A negative flag does not establish mailbox validity or trustworthiness.

- **input**:
>email-src, email-dst, email, domain

- **output**:
>Returns an annotation recording the disposable domain flag.

- **references**:
>https://open.kickbox.com/

- **requirements**:
> - requests
> - pymisp

-----

#### [Kaspersky Security Center Certificate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_certificate.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_certificate`

Look up a signing certificate in the KSC Application Control inventory by thumbprint.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_certificate.py)] · [Guide](expansion/ksc_certificate.md)

- **features**:
>Matches the exact binary thumbprint stored in ACExeFileCertificatesSrvViewName and returns the issuer, subject, serial number and validity dates.

- **config**:
> - token
> - username
> - password

- **input**:
>x509-fingerprint-sha1, x509-fingerprint-sha256

- **output**:
>Returns x509 objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00156.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Kaspersky Security Center Event](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_event.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_event`

Retrieve a KSC event by numeric event database ID or exact NetBIOS hostname.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_event.py)] · [Guide](expansion/ksc_event.md)

- **features**:
>Queries EventsSrvViewName for event type, severity, product and endpoint details. Virus and suspicious object events can include a linked antivirus signature.

- **config**:
> - token
> - username
> - password

- **input**:
>counter, hostname

- **output**:
>Returns edr-report and av-signature objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00213.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Kaspersky Security Center Execution](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_execution.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_execution`

Find endpoint execution history for a file hash or exact filename in KSC.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_execution.py)] · [Guide](expansion/ksc_execution.md)

- **features**:
>Reads ACHostExeFilesSrvViewName and links each file instance to its device. Results include the file path and launch count when reported.

- **config**:
> - token
> - username
> - password

- **input**:
>md5, sha256, filename

- **output**:
>Returns file and device objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00153.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Kaspersky Security Center File](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_file.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_file`

Look up an Application Control file by MD5, SHA-256 or exact filename.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_file.py)] · [Guide](expansion/ksc_file.md)

- **features**:
>Reads ACExeFilesSrvViewName and links the file to its product, publisher and version when available.

- **config**:
> - token
> - username
> - password

- **input**:
>md5, sha256, filename

- **output**:
>Returns file and software objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00152.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Kaspersky Security Center Host](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_host.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_host`

Look up a KSC host by exact DNS name, NetBIOS name or IPv4 address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_host.py)] · [Guide](expansion/ksc_host.md)

- **features**:
>Uses HostGroup.FindHosts on the current Administration Server. Returns the device name, KSC identifier, DNS name, IPv4 address and operating system.

- **config**:
> - token
> - username
> - password

- **input**:
>hostname, ip-src, ip-dst

- **output**:
>Returns device objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00011.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Kaspersky Security Center Incident](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_incident.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_incident`

Retrieve a KSC incident by numeric incident ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_incident.py)] · [Guide](expansion/ksc_incident.md)

- **features**:
>Uses HostGroup.FindIncidents to return the reported incident type, severity, handling state and linked endpoint. Excludes user identities and free-text incident bodies.

- **config**:
> - token
> - username
> - password

- **input**:
>counter

- **output**:
>Returns incident and device objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00094.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Kaspersky Security Center Quarantine](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_quarantine.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_quarantine`

Look up KSC quarantine metadata by exact filename or numeric item ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_quarantine.py)] · [Guide](expansion/ksc_quarantine.md)

- **features**:
>Queries the Quarantine view for file metadata, the associated endpoint and the reported signature. The module never requests file contents.

- **config**:
> - token
> - username
> - password

- **input**:
>filename, counter

- **output**:
>Returns file, av-signature and device objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00157.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Kaspersky Security Center Software](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_software.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `ksc_software`

Look up a software inventory entry by exact application display name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ksc_software.py)] · [Guide](expansion/ksc_software.md)

- **features**:
>Reads InvSrvViewName and returns the publisher and version of each match. Use the name attribute of a MISP software object.

- **config**:
> - token
> - username
> - password

- **input**:
>text

- **output**:
>Returns software objects.

- **references**:
> - https://support.kaspersky.com/ksc/15.1/211453
> - https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00149.html

- **requirements**:
> - requests
> - pymisp
> - KSC 15.1 Administration Server with read access

-----

#### [Lamis Network Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lamis_network.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `lamis_network`

Lamis Network IP Intelligence and Risk Scoring expansion module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lamis_network.py)]

- **features**:
>Takes an IP address (ip-src, ip-dst) and queries the Lamis Network API to enrich it with ASN details, infrastructure type (datacenter/hosting), proxy indicators (VPN, Tor, Proxy), and a contextual risk score (0-100).

- **config**:
> - api_key
> - risk_threshold
> - timeout

- **input**:
>IP address attribute (ip-src, ip-dst).

- **output**:
>Enriched ASN, geolocation, proxy indicators, and risk score.

- **references**:
> - https://lamisnetwork.com/community.html
> - https://docs.lamisnetwork.com

- **requirements**:
>A Lamis Network API Key

-----

#### [LastInfoSec](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastinfosec.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `lastinfosec`

Retrieve LastInfoSec STIX 2.1 intelligence and convert it to MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastinfosec.py)] · [Guide](expansion/lastinfosec.md)

- **features**:
>Posts {value: observable} to /stix21/search/ at url (default https://api.client.lastinfosec.com/v2). The legacy API requires api_key in query parameters; configure proxy and access-log redaction accordingly. HTTP 422 means no match. Converts all returned message bundles up to max_results (default 25, 1-100), preserving relationships and markings with misp-stix and indicating partial conversions. Requires a working legacy LastInfoSec endpoint and subscription.

- **config**:
> - apikey
> - url
> - max_results

- **input**:
>md5, sha1, sha256, ip-src, ip-dst, domain, hostname, url MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://api.client.lastinfosec.com/v2/

- **requirements**:
> - requests
> - misp-stix

-----

#### [Lastline Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_query.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `lastline_query`

<img src=logos/lastline.png height=60>

Deprecation notice: this module will be deprecated by December 2021, please use vmware_nsx module.

Query Lastline with an analysis link and parse the report into MISP attributes and objects.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_query.py)]

- **features**:
>The module requires a Lastline Portal `username` and `password`.
>The module uses the new format and it is able to return MISP attributes and objects.
>The module returns the same results as the [lastline_import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/lastline_import.py) import module.

- **config**:
> - username
> - password
> - verify_ssl

- **input**:
>Link to a Lastline analysis.

- **output**:
>MISP attributes and objects parsed from the analysis report.

- **references**:
>https://www.lastline.com

-----

#### [Lastline Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `lastline_submit`

<img src=logos/lastline.png height=60>

Deprecation notice: this module will be deprecated by December 2021, please use vmware_nsx module.

Module to submit a file or URL to Lastline.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_submit.py)]

- **features**:
>The module requires a Lastline Analysis `api_token` and `key`.
>When the analysis is completed, it is possible to import the generated report by feeding the analysis link to the [lastline_query](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_query.py) module.

- **config**:
> - url
> - api_token
> - key

- **input**:
>File or URL to submit to Lastline.

- **output**:
>Link to the report generated by Lastline.

- **references**:
>https://www.lastline.com

-----

#### [LibreTranslate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/libretranslate.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `libretranslate`

Translate a MISP text attribute using a configured LibreTranslate instance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/libretranslate.py)] · [Guide](expansion/libretranslate.md)

- **features**:
>Set url to the LibreTranslate base URL and api_key if the instance requires one. Source language defaults to auto detection and target language defaults to en. The module sends the attribute value as plain text to the configured instance. See the [configuration guide](https://github.com/MISP/misp-modules/blob/main/documentation/expansion/libretranslate.md).

- **config**:
> - url
> - api_key
> - source_language
> - target_language

- **data-source**:
>external

- **input**:
>A text, comment, email-subject or email-body attribute with type, value and uuid.

- **output**:
>A translation object with a derived-from reference to the source attribute.

- **references**:
>https://docs.libretranslate.com/api/operations/translate/

- **requirements**:
> - Access to a LibreTranslate instance
> - requests (included in the minimal and all extras)

-----

#### [LOLDrivers Hash Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/loldrivers_hash.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `loldrivers_hash`

Look up a driver SHA-256 in a local copy of the LOLDrivers catalog.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/loldrivers_hash.py)] · [Guide](expansion/loldrivers_hash.md)

- **features**:
>Set LOLDRIVERS_CATALOG_PATH on the module server to the downloaded drivers.json. Replace the file atomically to refresh the index. Lookups run entirely offline.

- **input**:
>A SHA-256 attribute or a file object containing a SHA-256.

- **output**:
>Linked annotations with the exact hash, published driver names, classification and catalog record URL.

- **references**:
>https://www.loldrivers.io/

- **requirements**:
>A local copy of https://www.loldrivers.io/api/drivers.json

-----

#### [Lookyloo lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lookyloo.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `lookyloo`

Find Lookyloo captures by UUID or containing an IP, hostname, URL, resource hash or favicon hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lookyloo.py)] · [Guide](expansion/lookyloo.json)

- **features**:
>Pivot on existing captures using ip_info, hostname_info, url_info, hash_info and favicon_info. Optionally enrich matching captures, including native MISP export content. UUID attributes retrieve the specific capture directly. All new attributes use to_ids=false.

- **config**:
> - url
> - apikey
> - timeout
> - max_items
> - include_raw
> - include_cookies
> - include_favicons
> - include_extended
> - include_misp_export
> - include_contacts
> - limit
> - offset
> - hash_lookup
> - enrich_captures
> - max_captures

- **input**:
>IPv4/IPv6, domain, hostname, URL, SHA-512 or capture UUID attribute.

- **output**:
>Related lookyloo-capture objects and observed URL/file objects, with optional capture enrichment.

- **references**:
>https://lookyloo.circl.lu/doc/

- **requirements**:
> - requests
> - A Lookyloo instance; API key optional
> - lookyloo-capture object template (bundled)

-----

#### [Lookyloo capture](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lookyloo_capture.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `lookyloo_capture`

Enrich a Lookyloo capture link or UUID with observed resources and analysis context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lookyloo_capture.py)] · [Guide](expansion/lookyloo_capture.json)

- **features**:
>Retrieve capture metadata, status, redirects, IPs, hostnames, URLs, SHA-512 hashes, statistics, cached module results and comparables. Optional cookies, favicons, extended JSON, native MISP attributes, objects and attachments, and contact lookup. Links to screenshot and binary exports are returned.

- **config**:
> - url
> - apikey
> - timeout
> - max_items
> - include_raw
> - include_cookies
> - include_favicons
> - include_extended
> - include_misp_export
> - include_contacts

- **input**:
>Lookyloo /tree/<uuid> link or a text or uuid attribute containing a capture UUID.

- **output**:
>lookyloo-capture, url, file, image and optional cookie objects, contact attributes and native MISP content.

- **references**:
>https://lookyloo.circl.lu/doc/

- **requirements**:
> - requests
> - A Lookyloo instance; API key optional
> - lookyloo-capture object template (bundled)

-----

#### [Macaddress.io Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macaddress_io.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `macaddress_io`

<img src=logos/macaddress_io.png height=60>

MISP hover module for macaddress.io
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macaddress_io.py)]

- **features**:
>This module takes a MAC address attribute as input and queries macaddress.io for additional information.
>
>This information contains data about:
>- MAC address details
>- Vendor details
>- Block details

- **config**:
>api_key

- **input**:
>MAC address MISP attribute.

- **output**:
>Text containing information on the MAC address fetched from a query on macaddress.io.

- **references**:
> - https://macaddress.io/
> - https://github.com/CodeLineFi/maclookup-python

- **requirements**:
> - maclookup: macaddress.io python library
> - An access to the macaddress.io API (apikey)

-----

#### [macadress.com Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macadress_com.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `macadress_com`

<img src=logos/macadress_com.png height=60>

Module to access macadress.com API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macadress_com.py)]

- **features**:
>This module takes a MAC address attribute as input and queries macadress.com for additional information.
>
>This information contains data about:
>- Vendor identity (organization, OUI, matched registry prefix, country)
>- Device category inference
>- Virtualization/container-network detection
>- Special-use address classification (broadcast, multicast, VRRP, HSRP, STP, LACP, 802.1X, LLDP)
>- Randomization confidence (locally administered / SLAP quadrant signals)

- **config**:
>api_key

- **input**:
>A MAC address.

- **output**:
>Additional information about the MAC address.

- **references**:
> - https://macadress.com/
> - https://macadress.com/docs

- **requirements**:
>An access to the macadress.com API (apikey)

-----

#### [Macvendors Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macvendors.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `macvendors`

<img src=logos/macvendors.png height=60>

Module to access Macvendors API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macvendors.py)]

- **features**:
>The module takes a MAC address as input and queries macvendors.com for some information about it. The API returns the name of the vendor related to the address.

- **config**:
>user-agent

- **input**:
>A MAC address.

- **output**:
>Additional information about the MAC address.

- **references**:
> - https://macvendors.com/
> - https://macvendors.com/api

-----

#### [MalBeacon](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malbeacon.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `malbeacon`

Retrieve MalBeacon C2 and actor infrastructure observations.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malbeacon.py)] · [Guide](expansion/malbeacon.md)

- **features**:
>Uses GET /v1/c2/c2/{value} with X-Api-Key authentication. max_results defaults to 25 (1-100). Beacon records retain timestamps, provider context, tags and user agents in referenced annotations; actor IPs, hostnames and C2 domains become pivotable attributes.

- **config**:
> - apikey
> - max_results

- **input**:
>domain, hostname, ip-src, ip-dst MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://malbeacon.com/

- **requirements**:
>requests

-----

#### [Malpedia lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malpedia.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `malpedia`

Search Malpedia families and actors, or expand a sample hash or Malpedia record URL.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malpedia.py)] · [Guide](expansion/malpedia.json)

- **features**:
>Query family and actor names or aliases, canonical family IDs, Malpedia record URLs, and MD5/SHA-256 hashes. Return related malware, intrusion-set and file objects with source links. Optionally fetch family YARA rules with their TLP tags. Existing MISP object templates suffice. New attributes use to_ids=false. Configure apikey, timeout (default 30 seconds), max_results (default 5, maximum 20 per collection), and include_yara (default false). No sample binaries are downloaded.

- **config**:
> - apikey
> - timeout
> - max_results
> - include_yara

- **input**:
>Family/actor name, alias or ID, Malpedia details/actor URL, MD5 or SHA-256 attribute.

- **output**:
>MISP malware, intrusion-set, file and optional yara objects, reference links and actor attributions.

- **references**:
>https://malpedia.caad.fkie.fraunhofer.de/usage/api

- **requirements**:
> - requests
> - PyMISP
> - Optional Malpedia API token; required for sample hash lookups.

-----

#### [MalShare Upload](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malshare_upload.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `malshare_upload`

Module to push malware samples to MalShare
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malshare_upload.py)]

- **config**:
>malshare_apikey

- **requirements**:
>requests library

-----

#### [Maltiverse Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/maltiverse.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `maltiverse`

Look up existing Maltiverse threat intelligence by IP address, hostname, URL or sample hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/maltiverse.py)] · [Guide](expansion/maltiverse.md)

- **features**:
>Returns provider classification and separate source observations. DNS history yields domain-IP objects. URLs are queried by their SHA-256 checksum. apikey is an optional bearer token. max_results defaults to 25 source or resolution records per collection (1–100). Dates come from source sightings and DNS observations.

- **config**:
> - apikey
> - max_results

- **input**:
>An IP, domain, hostname, URL or MD5, SHA-1, SHA-256 or SHA-512 hash.

- **output**:
>Linked Maltiverse annotations, domain-IP objects and file objects when available.

- **references**:
>https://github.com/maltiverse/python-maltiverse

- **requirements**:
> - requests
> - pymisp

-----

#### [Malwagon Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malwagon.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `malwagon`

Look up a SHA256 digest in the Malwagon sandbox and return the scans it already has for it.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malwagon.py)]

- **features**:
>The module takes a sha256 or filename|sha256 attribute and asks Malwagon which analyses it already holds for that digest. The lookup is free and answers immediately, so it is safe to use on hover: no sample leaves the MISP instance and no detonation quota is spent. Only the digest is sent.
>
>Each analysis comes back as a sandbox-report object carrying the verdict, the score and a permalink to the report, referenced from a file object for the sample. The verdict is translated into MISP's own vocabulary - a misp:threat-level tag, plus ioc:artifact-state where the verdict is conclusive - rather than being passed through as a vendor string.
>
>To detonate something Malwagon has never seen, use the Malwagon Submit module instead.

- **config**:
> - apikey
> - api_url
> - max_results

- **input**:
>A sha256 or filename|sha256 attribute.

- **output**:
>A file object for the sample and one sandbox-report object per Malwagon analysis, with the verdict expressed as MISP taxonomy tags.

- **references**:
> - https://malwagon.com
> - https://malwagon.com/docs/api
> - https://www.misp-project.org/taxonomies.html

- **requirements**:
>A Malwagon API key with the read scope.

-----

#### [Malwagon Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malwagon_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `malwagon_submit`

Detonate a sample or a URL in the Malwagon sandbox and return the analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malwagon_submit.py)]

- **features**:
>The module takes an attachment, malware-sample or url attribute and detonates it in the Malwagon sandbox. A malware-sample arrives zip-encrypted with the password infected and is unpacked before submission.
>
>A file is looked up by its SHA256 first. If Malwagon has already analysed that digest the existing analysis is returned, which is free, instant, and spends no detonation quota; set always_submit to force a fresh detonation instead. The module then polls the scan until it finishes or until poll_timeout seconds have passed, and returns what it has either way, so a long detonation gives back a permalink rather than an error.
>
>This module submits the sample itself to a third party, so it is deliberately expansion-only and never runs on hover. Submission is blocked when the attribute carries a TLP tag more restrictive than max_tlp, and scans are created private unless private is set to false.
>
>The sandbox image is chosen by the platform from the sample; on the free and community tiers the analysis virtual machine has no internet access at all, which is structural rather than a quota, so network-dependent samples will look inert there.

- **config**:
> - apikey
> - api_url
> - max_tlp
> - private
> - internet
> - poll_timeout
> - always_submit

- **input**:
>An attachment, malware-sample or url attribute.

- **output**:
>A file object for the sample and a sandbox-report object for the Malwagon analysis, with the verdict expressed as MISP taxonomy tags.

- **references**:
> - https://malwagon.com
> - https://malwagon.com/docs/api
> - https://www.misp-project.org/taxonomies.html

- **requirements**:
>A Malwagon API key with the submit scope.

-----

#### [Malware Bazaar Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malwarebazaar.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `malwarebazaar`

Query Malware Bazaar to get additional information about the input hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malwarebazaar.py)]

- **features**:
>The module takes a hash attribute as input and queries MALWAREbazaar's API to fetch additional data about it. The result, if the payload is known on the databases, is at least one file object describing the file the input hash is related to.
>
>The module is using the new format of modules able to return object since the result is one or multiple MISP object(s).

- **config**:
>auth_key

- **input**:
>A hash attribute (md5, sha1 or sha256).

- **output**:
>File object(s) related to the input attribute found on MALWAREbazaar databases.

- **references**:
>https://bazaar.abuse.ch/

-----

#### [Manalyze](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/manalyze.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `manalyze`

Analyze PE attachments and malware samples with a local Manalyze installation.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/manalyze.py)] · [Guide](expansion/manalyze.md)

- **features**:
>Runs local static analysis using an explicit set of offline plugins. Returns a file object, one malware-analysis object per plugin verdict, and an annotation containing the complete JSON report. Supports MISP malware-sample ZIPs with password infected. Configuration: binary (default manalyze), timeout (default 60 seconds, 1-300), max_size_mb (default 25, 1-100).

- **config**:
> - binary
> - timeout
> - max_size_mb

- **input**:
>An attachment or malware-sample attribute with base64 data, type, value and uuid.

- **output**:
>Linked file, malware-analysis and annotation objects in misp_standard format.

- **references**:
> - https://github.com/JusticeRage/Manalyze
> - https://docs.manalyzer.org/en/latest/

- **requirements**:
>Manalyze executable and its rules/plugins installed on the module server

-----

#### [McAfee MVISION Insights Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mcafee_insights_enrich.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `mcafee_insights_enrich`

Lookup McAfee MVISION Insights Details
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mcafee_insights_enrich.py)]

- **features**:
>

- **config**:
> - api_key
> - client_id
> - client_secret

-----

#### [OPSWAT MetaDefender](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/metadefender.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `metadefender`

Retrieve MetaDefender reports and reputation or submit an attachment for analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/metadefender.py)] · [Guide](expansion/metadefender.md)

- **features**:
>Cloud and Core support report lookups by hash or data ID. Cloud also supports IP, domain and URL reputation. File submission requires submit=true and returns a receipt. A server-configured Core API root and an optional Cloud sample-sharing setting are supported.

- **config**:
> - apikey
> - backend
> - submit
> - cloud_sample_sharing

- **input**:
>An MD5, SHA-1, SHA-256, IP, domain, URL, attachment or text attribute containing a data ID.

- **output**:
>Linked sandbox-report, file and reputation annotation objects.

- **references**:
> - https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4/ref
> - https://www.opswat.com/docs/mdcore/operating

- **requirements**:
> - requests
> - pymisp
> - MetaDefender API key

-----

#### [Metras Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/metras.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `metras`

Enrich file hashes and IP addresses with Metras EDR inventory and fleet context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/metras.py)] · [Guide](expansion/metras.md)

- **features**:
>url defaults to https://api.metras.sa/api. Uses X-API-KEY authentication. Hash lookups query binary details (MD5) or binary inventory (SHA-1/SHA-256). IP lookups query EDR alerts and endpoint inventory. max_results defaults to 25 (1-100). Results retain binary metadata, alert context and fleet hostnames; additional pages are reported as truncated.

- **config**:
> - apikey
> - url
> - max_results

- **input**:
>md5, sha1, sha256, ip-src, ip-dst MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://metras.sa/

- **requirements**:
>requests

-----

#### [Microsoft Graph Defender Alert](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_alert.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents) · **Module** `microsoft_graph_alert`

Retrieve a Defender alert and its evidence by Graph alert ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_alert.py)] · [Guide](expansion/microsoft_graph_alert.md)

- **features**:
>Run the expansion on a text attribute containing the Graph alert ID from alerts_v2. The ID can come from an incident’s linked edr-report. The result links the alert to up to 100 evidence entries. Supported evidence covers devices, files, processes, IPs, DNS, URLs, accounts, mailboxes, messages and registry keys or values.

- **config**:
> - token
> - tenant_id
> - client_id
> - client_secret

- **input**:
>text

- **output**:
>Linked MISP objects using the following templates: edr-report, device, file, process, ip-port, domain-ip, url, user-account, registry-key, email.

- **references**:
> - https://learn.microsoft.com/en-us/graph/api/security-alert-get?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/graph/api/resources/security-alertevidence?view=graph-rest-1.0

- **requirements**:
> - requests
> - pymisp
> - Microsoft Graph SecurityAlert.Read.All

-----

#### [Microsoft Graph Threat Intelligence Article](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_article.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `microsoft_graph_article`

Retrieve a Microsoft threat intelligence article and its indicators or search by a single term.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_article.py)] · [Guide](expansion/microsoft_graph_article.md)

- **features**:
>Use a text attribute containing the Graph article ID for a report and up to 50 indicators from the first page. A malware-type, domain or hostname attribute runs a single-term search and returns up to ten report summaries. The report comment includes the ID for a subsequent lookup.

- **config**:
> - token
> - tenant_id
> - client_id
> - client_secret

- **input**:
>text, malware-type, domain, hostname

- **output**:
>Linked MISP objects using the following templates: report, domain-ip, file, url, annotation.

- **references**:
> - https://learn.microsoft.com/en-us/graph/api/security-article-get?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/graph/api/security-article-list-indicators?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/graph/api/security-threatintelligence-list-articles?view=graph-rest-1.0

- **requirements**:
> - requests
> - pymisp
> - Microsoft Graph ThreatIntelligence.Read.All

-----

#### [Microsoft Graph TLS Certificate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_certificate.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys) · **Module** `microsoft_graph_certificate`

Find a TLS certificate by its SHA-1 fingerprint in Microsoft Threat Intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_certificate.py)] · [Guide](expansion/microsoft_graph_certificate.md)

- **features**:
>Run the expansion on an x509-fingerprint-sha1 attribute. Graph searches for the exact SHA-1. The module checks the returned digest and maps the serial number, issuer, subject, alternative DNS names, IP addresses and validity dates to an x509 object.

- **config**:
> - token
> - tenant_id
> - client_id
> - client_secret

- **input**:
>x509-fingerprint-sha1

- **output**:
>Linked MISP objects using the following templates: x509.

- **references**:
>https://learn.microsoft.com/en-us/graph/api/security-threatintelligence-list-sslcertificates?view=graph-rest-1.0

- **requirements**:
> - requests
> - pymisp
> - Microsoft Graph ThreatIntelligence.Read.All

-----

#### [Microsoft Graph Defender Incident](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_incident.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management) · **Module** `microsoft_graph_incident`

Retrieve a Defender incident with its related alerts by Graph incident ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_incident.py)] · [Guide](expansion/microsoft_graph_incident.md)

- **features**:
>Run the expansion on a text attribute containing a Graph incident ID. The module requests $expand=alerts and links the incident to up to 100 returned edr-report objects. Each report includes its Graph alert ID. A comment flags additional results. No further pages or alert evidence are fetched.

- **config**:
> - token
> - tenant_id
> - client_id
> - client_secret

- **input**:
>text

- **output**:
>Linked MISP objects using the following templates: incident, edr-report.

- **references**:
> - https://learn.microsoft.com/en-us/graph/api/security-incident-get?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/graph/api/resources/security-incident?view=graph-rest-1.0

- **requirements**:
> - requests
> - pymisp
> - Microsoft Graph SecurityIncident.Read.All

-----

#### [Microsoft Graph Threat Intelligence Profile](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_profile.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `microsoft_graph_profile`

Retrieve an actor or tool profile and its indicators or search by actor name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_graph_profile.py)] · [Guide](expansion/microsoft_graph_profile.md)

- **features**:
>Use a text attribute containing the Graph intelligence profile ID for a profile and up to 50 indicators from the first page. A threat-actor attribute searches for actor profiles and returns up to ten matches. The object comment includes the ID for a subsequent lookup.

- **config**:
> - token
> - tenant_id
> - client_id
> - client_secret

- **input**:
>text, threat-actor

- **output**:
>Linked MISP objects using the following templates: intrusion-set, software, report, domain-ip, file, url, annotation.

- **references**:
> - https://learn.microsoft.com/en-us/graph/api/security-intelligenceprofile-get?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/graph/api/security-intelligenceprofile-list-indicators?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/graph/api/security-threatintelligence-list-intelprofiles?view=graph-rest-1.0

- **requirements**:
> - requests
> - pymisp
> - Microsoft Graph ThreatIntelligence.Read.All

-----

#### [Microsoft Graph Threat Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_threat_intelligence.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `microsoft_threat_intelligence`

Enrich an IP address or hostname using Microsoft Graph threat intelligence host records.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/microsoft_threat_intelligence.py)] · [Guide](expansion/microsoft_threat_intelligence.md)

- **features**:
>Supports passive DNS, hostname reputation, WHOIS, host pairs, components, cookies, trackers and SSL certificate observations through Microsoft Graph v1.0.

- **config**:
> - token
> - tenant_id
> - client_id
> - client_secret
> - mode
> - max_results
> - record_type

- **input**:
>A domain, hostname, IPv4 address or IPv6 address.

- **output**:
>Linked passive-dns, whois, x509 or annotation objects.

- **references**:
>https://learn.microsoft.com/graph/api/resources/security-threatintelligence-overview

- **requirements**:
> - requests
> - pymisp
> - Microsoft Graph ThreatIntelligence.Read.All

-----

#### [GeoIP Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mmdb_lookup.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `mmdb_lookup`

<img src=logos/circl.png height=60>

A hover and expansion module to enrich an ip with geolocation and ASN information from an mmdb server instance, such as CIRCL's ip.circl.lu.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mmdb_lookup.py)]

- **features**:
>The module takes an IP address related attribute as input.
> It queries the public CIRCL.lu mmdb-server instance, available at ip.circl.lu, by default. The module can be configured with a custom mmdb server url if required.
> It is also possible to filter results on 1 db_source by configuring db_source_filter.

- **config**:
> - custom_API
> - db_source_filter
> - max_country_info_qt

- **input**:
>An IP address attribute (for example ip-src or ip-src|port).

- **output**:
>Geolocation and asn objects.

- **references**:
> - https://data.public.lu/fr/datasets/geo-open-ip-address-geolocation-per-country-in-mmdb-format/
> - https://github.com/adulau/mmdb-server

-----

#### [mnemonic PassiveDNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mnemonic_pdns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `mnemonic_pdns`

Look up historical DNS answers for a hostname or IP address in mnemonic PassiveDNS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mnemonic_pdns.py)] · [Guide](expansion/mnemonic_pdns.md)

- **features**:
>Historical query and answer pairs become passive-dns objects. An optional Argus API key selects authorized private data. The public dataset is selected when the key is blank. max_results defaults to 25 (1-100). Provider observation timestamps are Unix milliseconds. Zero and missing timestamps leave the corresponding observation bound unset.

- **config**:
> - apikey
> - max_results

- **input**:
>A domain, hostname, ip-src or ip-dst attribute.

- **output**:
>Linked passive-dns objects with provider timestamps and observation counts when available.

- **references**:
>https://docs.mnemonic.no/service-integration-guides/passivedns/docs/public/01-public_api.html

- **requirements**:
> - requests
> - pymisp

-----

#### [MobSF](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mobsf.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `mobsf`

Submit mobile applications to MobSF or retrieve static analysis reports by MD5.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mobsf.py)] · [Guide](expansion/mobsf.md)

- **features**:
>Supports Android, iOS and Windows packages accepted by the configured MobSF instance. MD5 retrieves an existing report without starting analysis. Attachments and unpacked MISP malware samples are uploaded and scanned once. Queued scans return a receipt; expand the MD5 later to retrieve results. Uses existing sandbox-report, file, android-app and software templates. See documentation/expansion/mobsf.md.

- **config**:
> - url
> - apikey
> - timeout
> - max_size_mb

- **input**:
>An MD5 attribute, attachment or malware-sample with base64 data.

- **output**:
>Referenced analysis and application objects, with extracted network attributes and the full JSON report.

- **references**:
>https://github.com/MobSF/Mobile-Security-Framework-MobSF

- **requirements**:
> - requests
> - Access to a MobSF instance and its API key

-----

#### [MODAT Magnify](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/modat.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `modat`

Enrich internet infrastructure using MODAT Magnify host, service and DNS observations.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/modat.py)] · [Guide](expansion/modat.json)

- **features**:
>Typed service and DNS observations linked to existing MISP infrastructure objects.

- **config**:
> - apikey
> - max_results
> - page_size
> - timeout
> - include_dns
> - reverse_dns

- **input**:
>IPs, domains, network composites, certificate/SSH fingerprints, web hashes and CVEs.

- **output**:
>MISP objects and source JSON attachments; discovered attributes have to_ids disabled.

- **references**:
> - https://api.magnify.modat.io/docs
> - https://magnify.modat.io/docs

- **requirements**:
> - requests
> - PyMISP
> - MODAT Magnify API key
> - Install the bundled modat-service and modat-dns-record object templates in MISP

-----

#### [MWDB Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mwdb.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `mwdb`

Module to push malware samples to a MWDB instance
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mwdb.py)] · [Guide](expansion/mwdb.md)

- **features**:
>Uploads an attachment or unpacked MISP malware sample to MWDB using an API key. Optionally forwards event and attribute tags, the attribute comment and the MISP event ID. Returns a link to the uploaded sample. mwdb_url accepts an instance URL or an API URL ending in /api/. Boolean settings accept true/false, yes/no, on/off and 1/0. mwdb_public defaults to true for compatibility; set it to false to use normal instance sharing. See documentation/expansion/mwdb.md for configuration.

- **config**:
> - mwdb_apikey
> - mwdb_url
> - mwdb_misp_attribute
> - mwdb_public
> - include_tags_event
> - include_tags_attribute

- **input**:
>Attachment or malware sample

- **output**:
>Link attribute pointing to the uploaded MWDB sample

- **references**:
>https://mwdb.readthedocs.io/en/latest/user-guide/8-REST-and-mwdblib.html

- **requirements**:
> - mwdblib>=4.0.0 and MWDB Core>=2.6.0
> - Optional keys.py file for MISP event and attribute tags
> - Optional MWDB attribute key configured in mwdb_misp_attribute

-----

#### [MWDB Query](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mwdb_query.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `mwdb_query`

Query an MWDB instance for an existing file by hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mwdb_query.py)] · [Guide](expansion/mwdb_query.md)

- **features**:
>Looks up MD5, SHA-1, SHA-256 or SHA-512 using GET /file/{hash} with Bearer authentication. Reuses the MWDB Submit configuration names mwdb_apikey and mwdb_url (the API base URL ending in /api/). Returns a file object, a sample link and an annotation containing MWDB tags, file type and upload time. Tags remain contextual data rather than being applied as MISP tags. No samples are uploaded or downloaded.

- **config**:
> - mwdb_apikey
> - mwdb_url

- **input**:
>md5, sha1, sha256 or sha512 MISP attribute.

- **output**:
>File metadata, MWDB context and a link to the sample.

- **references**:
>https://mwdb.readthedocs.io/

- **requirements**:
>requests

-----

#### [Mylnikov Wi-Fi Geolocation](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mylnikov.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `mylnikov`

Query the open Mylnikov dataset for an existing Wi-Fi access point BSSID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mylnikov.py)] · [Guide](expansion/mylnikov.md)

- **features**:
>Sends one complete BSSID with data=open. Estimates can be stale or imprecise. An unlisted access point returns an annotation. Review sharing permissions for both the identifier and location.

- **input**:
>mac-address

- **output**:
>Returns a geolocation estimate with an optional accuracy radius in kilometers.

- **references**:
>https://www.mylnikov.org/

- **requirements**:
> - requests
> - pymisp

-----

#### [n8n Data Table Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/n8n_data_table_lookup.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `n8n_data_table_lookup`

Find an observable in a selected n8n Data Table string column using the public REST API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/n8n_data_table_lookup.py)] · [Guide](expansion/n8n_data_table_lookup.md)

- **features**:
>Validates the configured column and queries one bounded row page with a literal equality filter. Preserves the source attribute and attaches matched rows in a referenced non-IDS annotation. Reports cursor truncation without following provider links or running any workflow. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/n8n_data_table_lookup.md.

- **config**:
> - url
> - api_key
> - data_table_id
> - column
> - limit
> - timeout

- **data-source**:
>external

- **input**:
>A supported observable or text attribute with a UUID and non-empty string value.

- **output**:
>Original attribute and a non-IDS annotation with matching Data Table rows and completeness.

- **references**:
> - https://docs.n8n.io/connect/n8n-api
> - https://docs.n8n.io/connect/n8n-api/authentication
> - https://docs.n8n.io/connect/n8n-api/data-table

- **requirements**:
>n8n public API with Data Tables endpoints; dataTableColumn:read and dataTableRow:read access.

-----

#### [Nano XNO Wallet](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/nano_wallet.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance) · **Module** `nano_wallet`

Retrieve aggregate Nano address statistics from a public Nano RPC node.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/nano_wallet.py)] · [Guide](expansion/nano_wallet.md)

- **features**:
>Queries the public Nano.to RPC endpoint with account_info and account_history for a nano_ or legacy xrb_ address. The address checksum is verified locally before any request. No API key is needed. Only submit values you are authorized to share with this provider.

- **input**:
>A text attribute containing a Nano (XNO) address.

- **output**:
>Returns a coin-address object with the address, XNO symbol, balance in XNO, block count and activity dates.

- **references**:
> - https://docs.nano.org/commands/rpc-protocol/
> - https://nano.org

- **requirements**:
> - requests
> - pymisp

-----

#### [NERD IP Reputation](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/nerd.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `nerd`

Look up IPv4 reputation in the Network Entity Reputation Database.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/nerd.py)] · [Guide](expansion/nerd.md)

- **features**:
>Returns reputation, network, blacklist and tag context. Full mode also includes the provider's latest recorded activity when available.

- **config**:
> - apikey
> - mode

- **input**:
>An IPv4 address.

- **output**:
>A linked reputation annotation and a domain-ip object for a returned hostname.

- **references**:
>https://github.com/CESNET/NERD

- **requirements**:
> - requests
> - pymisp
> - NERD API key

-----

#### [NetAPI Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/netapi.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `netapi`

<img src=logos/netapi.png height=60>

Check a domain, hostname, URL or IP address against the NetAPI compromised feeds and get the domain's position in the NetAPI Top 1M.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/netapi.py)]

- **features**:
>The module takes a domain, hostname, URL (by its host) or IP address attribute and queries the free compromised-check method of the NetAPI JSON API.
>
>For a domain or hostname it says whether the value, or the registered domain a hostname belongs to, is in the NetAPI feed of hosts that public threat feeds report for malware or phishing: listed now (seen within the last 24 hours), listed in the past only, or never listed, with the first and last seen dates, the reporting feed and the registrar of the domain. A second free method, domain-rank, gives the position of the registered domain in the NetAPI Top 1M, a daily popularity ranking: a top-ranked domain in the feed is more likely a compromised legitimate site than infrastructure set up by the attacker.
>
>For an IP address it checks the NetAPI compromised IP feed, the IPv4 addresses that attacked the sensors of NetAPI Nightwatch, NetAPI's own honeypot network: listed now (seen within the last 48 hours), listed in the past only, or never listed, with the first seen date, the time of the last attack and the type of attack. Private, loopback and reserved addresses are not sent.
>
>The answer is a reputation object linked to the queried attribute: classification malicious when the value is listed now, suspicious when only its registered domain is, and unknown when it is listed in the past only or never (the feed holds no opinion on a value it does not list), with the first and last seen dates, a link to the NetAPI domain or IP lookup and the details (for a domain also the Top 1M rank) in its text.
>
>No API key is required. An optional NetAPI API token only raises the request limits (30 requests a minute and 1,000 a day per IP address without one). Only the queried indicator leaves the MISP instance.

- **config**:
> - api_token
> - api_url

- **input**:
>A domain, hostname, URL or IP address.

- **output**:
>A reputation object with the feed listing and, for a domain, the Top 1M rank.

- **references**:
> - https://netapi.com/compromised-urls/
> - https://netapi.com/compromised-ips/
> - https://netapi.com/top-1-mln-websites/
> - https://netapi.com/help/api/#json-api

-----

#### [Netlas Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/netlas.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `netlas`

Retrieve DNS, TLS certificate, and service observations for an exact indicator from Netlas.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/netlas.py)] · [Guide](expansion/netlas.md)

- **features**:
>Searches one page of stored public observations per applicable collection. Builds ip-port, dns-record, x509, and annotation objects with to_ids disabled. The annotation records coverage and partial errors.

- **config**:
>{'api_key': 'Required Netlas Bearer API key.', 'max_results': 'Maximum output per observation type (1–20, default 10).'}

- **data-source**:
>external

- **input**:
>An IP, domain, hostname, or X.509 SHA-256, SHA-1, or MD5 fingerprint attribute.

- **output**:
>Template-backed MISP objects that reference the original attribute.

- **references**:
>https://docs.netlas.io/api-reference/

- **requirements**:
> - requests
> - Netlas API key

-----

#### [NeutrinoAPI IP Blocklist](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/neutrino.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `neutrino`

Enrich public IP addresses with NeutrinoAPI blocklist categories, detection flags, timestamps and sensor context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/neutrino.py)] · [Guide](expansion/neutrino.md)

- **features**:
>Requires `user_id` and `api_key`, sent in HTTP headers to the IP Blocklist API. Set `vpn_lookup` to true to include public VPN providers (default false). Returns a referenced annotation with the listing status, categories, flags, first/last seen times, counts and sensor details. Missing flags remain unknown; is-vpn is only included when VPN lookup was requested. An unlisted address is not declared benign. All enrichment has to_ids disabled. Supports public IPv4 and IPv6 addresses.

- **config**:
> - user_id
> - api_key
> - vpn_lookup

- **input**:
>ip-src, ip-dst MISP attribute.

- **output**:
>A referenced annotation containing IP blocklist intelligence.

- **references**:
>https://www.neutrinoapi.com/api/ip-blocklist/

- **requirements**:
> - requests
> - NeutrinoAPI user ID and API key

-----

#### [OCR Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ocr_enrich.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `ocr_enrich`

Module to process some optical character recognition on pictures.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ocr_enrich.py)]

- **features**:
>The module takes an attachment attributes as input and process some optical character recognition on it. The text found is then passed to the Freetext importer to extract potential IoCs.

- **input**:
>A picture attachment.

- **output**:
>Text and freetext fetched from the input picture.

- **requirements**:
>cv2: The OpenCV python library.

-----

#### [ODS Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ods_enrich.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `ods_enrich`

<img src=logos/ods.png height=60>

Module to extract freetext from a .ods document.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ods_enrich.py)]

- **features**:
>The module reads the text contained in a .ods document. The result is passed to the freetext import parser so IoCs can be extracted out of it.

- **input**:
>Attachment attribute containing a .ods document.

- **output**:
>Text and freetext parsed from the document.

- **requirements**:
> - ezodf: Python package to create/manipulate OpenDocumentFormat files.
> - pandas_ods_reader: Python library to read in ODS files.

-----

#### [ODT Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/odt_enrich.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `odt_enrich`

<img src=logos/odt.png height=60>

Module to extract freetext from a .odt document.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/odt_enrich.py)]

- **features**:
>The module reads the text contained in a .odt document. The result is passed to the freetext import parser so IoCs can be extracted out of it.

- **input**:
>Attachment attribute containing a .odt document.

- **output**:
>Text and freetext parsed from the document.

- **requirements**:
>ODT reader python library.

-----

#### [Offensive Agency Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/offensive_agency_lookup.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `offensive_agency_lookup`

Look up an IP address in Offensive Agency's ONYPHE observations.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/offensive_agency_lookup.py)] · [Guide](expansion/offensive_agency_lookup.md)

- **data-source**:
>external

- **input**:
>An ip-src or ip-dst attribute.

- **output**:
>A dated observation, related domain-ip and ip-port objects, and the original host JSON.

- **references**:
> - https://www.offensive.agency/
> - https://www.offensive.agency/about

- **requirements**:
> - requests
> - PyMISP

-----

#### [Ollama Image Analysis](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ollama_image_analysis.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `ollama_image_analysis`

Describe an image or transcribe its visible text using an Ollama vision model.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ollama_image_analysis.py)] · [Guide](expansion/ollama_image_analysis.md)

- **features**:
>Defaults to ornith-1.5:9b and description mode. Set mode to ocr for transcription or both for a combined result. The module sends the image bytes to the server configured in MISP_OLLAMA_URL. See the [setup guide](https://github.com/MISP/misp-modules/blob/main/documentation/expansion/ollama_image_analysis.md).

- **config**:
> - model
> - mode
> - timeout

- **data-source**:
>external

- **input**:
>A PNG, JPEG or WebP attachment with base64 data.

- **output**:
>An image-analysis object linked to the source attachment.

- **references**:
> - https://docs.ollama.com/capabilities/vision
> - https://ollama.com/library/ornith-1.5

- **requirements**:
> - A reachable Ollama instance with a vision model
> - Pillow and requests

-----

#### [Onion Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onion_lookup.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `onion_lookup`

<img src=logos/onion.png height=60>

MISP module using the MISP standard. Uses the onion-lookup service to get information about an onion.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onion_lookup.py)]

- **references**:
>https://onion.ail-project.org/

-----

#### [Onyphe Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `onyphe`

<img src=logos/onyphe.jpg height=60>

Module to process a query on Onyphe.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe.py)] · [Guide](expansion/onyphe.md)

- **features**:
>Enriches IPs and hostnames using ctiscan Search and domains using riskscan/vulnscan Search. Uses category-specific field names and returns service observations, endpoints, certificates and CVEs. Set mode=summary to keep the legacy Summary lookup, which does not return ctiscan/ctiurl. Install the bundled onyphe-service template in MISP for Search results.

- **config**:
> - apikey
> - mode
> - limit
> - timeout
> - since

- **input**:
>An IP, domain, hostname, URL, CPE or X.509 fingerprint MISP attribute.

- **output**:
>MISP attributes fetched from the Onyphe query.

- **references**:
> - https://www.onyphe.io/
> - https://github.com/onyphe/pyonyphe
> - https://github.com/onyphe/material/tree/master/openapi

- **requirements**:
> - pyonyphe python library, version 3.1.0 or later
> - An access to the Onyphe API (apikey)

-----

#### [Onyphe Full Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe_full.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `onyphe_full`

<img src=logos/onyphe.jpg height=60>

Module to process a full query on Onyphe.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe_full.py)]

- **features**:
>Searches the layered ctiscan/ctiurl and flat riskscan/vulnscan/datascan models, plus legacy CTI categories. Returns observed services, endpoints, certificates and CVE identifiers with source verdicts and JSON. Subscription-denied categories are reported as partial results. Search covers 30 days by default and is bounded to 10,000 results per category. Install the bundled onyphe-service template in MISP.

- **config**:
> - apikey
> - limit
> - categories
> - timeout
> - since

- **input**:
>An IP, domain, hostname, URL, CPE or X.509 fingerprint MISP attribute.

- **output**:
>MISP attributes and objects fetched from the Onyphe queries.

- **references**:
> - https://www.onyphe.io/
> - https://github.com/onyphe/pyonyphe
> - https://github.com/onyphe/material/tree/master/openapi

- **requirements**:
> - pyonyphe python library, version 3.1.0 or later
> - An access to the Onyphe API (apikey)

-----

#### [OpenCorporates Company Search](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/opencorporates.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `opencorporates`

Find candidate company registrations for an organization name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/opencorporates.py)] · [Guide](expansion/opencorporates.md)

- **features**:
>Queries OpenCorporates once with the organization name. Treat search results as candidates requiring review. No officer or contact data is imported. The API token travels in the query string so HTTP debug logs may contain it.

- **config**:
>api_token

- **input**:
>target-org, whois-registrant-org

- **output**:
>Returns a linked annotation listing up to five company names, jurisdictions, registration numbers and current statuses.

- **references**:
>https://api.opencorporates.com/documentation/API-Reference

- **requirements**:
> - requests
> - pymisp
> - OpenCorporates Company Search credentials

-----

#### [OpenCTI Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/opencti.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `opencti`

Query an OpenCTI instance for exact observable matches and their context and source references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/opencti.py)]

- **features**:
>Read-only GraphQL lookup using OpenCTI's FilterGroup API (OpenCTI 5.12 or later). Set url to the instance base URL (optionally ending in /graphql) and token to its API token. max_results defaults to 20 (1-100) and timeout to 30 seconds (1-120). Domains and IPs are normalized; file hashes, including filename|hash attributes, are matched against the specific hash algorithm. Results contain text context (description, score, author, labels, markings and timestamps), links to OpenCTI and external references. Imported attributes have to_ids=false; TLP markings are retained as tags and other markings as text. Custom markings and OpenCTI access controls are not translated into MISP sharing restrictions. No data is written to OpenCTI and no relationship traversal or synchronization is performed. A result cap notice is returned when more matches are available. No matches produce an empty Attribute list.

- **config**:
> - url
> - token
> - max_results
> - timeout

- **input**:
>A domain, hostname, IP address, URL, email address or file hash (including filename|hash).

- **output**:
>MISP text and link attributes with provenance and TLP tags.

- **references**:
>https://docs.opencti.io/latest/reference/api/

- **requirements**:
> - requests
> - An OpenCTI instance and an API token with knowledge read access.

-----

#### [OpenCVE Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/opencve.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `opencve`

Enrich a CVE identifier using the OpenCVE v2 catalog API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/opencve.py)] · [Guide](expansion/opencve.md)

- **features**:
>Returns a vulnerability object, associated weakness objects and an annotation for provider metrics, vendors and products. Creation and update dates stay in their matching MISP relations. The server may set OPENCVE_API_URL for a self-hosted v2 instance.

- **config**:
>apikey

- **input**:
>A vulnerability attribute containing a CVE identifier.

- **output**:
>Linked vulnerability, weakness and annotation objects.

- **references**:
>https://docs.opencve.io/api/

- **requirements**:
> - requests
> - pymisp
> - OpenCVE Organization API token

-----

#### [Orange Cyberdefense Datalake](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/orange_cyberdefense.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `orange_cyberdefense`

Look up indicators in the Orange Cyberdefense Datalake API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/orange_cyberdefense.py)] · [Guide](expansion/orange_cyberdefense.md)

- **features**:
>Queries the documented v3/mrti/threats/lookup endpoint using a long-term token in the Authorization header and requests JSON. IPs, domains and hashes are normalized before exact lookup. Scores, whitelisting, classifications, source evidence and other returned context remain in a referenced annotation; scores do not automatically change MISP IDS flags.

- **config**:
>token

- **input**:
>domain, hostname, ip-src, ip-dst, url, md5, sha1, sha256, email-src, email-dst MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
> - https://datalake.cert.orangecyberdefense.com/
> - https://github.com/cert-orangecyberdefense/datalake

- **requirements**:
>requests

-----

#### [Orion Malware](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/orion_malware.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `orion_malware`

Retrieve existing Orion Malware reports by file hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/orion_malware.py)] · [Guide](expansion/orion_malware.md)

- **features**:
>Set url to the Orion Malware HTTPS server. Uses apikey header authentication and POST /orion/api/v4.0/search with an exact hash, then GET /orion/api/v4.0/filereports/{id}. max_results defaults to 25 (1-100). Returns full report context and report links; samples are not uploaded and incomplete jobs are not polled.

- **config**:
> - apikey
> - url
> - max_results

- **input**:
>md5, sha1, sha256 MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://orion-malware.com/

- **requirements**:
>requests

-----

#### [OSINT Industries](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/osint_industries.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `osint_industries`

Find OSINT Industries account and identity context for an email, phone, username or wallet.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/osint_industries.py)] · [Guide](expansion/osint_industries.md)

- **features**:
>Uses POST /v2/request with api-key header authentication, exact_match=true and premium lookups disabled. Username attributes query the username selector; BTC addresses query wallet. max_results defaults to 25 (1-100). Module-level results retain provenance in annotations; registered accounts become user-account objects and valid profile URLs become links. Lookups can consume API credits.

- **config**:
> - apikey
> - max_results

- **input**:
>email-src, email-dst, phone-number, github-username, btc MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://docs.osint.industries/

- **requirements**:
>requests

-----

#### [OTI Labs Domain Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/otilabs.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `otilabs`

An expansion module for the OTI Labs Domain Intelligence API (https://oti-labs.com/domain-intelligence-api). One request returns WHOIS/RDAP registration, DNS records, the certificate the domain serves, live subdomains with their IP addresses and the SPF, DMARC and DKIM records.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/otilabs.py)]

- **features**:
>The module takes a domain or a hostname and queries the /lookup endpoint of the OTI Labs Domain Intelligence API.
>
>The response is mapped to a whois object (registrar, creation, update and expiry dates, nameservers), an x509 object (issuer, subject, serial number, validity dates, SANs), a dns-record object (MX, NS, TXT, SOA), a domain-ip object for the domain (A/AAAA records plus the SPF, DMARC and DKIM results as text) and one domain-ip object per live subdomain with its IP address. The number of subdomain objects is capped by the subdomain_limit setting (default 50).

- **config**:
> - apikey
> - subdomain_limit

- **input**:
>A domain or a hostname.

- **output**:
>whois, x509, dns-record and domain-ip objects describing the domain and its live subdomains.

- **references**:
> - https://oti-labs.com/domain-intelligence-api
> - https://github.com/osiris-technical-institute/domain-intelligence-api

- **requirements**:
>An OTI Labs key (oti_..., free at https://oti-labs.com/free-api-key with 1,000 requests a month) or a RapidAPI key subscribed to the OTI Labs Domain Intelligence API (the free plan includes 1,000 requests a month).

-----

#### [AlienVault OTX Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/otx.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `otx`

<img src=logos/otx.png height=60>

Module to get information from AlienVault OTX.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/otx.py)]

- **features**:
>This module takes a MISP attribute as input to query the OTX Alienvault API. The API returns then the result of the query with some types we map into compatible types we add as MISP attributes.

- **config**:
>apikey

- **input**:
>A MISP attribute included in the following list:
>- hostname
>- domain
>- ip-src
>- ip-dst
>- md5
>- sha1
>- sha256
>- sha512

- **output**:
>MISP attributes mapped from the result of the query on OTX, included in the following list:
>- domain
>- ip-src
>- ip-dst
>- text
>- md5
>- sha1
>- sha256
>- sha512
>- email

- **references**:
>https://www.alienvault.com/open-threat-exchange

- **requirements**:
>An access to the OTX API (apikey)

-----

#### [Outlook MSG Attachment Analysis](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/outlook_msg.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `outlook_msg`

Parse an Outlook MSG attachment already present in a MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/outlook_msg.py)] · [Guide](expansion/outlook_msg.md)

- **features**:
>Uses the same parsing and object mapping as Email Import. Preserves the original MSG, extracts email headers and attachments locally, and optionally extracts URLs and inline forwarded messages.

- **config**:
> - extract_urls
> - remove_subject_markers
> - extract_forwarded_emails

- **input**:
>An Outlook MSG attachment with a MISP UUID.

- **output**:
>An email object and linked MISP objects for attachments, URLs and forwards.

- **references**:
>https://github.com/TeamMsgExtractor/msg-extractor

- **requirements**:
> - pymisp
> - extract-msg

-----

#### [Palo Alto WildFire](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/paloalto_wildfire.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `paloalto_wildfire`

Retrieve WildFire verdicts and XML reports, or submit an attachment for analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/paloalto_wildfire.py)] · [Guide](expansion/paloalto_wildfire.md)

- **features**:
>url defaults to https://wildfire.paloaltonetworks.com/publicapi and can select a regional cloud or appliance. Hashes query get/verdict and get/report; unknown (-102) and pending (-100) verdicts remain distinct from benign verdicts. Attachment inputs submit raw base64-decoded bytes to submit/file and return the sample hash for a subsequent lookup. max_size_mb defaults to 25 (1-100). No polling or automatic resubmission is performed.

- **config**:
> - apikey
> - url
> - max_size_mb
> - ca_bundle

- **input**:
>md5, sha256, attachment MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://docs.paloaltonetworks.com/wildfire/u-v/wildfire-api

- **requirements**:
>requests

-----

#### [Pandora Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pandora_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `pandora_submit`

Submit attachments and malware samples to Pandora and return a link to the analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pandora_submit.py)] · [Guide](expansion/pandora_submit.md)

- **features**:
>Submits files to https://pandora.circl.lu by default. Set url to use another Pandora instance, including a deployment under a path prefix. apikey is optional. timeout defaults to 30 seconds. validity controls the shareable report link lifetime in seconds (default 0: no expiry). password optionally decrypts archives in Pandora. MISP malware-sample ZIPs are unpacked locally with the standard infected password. Submission starts an analysis; the module returns immediately without polling. See documentation/expansion/pandora_submit.md.

- **config**:
> - url
> - apikey
> - timeout
> - validity
> - password

- **input**:
>An attachment or a malware-sample with base64-encoded data.

- **output**:
>A link to the Pandora analysis, including its access seed.

- **references**:
> - https://github.com/pandora-analysis/pandora
> - https://pandora.circl.lu

- **requirements**:
> - requests
> - Access to a Pandora instance; API key optional

-----

#### [Passive SSH Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/passive_ssh.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `passive_ssh`

An expansion module to enrich, SSH key fingerprints and IP addresses with information collected by passive-ssh
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/passive_ssh.py)]

- **features**:
>

- **config**:
> - custom_api_url
> - api_user
> - api_key

-----

#### [PassiveTotal Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/passivetotal.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `passivetotal`

<img src=logos/passivetotal.png height=60>

The PassiveTotal MISP expansion module brings the datasets derived from Internet scanning directly into your MISP instance. This module supports passive DNS, historic SSL, WHOIS, and host attributes. In order to use the module, you must have a valid PassiveTotal account username and API key. Registration is free and can be done by visiting https://www.passivetotal.org/register
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/passivetotal.py)]

- **features**:
>The PassiveTotal MISP expansion module brings the datasets derived from Internet scanning directly into your MISP instance. This module supports passive DNS, historic SSL, WHOIS, and host attributes. In order to use the module, you must have a valid PassiveTotal account username and API key. Registration is free and can be done by visiting https://www.passivetotal.org/register

- **config**:
> - username
> - api_key

- **input**:
>A MISP attribute included in the following list:
>- hostname
>- domain
>- ip-src
>- ip-dst
>- x509-fingerprint-sha1
>- email-src
>- email-dst
>- target-email
>- whois-registrant-email
>- whois-registrant-phone
>- text
>- whois-registrant-name
>- whois-registrar
>- whois-creation-date

- **output**:
>MISP attributes mapped from the result of the query on PassiveTotal, included in the following list:
>- hostname
>- domain
>- ip-src
>- ip-dst
>- x509-fingerprint-sha1
>- email-src
>- email-dst
>- target-email
>- whois-registrant-email
>- whois-registrant-phone
>- text
>- whois-registrant-name
>- whois-registrar
>- whois-creation-date
>- md5
>- sha1
>- sha256
>- link

- **references**:
>https://www.passivetotal.org/register

- **requirements**:
> - Passivetotal python library
> - An access to the PassiveTotal API (apikey)

-----

#### [PDF Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pdf_enrich.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `pdf_enrich`

<img src=logos/pdf.jpg height=60>

Module to extract freetext from a PDF document.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pdf_enrich.py)]

- **features**:
>The module reads the text contained in a PDF document. The result is passed to the freetext import parser so IoCs can be extracted out of it.

- **input**:
>Attachment attribute containing a PDF document.

- **output**:
>Text and freetext parsed from the document.

- **requirements**:
>pdftotext: Python library to extract text from PDF.

-----

#### [PeeringDB Network](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/peeringdb.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `peeringdb`

Look up a registered network name and type by autonomous system number.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/peeringdb.py)] · [Guide](expansion/peeringdb.md)

- **features**:
>Accepts a single AS number with or without the AS prefix. Queries the public network directory at depth zero. An unlisted ASN returns an annotation. PeeringDB entries are self-reported.

- **input**:
>AS

- **output**:
>Returns an asn object with the matching network name and available network type.

- **references**:
>https://www.peeringdb.com/apidocs/

- **requirements**:
> - requests
> - pymisp

-----

#### [PGP Keyserver](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pgp_keyserver.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `pgp_keyserver`

Pivot on OpenPGP key IDs, fingerprints, email addresses and UIDs using an HKP keyserver.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pgp_keyserver.py)] · [Guide](expansion/pgp_keyserver.json)

- **features**:
>Query the machine-readable HKP index, using https://pgp.circl.lu by default. Return one pgp-key object per result and a pgp-meta object referencing it with extracted-from. Preserve complete UIDs, names, emails, key IDs, fingerprints, dates and server flags. Fetch ASCII-armored public keys by full fingerprint only. Search and retrieval are bounded; individual retrieval failures retain index metadata with an object comment. Keyserver UIDs and flags are unverified claims; signatures and ownership are not validated. pgp-message is provided for message artifacts linked to pgp-meta; this module does not retrieve or decrypt messages. Configuration: keyserver, timeout (default 10 seconds per HTTP request), max_results (default 10, maximum 100). New object templates are bundled for older PyMISP versions. Enable extract_signatures to return pgp-sign objects with the original signature packets, issuer IDs and fingerprints, signature metadata and UID/subkey context. max_signatures limits signature objects across the lookup (default 100, maximum 1000). Issuer claims are preserved without verification.

- **config**:
> - keyserver
> - timeout
> - max_results
> - extract_signatures
> - max_signatures

- **input**:
>A text attribute containing a key ID, fingerprint or UID, or an email attribute.

- **output**:
>Linked pgp-key and pgp-meta objects, optional pgp-sign objects, and the original attribute.

- **references**:
> - https://pgp.circl.lu
> - https://www.ietf.org/archive/id/draft-shaw-openpgp-hkp-00.html

- **requirements**:
> - requests
> - PyMISP
> - Install the pgp-key and pgp-message object templates in MISP
> - Install pgp-sign in MISP when extract_signatures is enabled

-----

#### [PhishTank URL Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/phishtank.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](mkdocs/topics.md#email-and-phishing), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `phishtank`

Check a URL against PhishTank.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/phishtank.py)] · [Guide](expansion/phishtank.md)

- **features**:
>Queries the PhishTank checkurl API or a local online-valid JSON snapshot. Returns a phishing object and a linked annotation, with source-reported submission and verification dates when available.

- **config**:
>apikey

- **input**:
>An HTTP or HTTPS URL.

- **output**:
>A lookup annotation and a linked phishing object for a listed URL.

- **references**:
> - https://phishtank.org/api_info.php
> - https://phishtank.org/developer_info.php

- **requirements**:
> - requests
> - pymisp

-----

#### [phishunt Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/phishunt.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `phishunt`

Look up a host in phishunt (phishunt.io), the free CC0 feed of live phishing domains: the phishing URLs detected on that exact host, the brand they target, when they were first seen, where they are hosted and which other feeds flag them.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/phishunt.py)]

- **features**:
>The module takes a domain, hostname or URL attribute (for a URL only the host is used) and queries the phishunt search API for it. The API does a substring match, so only the rows whose host is exactly the queried one are kept. Matches come back as phishing objects (URL, hostname, IP, targeted brand, first seen time) with hosting, TLS issuer, provider IP range and the other feeds that flag the same URL (OpenPhish, PhishTank, urlscan.io, Google Safe Browsing, TweetFeed) in the object comment, plus a link to the phishunt search page. At most 25 objects are returned. Only the read-only search endpoint is used: the phishunt analyze endpoints, which would submit the value for analysis, are never called. Detections are automated and can contain false positives, so no MISP tag or confidence score is set from them.

- **input**:
>A domain, hostname or URL attribute.

- **output**:
>phishing objects with the detected URLs, hostname, IP, targeted brand and first seen time, and a link attribute to the phishunt search page.

- **references**:
> - https://phishunt.io
> - https://phishunt.io/api/
> - https://phishunt.io/openapi.yaml

- **requirements**:
>No API key required.

-----

#### [Phone Number Information](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/phone_number_info.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `phone_number_info`

Offline phone-number normalization, numbering-plan geography and original carrier lookup.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/phone_number_info.py)] · [Guide](expansion/phone_number_info.json)

- **features**:
>Parse phone-number and whois-registrant-phone attributes locally without API credentials or network calls.
>International numbers beginning with + need no configuration. National numbers and international dialling prefixes require default_region, a two-letter region code such as GB. The region is never guessed.
>Return a phone-number object with E.164 normalization, calling code, inferred region and a labeled text summary of validity, number type, numbering-plan area, original carrier, possible time zones and library version. Preserve extensions separately in the summary and retain the original attribute and its UUID.
>language selects the geographic/carrier description language (default en). Missing metadata is Unknown.
>A parseable but invalid number returns only the original attribute and a non-correlating text diagnostic. Malformed or ambiguous input returns an error. Short codes are outside the module's scope.
>Location describes numbering-plan allocation, not the subscriber's physical location. Carrier metadata may identify the original carrier rather than the current operator after number portability. Validity does not establish assignment, reachability or ownership.

- **config**:
> - default_region
> - language

- **input**:
>A phone-number or whois-registrant-phone attribute with type, value and uuid.

- **output**:
>The original attribute and a linked phone-number object, or a text diagnostic for invalid numbers.

- **references**:
> - https://github.com/daviddrysdale/python-phonenumbers
> - https://github.com/google/libphonenumber/blob/master/FAQ.md
> - https://github.com/MISP/misp-modules/issues/538

- **requirements**:
>phonenumbers >=9.0,<10.0 (included in the minimal and all installation extras)

-----

#### [Plum Island IP History](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/plum_island.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `plum_island`

Retrieve historical scan observations from the Plum Island Discovery API v1.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/plum_island.py)] · [Guide](expansion/plum_island.md)

- **features**:
>Read-only show_ip lookup for IPv4/IPv6. Configure an HTTPS base url and FAB username/password or access_token. hostname selects one requested-hostname group; empty selects IP-only scans. max_results defaults to 25 (1-100), max_pages to 10 (1-20). Optional from_ts/to_ts are UTC epoch seconds. Preserves raw documents, UID tags, observation times, missing-document warnings and hostname choices in referenced annotations with to_ids=False. Requires Discovery API v1, added after v0.2610.0. Never schedules scans.

- **config**:
> - url
> - username
> - password
> - access_token
> - max_results
> - max_pages
> - from_ts
> - to_ts
> - hostname

- **data-source**:
>external

- **input**:
>ip-src or ip-dst attribute containing one IPv4/IPv6 address.

- **output**:
>Referenced annotation objects containing scan evidence and pagination completeness.

- **references**:
>https://github.com/D4-project/Plum-Island/blob/main/documentation/discovery.md

- **requirements**:
> - requests
> - pymisp

-----

#### [Plum Island Search](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/plum_island_search.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `plum_island_search`

Find IPs observed with a domain, hostname, network or certificate fingerprint in Plum Island.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/plum_island_search.py)] · [Guide](expansion/plum_island_search.md)

- **features**:
>Uses read-only structured Discovery search, including requested and observed domain/hostname fields. IP attributes may contain CIDRs. Certificate fingerprints use x509 indexes, not file hash indexes. Configure HTTPS url and FAB username/password or access_token. max_results defaults to 25 (1-100), max_pages to 10 (1-20). Optional from_ts/to_ts are UTC epoch seconds; otherwise Plum defaults to the last three calendar months. Follows signed cursors across empty windows. Returns IP pivots with to_ids=False and referenced evidence annotations. Reports incomplete searches when either budget is reached. Requires Discovery API v1, added after v0.2610.0.

- **config**:
> - url
> - username
> - password
> - access_token
> - max_results
> - max_pages
> - from_ts
> - to_ts

- **data-source**:
>external

- **input**:
>IP/CIDR, domain, hostname or x509-fingerprint-md5/sha1/sha256 attribute.

- **output**:
>IP destination attributes and referenced annotations with matching UIDs, timestamps and search scope.

- **references**:
>https://github.com/D4-project/Plum-Island/blob/main/documentation/discovery.md

- **requirements**:
> - requests
> - pymisp

-----

#### [PolySwarm Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/polyswarm.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `polyswarm`

Retrieve PolySwarm sample reputation, engine verdicts and file metadata.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/polyswarm.py)] · [Guide](expansion/polyswarm.md)

- **features**:
>Queries the v3 search/hash endpoint using the Authorization header. community defaults to default; max_results defaults to 25 (1-100). Validates the requested hash against each result, returns file objects and full scan context, and reports truncation. PolyScore zero and benign engine results are retained. No samples are uploaded or rescanned.

- **config**:
> - apikey
> - community
> - max_results

- **input**:
>md5, sha1, sha256 MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://docs.polyswarm.io/

- **requirements**:
>requests

-----

#### [PolySwarm Sandbox](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/polyswarm_sandbox.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `polyswarm_sandbox`

Retrieve PolySwarm sandbox tasks or submit an existing PolySwarm sample for sandbox analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/polyswarm_sandbox.py)] · [Guide](expansion/polyswarm_sandbox.md)

- **features**:
>mode defaults to lookup: SHA-256 inputs retrieve the latest sandbox task; text inputs retrieve a task by ID. provider defaults to triage. mode=submit submits a SHA-256 already present in PolySwarm using its scan instance ID and requires provider and vm. community defaults to default. Task status, report and provenance are returned without polling. Submission can consume service credits; no file is downloaded or uploaded.

- **config**:
> - apikey
> - community
> - mode
> - provider
> - vm

- **input**:
>sha256, text MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://docs.polyswarm.io/

- **requirements**:
>requests

-----

#### [PPTX Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pptx_enrich.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `pptx_enrich`

<img src=logos/pptx.png height=60>

Module to extract freetext from a .pptx document.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pptx_enrich.py)]

- **features**:
>The module reads the text contained in a .pptx document. The result is passed to the freetext import parser so IoCs can be extracted out of it.

- **input**:
>Attachment attribute containing a .pptx document.

- **output**:
>Text and freetext parsed from the document.

- **requirements**:
>pptx: Python library to read PowerPoint files.

-----

#### [Proofpoint ET Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/proofpoint_et_intelligence.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `proofpoint_et_intelligence`

Enrich domains, IPv4 addresses and MD5 hashes using Proofpoint ET Intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/proofpoint_et_intelligence.py)] · [Guide](expansion/proofpoint_et_intelligence.md)

- **features**:
>Uses the v1 API with Authorization header authentication. IP and domain queries return reputation plus passive DNS pivots; MD5 queries return sample details. IPv6 is rejected before querying because the service contract is IPv4. max_results defaults to 25 (1-100). Reputation scores are retained as context, including score zero, and do not change source IDS flags.

- **config**:
> - apikey
> - max_results

- **input**:
>domain, hostname, ip-src, ip-dst, md5 MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://eti.emergingthreats.net/

- **requirements**:
>requests

-----

#### [PTR Classification](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ptrclassify.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `ptrclassify`

Classify PTR hostnames and tag queried attributes with the ptrclassify taxonomy.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ptrclassify.py)] · [Guide](expansion/ptrclassify.json)

- **features**:
>IPv4 and IPv6 attributes are reverse-resolved and every distinct PTR hostname is classified locally using ptrclassify's built-in rules, retaining the queried address to detect IP-encoded naming. Hostname and domain attributes are classified directly, without DNS or an API key. Matching ptrclassify taxonomy tags are added to the queried attribute, retaining its UUID and existing tags, and to PTR answers in a `dns-record` object. One `ptrclassify` object per hostname holds the classification labels, confidence, evidence, rule IDs and potential location hints. Repeated classification fields share the machine tag as their attribute comment; location fields share a rule-ID/code comment. Classification objects reference the queried attribute and, for IP lookups, the DNS object. No match returns an object with `matched=0` without adding tags. Configure `nameserver` to use a specific DNS server; otherwise the system resolver is used. DNS lookups have a five-second lifetime.
>
>Classification is heuristic: PTR names are operator-controlled, and inferred locations are hints, not verified geolocation. Hover displays the enrichment; importing the expansion applies the returned tags in MISP. Enable the ptrclassify taxonomy in MISP to manage these tags, and install the ptrclassify MISP object template. The module bundles the template so it also works with PyMISP versions that do not yet include it.

- **config**:
>nameserver

- **input**:
>An ip-src, ip-dst, domain|ip, hostname or domain attribute.

- **output**:
>The tagged input attribute, one ptrclassify object per hostname, and a dns-record object for IP lookups.

- **references**:
> - https://github.com/adulau/ptrclassify
> - https://misp-project.org/taxonomies.html#_ptrclassify

- **requirements**:
>ptrclassify and dnspython Python libraries; DNS access for IP lookups

-----

#### [Pulsedive](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pulsedive.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `pulsedive`

Look up IP, domain and URL risk, linked threats, feeds and DNS observations in Pulsedive.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pulsedive.py)] · [Guide](expansion/pulsedive.md)

- **features**:
>Uses the existing indicator lookup API only; never submits an indicator or starts an active scan. `api_key` is optional, with stricter service limits for unauthenticated requests. The API requires the key as a query parameter, so avoid logging request URLs. Returns a referenced annotation containing risk, retirement state, risk factors, timestamps, threats and feed provenance. DNS addresses become domain-ip objects. Other DNS names, IP reverse-DNS PTR names and observed redirects are pivotable attributes. A 404 returns a no-information annotation and does not imply that the indicator is benign. All enrichment has to_ids disabled.

- **config**:
>api_key

- **input**:
>ip-src, ip-dst, domain, hostname, url MISP attribute.

- **output**:
>A referenced annotation, domain-ip objects and related hostname/URL attributes.

- **references**:
> - https://docs.pulsedive.com/api/indicator/get-by-value
> - https://docs.pulsedive.com/api/authentication

- **requirements**:
> - requests
> - Optional Pulsedive API key

-----

#### [Qintel QSentry Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/qintel_qsentry.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `qintel_qsentry`

<img src=logos/qintel.png height=60>

A hover and expansion module which queries Qintel QSentry for ip reputation data
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/qintel_qsentry.py)]

- **features**:
>This module takes an ip-address (ip-src or ip-dst) attribute as input, and queries the Qintel QSentry API to retrieve ip reputation data

- **config**:
> - token
> - remote

- **input**:
>ip address attribute

- **ouput**:
>Objects containing the enriched IP, threat tags, last seen attributes and associated Autonomous System information

- **references**:
>https://www.qintel.com/products/qsentry/

- **requirements**:
>A Qintel API token

-----

#### [QR Code Decode](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/qrcode.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing), [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `qrcode`

Decode QR codes from attachments OR remote URLs (Anti-Quishing).
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/qrcode.py)]

- **input**:
>A QR code stored as attachment attribute or a remote URL.

- **output**:
>The URL or bitcoin address the QR code is pointing to.

- **requirements**:
> - cv2
> - pyzbar
> - requests
> - numpy

-----

#### [Qualys CVE Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/qualys_cve.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `qualys_cve`

Retrieve Qualys KnowledgeBase vulnerability details for a CVE identifier.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/qualys_cve.py)] · [Guide](expansion/qualys_cve.md)

- **features**:
>Set url to the HTTPS API URL for your Qualys platform. Uses Basic authentication and GET /api/4.0/fo/knowledge_base/vuln/ with action=list, details=All and the cve filter. max_results defaults to 25 (1-100). All matching QIDs retain title, diagnosis, solution, severity and CVSS data. Only entries explicitly containing the requested CVE are imported. Does not query customer host inventories.

- **config**:
> - url
> - username
> - password
> - max_results

- **input**:
>vulnerability MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://docs.qualys.com/en/vm/api/

- **requirements**:
>requests

-----

#### [RandomcoinDB Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomcoindb.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance) · **Module** `ransomcoindb`

Module to access the ransomcoinDB (see https://ransomcoindb.concinnity-risks.com)
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomcoindb.py)]

- **features**:
>The module takes either a hash attribute or a btc attribute as input to query the ransomcoinDB API for some additional data.
>
>If the input is a btc address, we will get the associated hashes returned in a file MISP object. If we query ransomcoinDB with a hash, the response contains the associated btc addresses returned as single MISP btc attributes.

- **config**:
>api-key

- **descrption**:
>Module to access the ransomcoinDB with a hash or btc address attribute and get the associated btc address of hashes.

- **input**:
>A hash (md5, sha1 or sha256) or btc attribute.

- **output**:
>Hashes associated to a btc address or btc addresses associated to a hash.

- **references**:
>https://ransomcoindb.concinnity-risks.com

- **requirements**:
>A ransomcoinDB API key.

-----

#### [RansomLook Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook.py)

**Topics** [Data breaches and exposure](mkdocs/topics.md#data-breaches-and-exposure), [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `ransomlook`

Search RansomLook for ransomware posts, groups, markets, breach metadata and ransom notes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook.py)]

- **features**:
>Searches with an attribute value of at least two characters. Returns up to max_results objects per result type (default 50, maximum 250). RansomLook discovery timestamps populate the post's first_seen field.

- **config**:
>max_results

- **input**:
>Any MISP attribute with a text value.

- **output**:
>Ransomware group post, intrusion set, organization, breach and ransom note objects.

- **references**:
> - https://www.ransomlook.io/
> - https://www.ransomlook.io/doc/

- **requirements**:
>No API key required.

-----

#### [RansomLook Actor Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook_actor.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns) · **Module** `ransomlook_actor`

Look up a public RansomLook threat actor profile.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook_actor.py)]

- **features**:
>Looks up a public actor by name and preserves the relationships reported by RansomLook.

- **input**:
>An actor name as a text, free-text or threat-actor attribute.

- **output**:
>A person object with aliases and related groups, forums, peers and public profile or wanted links.

- **references**:
> - https://www.ransomlook.io/
> - https://www.ransomlook.io/doc/

- **requirements**:
>No API key required.

-----

#### [RansomLook Group Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook_group.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `ransomlook_group`

Look up a ransomware group, its tracked mirrors and associated posts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook_group.py)]

- **features**:
>Looks up the group by name. max_results limits mirror and post objects separately (default 50, maximum 250).

- **config**:
>max_results

- **input**:
>A ransomware group name as a text, free-text or threat-actor attribute.

- **output**:
>An intrusion set with related URL and ransomware group post objects.

- **references**:
> - https://www.ransomlook.io/
> - https://www.ransomlook.io/doc/

- **requirements**:
>No API key required.

-----

#### [RansomLook Wallet Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook_wallet.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance), [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns) · **Module** `ransomlook_wallet`

Look up a tracked wallet or the tracked wallets associated with a ransomware group.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomlook_wallet.py)]

- **features**:
>Looks up a typed wallet by address, or public wallets by group name or alias. max_results caps group wallet results (default 50, maximum 250).

- **config**:
>max_results

- **input**:
>A BTC or XMR address, or a group name as a text, free-text or threat-actor attribute.

- **output**:
>Coin-address objects with chain, reported group and wallet activity metadata.

- **references**:
> - https://www.ransomlook.io/
> - https://www.ransomlook.io/doc/

- **requirements**:
>No API key required.

-----

#### [Rapid7 AttackerKB lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rapid7_attackerkb.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `rapid7_attackerkb`

<img src=logos/rapid7.png height=60>

Module to lookup CVE attributes in Rapid7 AttackerKB.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rapid7_attackerkb.py)]

- **features**:
>The module takes a CVE attribute and queries Rapid7 AttackerKB to retrieve information about the vulnerability. It returns details such as the CVSS score, exploitability, attacker value, available references, Rapid7 analysis, and community assessments.

- **config**:
>api_key

- **input**:
>A vulnerability attribute containing a CVE ID, or a comment that includes one or more CVEs.

- **output**:
>Enriched information about the CVE, including:
>
>Vulnerability description and link to Rapid7 AttackerKB topic
>CVSS base score
>Attacker value and exploitability ratings
>External references related to the CVE
>Rapid7’s analysis (if available)
>Community assessments with contributor names, scores, and notes

- **references**:
>https://attackerkb.com/

- **requirements**:
>A valid public Rapid7 AttackerKB API key https://api.attackerkb.com/v1/api-docs/docs

-----

#### [Real-time Blackhost Lists Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rbl.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `rbl`

Module to check an IPv4 address against known RBLs.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rbl.py)]

- **features**:
>This module takes an IP address attribute as input and queries multiple know Real-time Blackhost Lists to check if they have already seen this IP address.
>
>Each list that answers produces a reputation object naming the zone and carrying its TXT record.

- **config**:
>timeout

- **input**:
>IP address attribute.

- **output**:
>One reputation object per Real-time Blackhost List the IP address is listed on.

- **references**:
>[RBLs list](https://github.com/MISP/misp-modules/blob/8817de476572a10a9c9d03258ec81ca70f3d926d/misp_modules/modules/expansion/rbl.py#L20)

- **requirements**:
>dnspython3: DNS python3 library

-----

#### [RDAP Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rdap.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `rdap`

An expansion module to query the public RDAP bootstrap (rdap.org) for registration data of a domain, hostname, IP address or URL. RDAP (Registration Data Access Protocol, RFC 9082/9083) is the free, unauthenticated and structured successor to WHOIS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rdap.py)]

- **features**:
>The module takes a domain, hostname, IP address or URL attribute as input, resolves a URL to its host, and queries the rdap.org bootstrap which redirects to the authoritative RDAP server for the object. The registrar, registration and expiration dates, name servers, status and registrant information are parsed into a MISP whois object. A hostname, subdomain or URL host is looked up at its registered domain (ICANN section of the Public Suffix List), and the object's comment says so.

- **input**:
>A domain, hostname, IP address or URL attribute.

- **output**:
>A whois object holding the registration data returned by RDAP.

- **references**:
> - https://about.rdap.org/
> - https://rdap.org/

-----

#### [Recorded Future Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/recordedfuture.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `recordedfuture`

<img src=logos/recordedfuture.png height=60>

Module to enrich attributes with threat intelligence from Recorded Future.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/recordedfuture.py)]

- **features**:
>Enrich an attribute to add a custom enrichment object to the event. The object contains a copy of the enriched attribute with added tags presenting risk score and triggered risk rules from Recorded Future. Malware and Threat Actors related to the enriched indicator in Recorded Future is matched against MISP's galaxy clusters and applied as galaxy tags. The custom enrichment object also includes a list of related indicators from Recorded Future (IP's, domains, hashes, URL's and vulnerabilities) added as additional attributes.

- **config**:
> - token
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password

- **input**:
>A MISP attribute of one of the following types: ip, ip-src, ip-dst, domain, hostname, md5, sha1, sha256, uri, url, vulnerability, weakness.

- **output**:
>A MISP object containing a copy of the enriched attribute with added tags from Recorded Future and a list of new attributes related to the enriched attribute.

- **references**:
>https://www.recordedfuture.com/

- **requirements**:
>A Recorded Future API token.

-----

#### [Reverse DNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversedns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `reversedns`

Simple Reverse DNS expansion service to resolve reverse DNS from MISP attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversedns.py)]

- **features**:
>The module takes an IP address as input and tries to find the hostnames this IP address is resolved into, returned as a dns-record object.
>
>The address of the DNS resolver to use is also configurable, but if no configuration is set, we use the Google public DNS address (8.8.8.8).
>
>Please note that composite MISP attributes containing IP addresses are supported as well.

- **config**:
>nameserver

- **input**:
>An IP address attribute.

- **output**:
>A dns-record object holding the PTR records the input resolves to.

- **requirements**:
>DNS python library

-----

#### [ReversingLabs Malware Presence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversinglabs_malware_presence.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `reversinglabs_malware_presence`

Retrieve ReversingLabs file reputation and malware presence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversinglabs_malware_presence.py)] · [Guide](expansion/reversinglabs_malware_presence.md)

- **features**:
>url defaults to https://data.reversinglabs.com. Uses Basic authentication against the documented malware_presence/query/{hash-type}/{hash} endpoint, requesting extended context and sample hashes. UNKNOWN, KNOWN, SUSPICIOUS and MALICIOUS remain distinct service classifications; UNKNOWN is not interpreted as benign. Query hashes are validated against the response.

- **config**:
> - username
> - password
> - url

- **input**:
>md5, sha1, sha256 MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://docs.reversinglabs.com/SpectraIntelligence/API/

- **requirements**:
>requests

-----

#### [ReversingLabs Spectra Analyze](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversinglabs_spectra_analyze.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `reversinglabs_spectra_analyze`

<img src=logos/reversinglabs.png height=60>

Module to enrich file hashes, domains, IPs and URLs with ReversingLabs Spectra Analyze threat intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversinglabs_spectra_analyze.py)]

- **features**:
>This module enriches MISP attributes with threat intelligence from ReversingLabs Spectra Analyze. It supports file hashes (MD5, SHA1, SHA256), domains, hostnames, IP addresses, and URLs. The module returns detailed file analysis including classification, threat indicators, and related network infrastructure as MISP objects.

- **config**:
> - api_url
> - api_token
> - verify_ssl

- **input**:
>A MISP attribute of one of the following types: md5, sha1, sha256, domain, hostname, ip, ip-src, ip-dst, url.

- **output**:
>MISP objects including file objects, domain-ip mappings, DNS records, URL objects, and IP-port objects with detailed threat intelligence.

- **references**:
>https://github.com/reversinglabs/reversinglabs-misp

- **requirements**:
>A ReversingLabs Spectra Analyze API token.

- **support**:
>support@reversinglabs.com

-----

#### [ReversingLabs Spectra Intelligence Submission](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversinglabs_spectra_intel_submission.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `reversinglabs_spectra_intel_submission`

Submit a file hash, URL or attachment to ReversingLabs Spectra Intelligence dynamic analysis.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversinglabs_spectra_intel_submission.py)] · [Guide](expansion/reversinglabs_spectra_intel_submission.md)

- **features**:
>url defaults to https://data.reversinglabs.com; platform defaults to windows10. Uses Basic authentication. mode=submit (default) submits an existing cloud sample by hash or a URL; attachments are uploaded to /api/spex/upload/{sha1} before detonation. max_size_mb defaults to 25 (1-100). mode=report retrieves the latest completed report by hash or URL. The returned analysis receipt can be pending; no polling or retries create duplicate submissions. Submission may consume service credits.

- **config**:
> - username
> - password
> - url
> - platform
> - mode
> - max_size_mb

- **input**:
>md5, sha1, sha256, url, attachment MISP attribute.

- **output**:
>Referenced enrichment objects and pivotable attributes.

- **references**:
>https://docs.reversinglabs.com/SpectraIntelligence/API/

- **requirements**:
>requests

-----

#### [RIPEstat](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ripestat.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Routing and ASN](mkdocs/topics.md#routing-and-asn) · **Module** `ripestat`

Query RIPEstat for the announcing ASNs, prefixes and ASN holders of IP, prefix and AS attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ripestat.py)] · [Guide](expansion/ripestat.md)

- **features**:
>Uses the public network-info, prefix-overview and as-overview endpoints without an API key. Supports IPv4, IPv6 and multiple origin ASNs. Returns linked asn objects with contextual attributes (to_ids=false). The optional sourceapp identifies regular API usage; defaults to misp-modules. See the usage guide in documentation/expansion/ripestat.md.

- **config**:
>sourceapp

- **input**:
>An ip-src or ip-dst address/CIDR prefix, or an AS attribute (AS3333 or 3333).

- **output**:
>ASN objects with holder descriptions and the observed announcing prefix, linked to the source attribute.

- **references**:
>https://stat.ripe.net/docs/data-api/ripestat-data-api

- **requirements**:
>requests

-----

#### [Robtex](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/robtex.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `robtex`

Look up Robtex passive DNS observations or network information.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/robtex.py)] · [Guide](expansion/robtex.md)

- **features**:
>Domains and hostnames default to forward passive DNS; IP addresses default to reverse passive DNS. Set mode to ip_info for Robtex IP information, including DNS and ASN data. max_results defaults to 25 (1–100). The module uses existing Robtex data and preserves provider observation times.

- **config**:
> - mode
> - max_results

- **input**:
>A domain, hostname or IP address.

- **output**:
>Linked passive-dns, domain-ip, asn or annotation objects.

- **references**:
>https://freeapi.robtex.com/api/

- **requirements**:
> - requests
> - pymisp

-----

#### [RST Cloud Cobalt Strike Beacon](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_cs_beacon.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns) · **Module** `rst_cs_beacon`

Scan a target IP[:port] for a Cobalt Strike beacon configuration via RST Scan API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_cs_beacon.py)]

- **features**:
>Probes the target for Cobalt Strike beacon configurations via RST Scan GET /scan/cs-beacon. On a hit, returns file MISP object(s) with pivotable SHA-256 hashes tagged to the Cobalt Strike galaxy.

- **config**:
> - api_key
> - base_url
> - port
> - timeout

- **input**:
>IP, URL, domain, or hostname attribute (optional port via config).

- **output**:
>file MISP object(s) with beacon hashes and Cobalt Strike galaxy tag.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [RST Cloud Favicon](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_favicon.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `rst_favicon`

Fetch a target's favicon (image + all hashes for Shodan/Netlas/Censys pivoting) via RST Scan API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_favicon.py)]

- **features**:
>Retrieves the favicon image and cryptographic hashes via RST Scan GET /scan/favicon. Returns a file MISP object with MD5/SHA-1/SHA-256 for Censys/Netlas pivoting and a standalone Murmur3 favicon-hash attribute for Shodan/FOFA-style pivoting.

- **config**:
> - api_key
> - base_url
> - timeout

- **input**:
>URL, domain, hostname, or IP attribute.

- **output**:
>file MISP object, favicon-hash attribute, and resolved favicon URL.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [RST Cloud HTML Fetcher](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_html.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `rst_html`

Fetch rendered HTML body or extracted JavaScript for a URL/IP target via RST Scan API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_html.py)]

- **features**:
>Fetches the rendered HTML body or extracted JavaScript from the target via RST Scan. Returns a file MISP object with the page attached and pivotable content hashes. Configurable mode: body (default) or js.

- **config**:
> - api_key
> - base_url
> - mode
> - port
> - timeout

- **input**:
>URL, domain, hostname, or IP attribute (optional port via config).

- **output**:
>file MISP object (page.html or page.js) with hashes and HTTP metadata.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [RST Cloud IoC Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_ioc.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `rst_ioc`

Enrich indicators with RST Cloud threat intelligence. Returns an rst-ioc object (score, attribution, geo/ASN for IPs, DNS/WHOIS for domains, parsed components for URLs, related hashes for file hashes) linked back to the enriched attribute.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_ioc.py)]

- **features**:
>Queries RST Cloud GET /ioc for threat scores, attribution, geo/ASN, DNS, WHOIS, TTPs, CVEs, and related indicators. Returns a structured rst-ioc MISP object with galaxy tags and optional pivotable related hashes/IPs. When misp_url and misp_key are configured, also writes score/threat tags onto the enriched attribute via the MISP API.

- **config**:
> - api_key
> - base_url
> - misp_url
> - misp_key
> - misp_verifycert

- **input**:
>IP, domain, hostname, URL, or hash attribute (incl. host|port composites).

- **output**:
>rst-ioc MISP object, galaxy/score tags, and optional related attributes.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [RST Cloud Noise Control](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_noise_control.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `rst_noise_control`

Check whether a value (IP, domain, URL or hash) is known-good / noise via RST Noise Control. Returns an rst-noise object (verdict, category) linked back to the enriched attribute.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_noise_control.py)]

- **features**:
>Queries RST Cloud GET /benign/lookup for benign/noisy verdicts. Returns an rst-noise MISP object with false-positive risk tags. When misp_url and misp_key are configured, also annotates the source attribute in place (tags, comment, to_ids, false-positive sightings).

- **config**:
> - api_key
> - base_url
> - misp_url
> - misp_key
> - misp_verifycert

- **input**:
>IP, domain, hostname, URL, or hash attribute (incl. host|port composites).

- **output**:
>rst-noise MISP object with verdict, category, and risk/noise tags.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [RST Cloud Screenshot](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_screenshot.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `rst_screenshot`

Capture a page screenshot (first/full/last frame) of a URL/IP target via RST Scan API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_screenshot.py)]

- **features**:
>Renders the target page and returns a PNG screenshot as an image MISP object (inline in MISP). Configurable frame: first, full (default), or last.

- **config**:
> - api_key
> - base_url
> - frame
> - port
> - timeout

- **input**:
>URL, domain, hostname, or IP attribute (optional port via config).

- **output**:
>image MISP object with PNG attachment linked to the enriched attribute.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [RST Cloud SSL Certificate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_ssl.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys) · **Module** `rst_ssl`

Fetch the SSL certificate for an IP[:port] as an x509 object via RST Scan API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_ssl.py)]

- **features**:
>Connects to the target service and retrieves the TLS certificate via RST Scan GET /scan/ssl/certificate. Returns an x509 MISP object with pivotable fingerprints (SHA-1/256/MD5), subject, issuer, and validity dates.

- **config**:
> - api_key
> - base_url
> - port
> - timeout

- **input**:
>IP, hostname, or domain attribute (optional port via config or composite).

- **output**:
>x509 MISP object referencing the enriched attribute.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [RST Cloud Whois](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_whois.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `rst_whois`

Retrieve parsed WHOIS information for a domain via RST Cloud.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_whois.py)]

- **features**:
>Queries RST Cloud GET /whois for parsed domain registration data. Returns a standard whois MISP object (registrar, registrant, dates, nameservers) linked back to the enriched attribute.

- **config**:
> - api_key
> - base_url

- **input**:
>Domain or hostname attribute.

- **output**:
>whois MISP object with registration and nameserver fields.

- **references**:
> - https://api.rstcloud.net/
> - https://pypi.org/project/rstapi/

- **requirements**:
> - An RST Cloud API key.
> - rstapi>=1.2.0 (PyPI).

-----

#### [Rulezet CVE Rule Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rulezet_cve.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `rulezet_cve`

<img src=logos/rulezet.png height=60>

Find defensive Rulezet detection rules for a CVE and make them available to import into MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rulezet_cve.py)] · [Guide](expansion/rulezet_cve.md)

- **features**:
>Searches one CVE with the public Rulezet API. Imports matching Sigma, Suricata, Wazuh, and YARA rules as native MISP rule objects, linked to the CVE and accompanied by Rulezet metadata. Sets first_seen and last_seen from the rule's creation and modification dates on Rulezet.

- **config**:
>{'max_rules': 'Maximum unique rules to return (1–50, default 10).', 'formats': 'Optional comma-separated selection of sigma, suricata, wazuh, and yara.'}

- **data-source**:
>external

- **input**:
>A CVE in a vulnerability attribute.

- **output**:
>Native detection-rule and rulezet-metadata objects, plus an annotation of lookup coverage.

- **references**:
> - https://rulezet.org/api/
> - https://github.com/rulezet/rulezet-core/issues/102

- **requirements**:
> - requests
> - Access to the public Rulezet API

-----

#### [Rulezet Rule Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rulezet_validator.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `rulezet_validator`

<img src=logos/rulezet.png height=60>

Validate the syntax of detection rules (YARA, Sigma, Suricata, Zeek, NOVA, Wazuh, Kunai, NSE, CRS, Splunk, Elastic, KQL, ATR, PLUM, Sagan) with the Rulezet API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rulezet_validator.py)]

- **features**:
>This module sends a rule, taken from an attribute (yara, sigma, snort, zeek, bro, kusto-query) or from an object (yara, sigma, suricata, zeek, nse, nse-script, nova-rule, wazuh-rule, kunai-rule, owasp-crs-rule, splunk-rule, elastic-detection-rule, kql-analytics-rule, atr, plum, sagan, rulezet-metadata), to the public validation endpoint of Rulezet (/api/rule/public/validate). Nothing is stored on Rulezet: it is a dry run of the syntax check Rulezet performs on rule creation.
>
>The result is returned as a `rule-validation` MISP object holding the format, the validity, and each error and warning reported by the validator, referencing the validated attribute or object.

- **config**:
>url

- **input**:
>A rule attribute (yara, sigma, snort, zeek, bro, kusto-query) or a rule object as exported by Rulezet (yara, sigma, suricata, nova-rule, wazuh-rule, owasp-crs-rule, splunk-rule, rulezet-metadata...).

- **output**:
>A rule-validation MISP object.

- **references**:
> - https://rulezet.org
> - https://github.com/rulezet/rulezet-core

- **requirements**:
>Access to a Rulezet instance (https://rulezet.org by default)

-----

#### [ScanMalware Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/scanmalware.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `scanmalware`

<img src=logos/scanmalware.png height=60>

Query ScanMalware for subdomains, browser-observed hosts and sandbox scan results.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/scanmalware.py)]

- **features**:
>The module takes a domain, hostname, URL or IP attribute and queries the public ScanMalware API. For a domain or hostname it returns subdomains seen in Certificate Transparency DNS records, and the hosts a browser actually resolved and requested while rendering pages on that domain. For a URL it returns the most recent sandboxed scan of that host, with its verdict and a link to the full report. For an IP it returns the URLs in the public scan archive that resolved to that address.
>
>No API key is required: the ScanMalware API is anonymous, and a key only raises the rate limit. Only the queried indicator leaves the MISP instance.

- **config**:
> - api_url
> - max_results

- **input**:
>A domain, hostname, URL or IP address.

- **output**:
>Domain attributes for the hosts found, plus text and link attributes describing the scan.

- **references**:
> - https://scanmalware.com
> - https://scanmalware.com/api-docs

-----

#### [SecurityTrails Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/securitytrails.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `securitytrails`

<img src=logos/securitytrails.png height=60>

An expansion modules for SecurityTrails.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/securitytrails.py)]

- **features**:
>The module takes a domain, hostname or IP address attribute as input and queries the SecurityTrails API with it.
>
>The current and historical DNS records are returned as passive-dns objects carrying the dates SecurityTrails saw them, the registration data as whois objects, and the domains hosted on an IP address as domain-ip objects.

- **config**:
>apikey

- **input**:
>A domain, hostname or IP address attribute.

- **output**:
>passive-dns, whois and domain-ip objects describing what SecurityTrails knows about the input.

- **references**:
>https://securitytrails.com/

- **requirements**:
> - dnstrails python library
> - An access to the SecurityTrails API (apikey)

-----

#### [Sekoia Intelligence Center](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sekoia_intelligence_center.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `sekoia_intelligence_center`

Look up existing Sekoia threat intelligence for an observable.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sekoia_intelligence_center.py)] · [Guide](expansion/sekoia_intelligence_center.md)

- **features**:
>Supports indicator, indicator context and observable search. Returns linked annotations and preserves observation dates reported by sighting and observed-data records.

- **config**:
> - api_key
> - mode
> - max_results

- **input**:
>A domain, hostname, IP address, URL or sample hash.

- **output**:
>Linked Sekoia threat intelligence annotations.

- **references**:
>https://docs.sekoia.com/cti/features/integrations/api/#looking-for-an-ioc

- **requirements**:
> - pymisp
> - requests
> - Sekoia Intelligence Center API key

-----

#### [SerpApi Threat References](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/serpapi_search.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `serpapi_search`

Find public references for a supplied malware, campaign or threat actor name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/serpapi_search.py)] · [Guide](expansion/serpapi_search.md)

- **features**:
>Submits a single quoted public name to Google Search via SerpApi. Never submit confidential event data. Neither search snippets nor remote pages are fetched separately. The API key is sent in the query string and may appear in HTTP debug logs.

- **config**:
>apikey

- **input**:
>malware-type, threat-actor, campaign-name

- **output**:
>Returns an annotation with up to five candidate titles and reference links for analyst review.

- **references**:
> - https://serpapi.com/search-api
> - https://serpapi.com/api-status-and-error-codes

- **requirements**:
> - requests
> - pymisp
> - SerpApi Threat References credentials

-----

#### [ShadowTrackr](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shadowtrackr.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `shadowtrackr`

Enrich IP addresses with ShadowTrackr false-positive and infrastructure context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shadowtrackr.py)] · [Guide](expansion/shadowtrackr.md)

- **features**:
>Posts JSON to /api/v3/ip_info for IPv4 or IPv6; the API key stays out of the URL. Existing attribute tags are sent as labels. Returns the false_positive_estimate, provider details and VPN/CDN/cloud/bogon/Tor/public-DNS flags in a referenced annotation. Scores are reported without changing MISP decay scores or IDS flags.

- **config**:
>apikey

- **input**:
>ip-src, ip-dst MISP attribute.

- **output**:
>A referenced annotation containing IP intelligence.

- **references**:
>https://shadowtrackr.com/docs_v3/5-API

- **requirements**:
>requests

-----

#### [Sherlock Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sherlock.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `sherlock`

Find social media accounts by username with Sherlock.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sherlock.py)] · [Guide](expansion/sherlock.md)

- **features**:
>Runs the Sherlock CLI and returns user-account objects for claimed usernames only. Text is searched as a single literal username, without extracting names or generating variants. Email input uses the local part before @ as a candidate username; matches do not verify email ownership or identity. Install Sherlock for the misp-modules service user and put sherlock on its PATH, or set sherlock_path to the executable's absolute path (not a shell command). Optional sites is a comma-separated list of Sherlock site names; github-username defaults to GitHub only. timeout is the per-site timeout in seconds (default 10); scan_timeout bounds the whole process (default 120). Both must be positive finite numbers. Keep scan_timeout below the MISP enrichment and module-server request timeouts, or raise those timeouts for broad searches. Sherlock contacts the selected sites and downloads its current site definitions. Start misp-modules with --debug to log the command, live CLI output, elapsed time and report summary; this also enables Sherlock's --verbose output. --debug-extended HTTP tracing runs in the server process and cannot trace Sherlock's separate process. For troubleshooting, first limit sites to GitHub. Results can contain false positives and should be reviewed.

- **config**:
> - sherlock_path
> - sites
> - timeout
> - scan_timeout

- **input**:
>A target-user, github-username, text, or email attribute. A leading @ on a username is removed.

- **output**:
>One user-account object per match, with username, platform, profile link and a reference to the input.

- **references**:
> - https://github.com/sherlock-project/sherlock
> - https://sherlockproject.xyz/usage

- **requirements**:
>Install the sherlock-project CLI separately (for example: pipx install sherlock-project). No API key required.

-----

#### [Shodan Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shodan.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `shodan`

<img src=logos/shodan.png height=60>

Module to query on Shodan.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shodan.py)] · [Guide](expansion/shodan.md)

- **features**:
>Look up existing Shodan host and DNS data. Choose host, host_history, dns, dns_history, dns_resolve or dns_reverse. The default is host for IPs and dns for names. Historical service and DNS observation dates come from the corresponding records. Domain information can consume a Shodan query credit.

- **config**:
> - apikey
> - mode
> - page
> - max_results

- **input**:
>An IP address, domain, or hostname attribute.

- **output**:
>Linked host, service, certificate and DNS enrichment objects.

- **references**:
>https://developer.shodan.io/api

- **requirements**:
> - shodan python library
> - An access to the Shodan API (apikey)

-----

#### [Shodan InternetDB](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shodan_internetdb.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups), [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `shodan_internetdb`

Look up exposed services, hostnames, CPEs and vulnerabilities in the free Shodan InternetDB API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shodan_internetdb.py)] · [Guide](expansion/shodan_internetdb.md)

- **features**:
>No API key is required. Supports IPv4 and IPv6. A 404 means no information is available. Hostnames and vulnerabilities are pivotable attributes; ports are grouped in an ip-port object. Service tags are retained as context, without automatically tagging the source as malicious.

- **input**:
>ip-src, ip-dst MISP attribute.

- **output**:
>An ip-port object and hostname, CPE and vulnerability attributes.

- **references**:
>https://internetdb.shodan.io/

- **requirements**:
>requests

-----

#### [Shuffle Datastore Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shuffle_datastore_lookup.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `shuffle_datastore_lookup`

Look up a MISP observable's key in a selected Shuffle organization and Datastore category.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shuffle_datastore_lookup.py)] · [Guide](expansion/shuffle_datastore_lookup.md)

- **features**:
>Uses the read-only get_cache API, validates returned key/category identity and preserves native record values. Returns a referenced non-IDS annotation with only selected metadata, excluding Datastore authorization tokens. Missing/inaccessible keys are errors, not benign verdicts. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/shuffle_datastore_lookup.md.

- **config**:
> - url
> - api_key
> - org_id
> - category
> - key_prefix
> - timeout

- **data-source**:
>external

- **input**:
>A supported observable or text attribute with a UUID and a literal Datastore key value.

- **output**:
>Original attribute and referenced annotation with the Datastore value and selected metadata.

- **references**:
> - https://shuffler.io/docs/API
> - https://github.com/Shuffle/shuffle-docs/blob/master/docs/API.md#get-a-key

- **requirements**:
>Shuffle API key with read access to the selected organization, Datastore category and key.

-----

#### [SiberKapan Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/siberkapan.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `siberkapan`

Hover and expansion module to look up an IP address, a domain, a hostname or a URL in SiberKapan threat intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/siberkapan.py)] · [Guide](expansion/siberkapan.md)

- **features**:
>Queries the public SiberKapan API (no API key required). For an IP address it returns the threat score, the background noise score and class (mass scanning, focused, opportunistic), the breadth of activity across SiberKapan sensors (sensors, ports, active days in the last 90 days), observed attack types, first and last seen dates, ASN and country. For a domain, hostname or URL it returns the matching phishing and malware domain records, whether each match is on the exact host or on a parent domain, the category, the criticality level, the origin of the record (SiberKapan's own detection or USOM, the Turkish national CERT), DNS status and first and last seen dates.

- **data-source**:
>external

- **input**:
>An IP address attribute (ip-src, ip-dst, ip-src|port, ip-dst|port) or a domain, hostname, domain|ip or URL attribute.

- **output**:
>Text describing the SiberKapan record for the IP address, domain, hostname or URL.

- **references**:
> - https://siberkapan.org
> - https://siberkapan.org/methodology
> - https://siberkapan.org/phishing-feed

-----

#### [Sigma Rule Converter](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigma_queries.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `sigma_queries`

<img src=logos/sigma.png height=60>

An expansion hover module to display the result of sigma queries.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigma_queries.py)]

- **features**:
>This module takes a Sigma rule attribute as input and tries all the different queries available to convert it into different formats recognized by SIEMs.

- **input**:
>A Sigma attribute.

- **output**:
>Text displaying results of queries on the Sigma attribute.

- **references**:
>https://github.com/Neo23x0/sigma/wiki

- **requirements**:
>Sigma python library

-----

#### [Sigma Syntax Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigma_syntax_validator.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `sigma_syntax_validator`

<img src=logos/sigma.png height=60>

An expansion hover module to perform a syntax check on sigma rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigma_syntax_validator.py)]

- **features**:
>This module takes a Sigma rule attribute as input and performs a syntax check on it.
>
>It displays then that the rule is valid if it is the case, and the error related to the rule otherwise.

- **data-source**:
>internal

- **input**:
>A Sigma attribute.

- **output**:
>Text describing the validity of the Sigma rule.

- **references**:
>https://github.com/Neo23x0/sigma/wiki

- **requirements**:
> - Sigma python library
> - Yaml python library

-----

#### [SigMF Expansion](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigmf_expand.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `sigmf_expand`

Expands a SigMF Recording object into a SigMF Expanded Recording object, extracts a SigMF archive into a SigMF Recording object.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigmf_expand.py)]

- **features**:
>

-----

#### [Silent Push Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/silentpush.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `silentpush`

Retrieve domain and IP risk and infrastructure context from Silent Push.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/silentpush.py)] · [Guide](expansion/silentpush.md)

- **features**:
>Uses the documented enrich endpoint with x-api-key authentication. URL inputs query only the hostname. IPv4 and IPv6 use their respective endpoints. Risk scores and flags remain in a referenced annotation; AS numbers, reverse DNS and nameservers become pivotable attributes. Does not submit or scan URLs.

- **config**:
>apikey

- **input**:
>domain, hostname, ip-src, ip-dst, url MISP attribute.

- **output**:
>A context annotation and related ASN and hostname attributes.

- **references**:
>https://help.silentpush.com/docs/get-enrichment-data

- **requirements**:
>requests

-----

#### [SoChain](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sochain.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance) · **Module** `sochain`

Get the balance, activity, counterparties and address poisoning findings of a BTC, LTC, DOGE or ZEC address from SoChain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sochain.py)] · [Guide](expansion/sochain.json)

- **features**:
>Query the SoChain API v3 for a btc attribute or a coin-address object. A btc attribute is looked up on Bitcoin. A coin-address object is looked up on the network named by its symbol (BTC, LTC, DOGE or ZEC); without a symbol, the network is the first of Bitcoin, Litecoin, Dogecoin and Zcash on which SoChain says the address is valid.
>
>The result is a coin-address object with the balance, total received and sent, the number of transactions and the first and last activity, referencing the input. Recent counterparties are returned as coin-address objects linked with `paid` references (5 on hover, 50 when the magnifying glass is clicked), whose comments give the amount, transaction and block. When look-alike addresses sent the address dust to poison its history, each one is returned as a coin-address object that `impersonates` the address it copies.
>
>No API key is needed for up to 2,500 lookups a day per IP. With a key from https://sochain.com/dashboard, lookups count against that account's plan.

- **config**:
>apikey

- **input**:
>A btc attribute, or a coin-address object with a BTC, LTC, DOGE or ZEC address.

- **output**:
>coin-address objects: the address, its recent counterparties and any look-alike addresses.

- **references**:
> - https://sochain.com/docs
> - https://sochain.com/api/v3/openapi.json

- **requirements**:
> - requests
> - PyMISP

-----

#### [Socialscan Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/socialscan.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `socialscan`

A hover module to get information on the availability of an email address or username on some online platforms.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/socialscan.py)]

- **features**:
>The module takes an email address or username as input and check its availability on some online platforms. The results for each platform are then returned to see if the email address or the username is used, available or if there is an issue with it.

- **input**:
>An email address or usename attribute.

- **output**:
>One user-account object per online platform the email address or username has an account on.

- **references**:
>https://github.com/iojw/socialscan

- **requirements**:
>The socialscan python library

-----

#### [SOCRadar Threat Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/socradar_lookup.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `socradar_lookup`

<img src=logos/socradar.png height=60>

Enrich MISP attributes with SOCRadar threat intelligence. Queries SOCRadar IoC Enrichment API for categorization, malware families, threat actors, confidence scores, feed source history, and geographic attribution.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/socradar_lookup.py)]

- **features**:
>Query SOCRadar IoC Enrichment API to enrich MISP attributes with threat intelligence context. Supports IP, domain, URL, hash, and email lookups. Two modes: STIX (fast) and Full (detailed with categorization, history, and optional AI insight). Requires a SOCRadar Advanced Threat Intelligence API key.

- **config**:
> - socradar_api_key
> - socradar_api_url
> - socradar_mode
> - socradar_ai_insight

- **input**:
>A MISP attribute of type ip-src, ip-dst, domain, hostname, url, md5, sha1, sha256, email-src, or email-dst.

- **output**:
>Enrichment data including categorization, malware families, threat actors, confidence score, SOCRadar threat score, feed source history, and country attribution.

- **references**:
> - https://socradar.io
> - https://platform.socradar.com

- **requirements**:
>requests

-----

#### [Sophos Central Alert](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_alert.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents) · **Module** `sophos_alert`

Retrieve a Sophos Common API alert by its UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_alert.py)] · [Guide](expansion/sophos_alert.md)

- **features**:
>Reads one alert and its associated agent and user when available.

- **config**:
> - client_id
> - client_secret

- **input**:
>uuid

- **output**:
>Returns an edr-report and an optional user-account object.

- **references**:
>https://developer.sophos.com/reference/common-v1/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Sophos Audit Events](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_audit.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `sophos_audit`

Find Sophos audit activity by origin IP or actor email.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_audit.py)] · [Guide](expansion/sophos_audit.md)

- **features**:
>Filters the global Audit Events API over the past seven days.

- **config**:
> - client_id
> - client_secret

- **input**:
>ip-src, ip-dst, email, email-src, email-dst, target-email

- **output**:
>Returns user-action objects linked to available user-account and ip-port objects.

- **references**:
>https://developer.sophos.com/audit-events/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Sophos Fusion Case](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_case.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management) · **Module** `sophos_case`

Retrieve a Sophos Fusion case and evidence references by case UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_case.py)] · [Guide](expansion/sophos_case.md)

- **features**:
>Reads case details and up to 50 references of each evidence type from Cases GraphQL. A case comment flags truncation.

- **config**:
> - client_id
> - client_secret

- **input**:
>uuid

- **output**:
>Returns an incident linked to edr-report objects with detection and event IDs.

- **references**:
>https://developer.sophos.com/cases-graphql/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Sophos Fusion Detection](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_detection.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `sophos_detection`

Retrieve a Sophos Fusion detection by ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_detection.py)] · [Guide](expansion/sophos_detection.md)

- **features**:
>Pass only a Sophos detection ID. Queries Detections GraphQL for the detection, its techniques and first and last contributing event IDs.

- **config**:
> - client_id
> - client_secret

- **input**:
>uuid, text

- **output**:
>Returns a report linked to available attack-pattern and edr-report objects.

- **references**:
>https://developer.sophos.com/detections-graphql/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Sophos Email Quarantine](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_email.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `sophos_email`

Find quarantined email by sender, recipient, subject, attachment name or Sophos email UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_email.py)] · [Guide](expansion/sophos_email.md)

- **features**:
>Checks exact matches in the past seven days of standard quarantine. Only message and attachment metadata are retrieved.

- **config**:
> - client_id
> - client_secret

- **input**:
>email-src, email-dst, email-subject, email-attachment, uuid

- **output**:
>Returns email and linked file objects.

- **references**:
>https://developer.sophos.com/email-quarantine/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Sophos Endpoint](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_endpoint.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `sophos_endpoint`

Look up managed computers and servers in a Sophos tenant.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_endpoint.py)] · [Guide](expansion/sophos_endpoint.md)

- **features**:
>Matches a hostname, IP address, MAC address or endpoint UUID. Hostname substring matches are filtered locally.

- **config**:
> - client_id
> - client_secret

- **input**:
>hostname, ip-src, ip-dst, mac-address, uuid

- **output**:
>Returns device objects with OS, health and network addresses.

- **references**:
>https://developer.sophos.com/reference/endpoint-v1/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Sophos Fusion Event](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_event.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents) · **Module** `sophos_event`

Retrieve a Sophos Fusion event by resource name.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_event.py)] · [Guide](expansion/sophos_event.md)

- **features**:
>Pass only the event resource name from a case or detection, unchanged. Queries Events GraphQL for event details and related techniques.

- **config**:
> - client_id
> - client_secret

- **input**:
>text

- **output**:
>Returns an edr-report with optional process and attack-pattern objects.

- **references**:
>https://developer.sophos.com/events-graphql/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Sophos Mobile Scan Results](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_mobile.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `sophos_mobile`

Look up a managed mobile device and its Intercept X scan results by Sophos device UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophos_mobile.py)] · [Guide](expansion/sophos_mobile.md)

- **features**:
>Reads device details and the first page of up to 50 scan results. A device comment flags additional pages.

- **config**:
> - client_id
> - client_secret

- **input**:
>uuid

- **output**:
>Returns a device linked to av-signature objects.

- **references**:
>https://developer.sophos.com/reference/mobile-v1/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [SophosLabs Intelix Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophoslabs_intelix.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `sophoslabs_intelix`

<img src=logos/sophoslabs_intelix.svg height=60>

An expansion module to query the Sophoslabs intelix API to get additional information about an ip address, url, domain or sha256 attribute.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophoslabs_intelix.py)]

- **features**:
>The module takes an ip address, url, domain or sha256 attribute and queries the SophosLabs Intelix API with the attribute value. The result of this query is a SophosLabs Intelix hash report, or an ip or url lookup, that is then parsed and returned in a MISP object.

- **config**:
> - client_id
> - client_secret
> - region

- **input**:
>An ip address, url, domain or sha256 attribute.

- **output**:
>SophosLabs Intelix report and lookup objects

- **references**:
>https://aws.amazon.com/marketplace/pp/B07SLZPMCS

- **requirements**:
>A client_id and client_secret pair to authenticate to the SophosLabs Intelix API

-----

#### [URL Archiver](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sourcecache.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `sourcecache`

Module to cache web pages of analysis reports, OSINT sources. The module returns a page-capture object holding the cached page.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sourcecache.py)]

- **features**:
>This module takes a link or url attribute as input and caches the related web page. It returns a page-capture object holding the cached page, the URL it was fetched from and the date of the capture.

- **config**:
>archivepath

- **input**:
>A link or url attribute.

- **output**:
>A page-capture object holding the cached page.

- **references**:
>https://github.com/adulau/url_archiver

- **requirements**:
>urlarchiver: python library to fetch and archive URL on the file-system

-----

#### [SpamAssassin Email Report](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/spamassassin.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `spamassassin`

Score a MISP email attachment through an administrator-configured SpamAssassin daemon.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/spamassassin.py)] · [Guide](expansion/spamassassin.md)

- **features**:
>Sends one RFC 5322 message to spamd's REPORT command. Set MISP_SPAMD_HOST and MISP_SPAMD_PORT on the module server. Returns the daemon verdict, score, threshold and report in a linked annotation.

- **input**:
>One Base64-encoded email attachment, up to 5 MiB decoded.

- **output**:
>A linked annotation with SpamAssassin report and inherited source observation dates.

- **references**:
>https://spamassassin.apache.org/full/4.0.x/doc/spamd.html

- **requirements**:
>A reachable SpamAssassin spamd service

-----

#### [SpamCop Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/spamcop.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `spamcop`

Check an IPv4 address against the SpamCop Blocking List (SCBL).
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/spamcop.py)]

- **features**:
>Queries bl.spamcop.net using the reversed IPv4 address and accepts the documented 127.0.0.2 A record as a listing. A positive result produces a suspicious reputation object linked to the input attribute, with a SpamCop lookup URL. An address that is not listed produces an informational error, not a benign verdict. DNS failures and unexpected response codes are reported separately. No API key is required. The optional timeout setting is a positive number of seconds (default: 5). IPv6 addresses are not supported.

- **config**:
>timeout

- **input**:
>An ip-src or ip-dst attribute containing an IPv4 address.

- **output**:
>A reputation object describing a SpamCop listing and referencing the original IP attribute.

- **references**:
> - https://www.spamcop.net/fom-serve/cache/351.html
> - https://www.spamcop.net/fom-serve/cache/291.html

- **requirements**:
>dnspython

-----

#### [Splunk Saved Search Results](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/splunk_saved_search.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `splunk_saved_search`

Correlate an observable with completed results of an administrator-selected Splunk saved search.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/splunk_saved_search.py)] · [Guide](expansion/splunk_saved_search.md)

- **features**:
>Read archived job results, match input values locally and return linked observation annotations.

- **config**:
> - max_rows
> - max_results

- **input**:
>A domain, hostname, IP address, URL or sample hash.

- **output**:
>Linked annotations for matching Splunk result rows.

- **references**:
>https://help.splunk.com/en/splunk-enterprise/rest-api-reference/9.1/search-endpoints/search-endpoint-descriptions

- **requirements**:
> - pymisp
> - requests
> - Read access to an existing Splunk search job

-----

#### [SSH Fingerprint](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ssh_fingerprint.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `ssh_fingerprint`

Grab SSH server fingerprint from an IP and return as passive-ssh MISP object.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ssh_fingerprint.py)]

- **features**:
>The module takes an IP address attribute as input, connects to port 22, performs the SSH protocol version exchange and key exchange init to extract the server host key algorithms and SSH banner. Returns a structured passive-ssh MISP object. Useful for detecting MitM attacks or verifying server identity.

- **input**:
>An IP address attribute (ip-src or ip-dst).

- **output**:
>passive-ssh MISP object with banner and fingerprint.

- **references**:
>https://tools.ietf.org/html/rfc4253

-----

#### [Qualys SSL Labs](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ssllabs.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys) · **Module** `ssllabs`

Retrieve SSL Labs API v4 TLS assessments, endpoint grades and certificate details for a hostname.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ssllabs.py)] · [Guide](expansion/ssllabs.md)

- **features**:
>Requires an organization `email` already registered with SSL Labs API v4. No registration is performed by this module. Set `allow_scan` to true before any API request is made. The analyze endpoint can start an assessment even when cached results are requested. Cached reports up to `max_age` hours old (default 24) are preferred; a cache miss can start a scan. Such assessments run on Qualys servers and can take minutes. Each invocation makes one API call and returns progress; run the module again later to retrieve the result. It never forces a restart with startNew and does not publish a report on the public results board. Complete results include endpoint grades, protocols, cipher suites and weakness-test results as contextual annotations, endpoint ip-port objects and x509 certificate objects. Partial or failed endpoints are labelled and are not assigned a successful grade. Numeric test statuses are retained without interpreting unknown/error values as vulnerabilities. All enrichment has to_ids disabled.

- **config**:
> - email
> - allow_scan
> - max_age

- **input**:
>domain, hostname MISP attribute.

- **output**:
>Referenced progress/assessment annotations, endpoint ip-port objects and x509 objects.

- **references**:
> - https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md
> - https://www.ssllabs.com/about/terms.html

- **requirements**:
> - requests
> - An email registered with SSL Labs API v4

-----

#### [Stairwell Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stairwell.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `stairwell`

<img src=logos/stairwell.png height=60>

Module to query the Stairwell API to get additional information about the input hash attribute
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stairwell.py)]

- **features**:
>The module takes a hash attribute as input and queries Stariwell's API to fetch additional data about it. The result, if the payload is observed in Stariwell, is a file object describing the file the input hash is related to.

- **config**:
>apikey

- **input**:
>A hash attribute (md5, sha1, sha256).

- **output**:
>File object related to the input attribute found on Stairwell platform.

- **references**:
> - https://stairwell.com
> - https://docs.stairwell.com

- **requirements**:
>Access to Stairwell platform (apikey)

-----

#### [STIX2 Pattern Generator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stix2_pattern.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `stix2_pattern`

<img src=logos/stix.png height=60>

Generate a validated STIX 2.1 pattern from a MISP attribute.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stix2_pattern.py)] · [Guide](expansion/stix2_pattern.md)

- **features**:
>Uses the public misp-stix MISPtoSTIX21Parser mapping, then validates the complete STIX 2.1 pattern. Composite values remain conjunctions. Supports both standard attribute requests and legacy type/value requests. Generation is explicit and also works for non-IDS source attributes. Conversion warnings or errors are returned instead of a partial pattern. No external service is contacted. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/expansion/stix2_pattern.md).

- **input**:
>A supported MISP indicator attribute, including filename/hash and address/port composites.

- **output**:
>A stix2-pattern attribute in MISP standard format.

- **references**:
> - https://github.com/MISP/misp-stix
> - https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html

- **require_standard_format**:
>True

- **requirements**:
>misp-stix (included in the all extra)

-----

#### [STIX2 Pattern Syntax Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stix2_pattern_syntax_validator.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `stix2_pattern_syntax_validator`

<img src=logos/stix.png height=60>

An expansion hover module to perform a syntax check on stix2 patterns.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stix2_pattern_syntax_validator.py)]

- **features**:
>This module takes a STIX2 pattern attribute as input and performs a syntax check on it.
>
>It displays then that the rule is valid if it is the case, and the error related to the rule otherwise.

- **input**:
>A STIX2 pattern attribute.

- **output**:
>Text describing the validity of the STIX2 pattern.

- **references**:
>[STIX2.0 patterning specifications](http://docs.oasis-open.org/cti/stix/v2.0/cs01/part5-stix-patterning/stix-v2.0-cs01-part5-stix-patterning.html)

- **requirements**:
>stix2patterns python library

-----

#### [StopForumSpam](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stopforumspam.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `stopforumspam`

Check StopForumSpam for existing IP address or email abuse reports.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stopforumspam.py)] · [Guide](expansion/stopforumspam.md)

- **features**:
>Returns a linked annotation with report count, confidence and Tor or blocklist context when available. Only provider-reported observation dates are used. Lookups send the attribute value to StopForumSpam.

- **input**:
>An IP address or email address.

- **output**:
>A linked StopForumSpam annotation.

- **references**:
>https://www.stopforumspam.com/usage

- **requirements**:
> - requests
> - pymisp

-----

#### [Symantec Threat Intel Network History](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_history.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation) · **Module** `symantec_history`

Retrieve Symantec category changes and risk level history for a network indicator.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_history.py)] · [Guide](expansion/symantec_history.md)

- **features**:
>Each update becomes a separate annotation linked to the input. Categories and risk levels have independent timelines. The modification date records when Symantec updated that entry.

- **config**:
> - region
> - oauth_credentials
> - token

- **input**:
>domain, hostname, ip-src, ip-dst, url

- **output**:
>Linked MISP objects (annotation).

- **references**:
> - https://apidocs.securitycloud.symantec.com/#/doc?id=insight_api
> - https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_insight

- **requirements**:
> - requests
> - pymisp
> - Symantec Endpoint Security or CBX Threat Intel read access

-----

#### [Symantec Threat Intel Insight](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_insight.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `symantec_insight`

Look up file and network reputation, confidence, prevalence and targeting in Symantec Threat Intel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_insight.py)] · [Guide](expansion/symantec_insight.md)

- **features**:
>The reputation object maps BAD to malicious, GOOD to benign and UNKNOWN to unknown. The score is reputation confidence. Symantec's original verdict, prevalence, target countries and industries, actors, network categories and risk level are kept in the object text. Associated bulletins become linked report objects.

- **config**:
> - region
> - oauth_credentials
> - token

- **input**:
>sha256, domain, hostname, ip-src, ip-dst, url

- **output**:
>Linked MISP objects (reputation, report, annotation).

- **references**:
> - https://apidocs.securitycloud.symantec.com/#/doc?id=insight_api
> - https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_insight

- **requirements**:
> - requests
> - pymisp
> - Symantec Endpoint Security or CBX Threat Intel read access

-----

#### [Symantec Threat Intel Process Chain](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_process_chain.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `symantec_process_chain`

Retrieve ranked process lineages from Symantec telemetry for a SHA-256 hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_process_chain.py)] · [Guide](expansion/symantec_process_chain.md)

- **features**:
>Each lineage keeps its rank. File objects record image hashes and named processes reference their images. Parent and child references preserve the direction of execution relative to the submitted hash.

- **config**:
> - region
> - oauth_credentials
> - token

- **input**:
>sha256

- **output**:
>Linked MISP objects (file, process, annotation).

- **references**:
> - https://apidocs.securitycloud.symantec.com/#/doc?id=process_chain_api
> - https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_process_chain

- **requirements**:
> - requests
> - pymisp
> - Symantec Endpoint Security or CBX Threat Intel read access

-----

#### [Symantec Threat Intel Protection](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_protection.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `symantec_protection`

Retrieve Symantec protection records for a file hash, domain or CVE identifier.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_protection.py)] · [Guide](expansion/symantec_protection.md)

- **features**:
>Each named detection becomes an av-signature object with its Symantec technology and first definition set version. Records without a signature are preserved as annotations.

- **config**:
> - region
> - oauth_credentials
> - token

- **input**:
>sha256, domain, hostname, vulnerability

- **output**:
>Linked MISP objects (av-signature, annotation).

- **references**:
> - https://apidocs.securitycloud.symantec.com/#/doc?id=protection
> - https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_protected

- **requirements**:
> - requests
> - pymisp
> - Symantec Endpoint Security or CBX Threat Intel read access

-----

#### [Symantec Threat Intel Related Indicators](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_related.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `symantec_related`

Find indicators that Symantec associates with a file or network indicator.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/symantec_related.py)] · [Guide](expansion/symantec_related.md)

- **features**:
>Each distinct indicator becomes a file, domain-ip or url object. Reference comments record Symantec's relationship reasons. A shared actor or signature alone does not establish a DNS resolution or a malicious verdict.

- **config**:
> - region
> - oauth_credentials
> - token

- **input**:
>sha256, domain, hostname, ip-src, ip-dst, url

- **output**:
>Linked MISP objects (file, domain-ip, url, annotation).

- **references**:
> - https://apidocs.securitycloud.symantec.com/#/doc?id=related_api
> - https://apidocs.securitycloud.symantec.com/#/doc?id=cbx_ti_data_related

- **requirements**:
> - requests
> - pymisp
> - Symantec Endpoint Security or CBX Threat Intel read access

-----

#### [Team Cymru Malware Hash Registry](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/team_cymru_mhr.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `team_cymru_mhr`

Look up a file hash in Team Cymru's Malware Hash Registry using DNS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/team_cymru_mhr.py)] · [Guide](expansion/team_cymru_mhr.md)

- **features**:
>Returns the registry's latest observation and antivirus detection percentage.

- **input**:
>An MD5, SHA-1 or SHA-256 hash.

- **output**:
>A file object and a linked Malware Hash Registry annotation when a record exists.

- **references**:
>https://www.team-cymru.com/mhr

- **requirements**:
> - dnspython
> - pymisp

-----

#### [Team Cymru Scout](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/team_cymru_scout.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `team_cymru_scout`

Retrieve Scout foundation intelligence for an IP address or search for a domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/team_cymru_scout.py)] · [Guide](expansion/team_cymru_scout.md)

- **features**:
>Uses Bearer authentication against /ip/foundation?ips= for IPv4/IPv6 or /search?query= for domains. Returned STIX 2 bundles are converted using misp-stix, preserving relationships, source context and markings. No data is submitted to an analysis queue. Install the all dependency extra for misp-stix support.

- **config**:
>apikey

- **input**:
>domain, hostname, ip-src, ip-dst MISP attribute.

- **output**:
>MISP attributes, objects and tags converted from Scout STIX intelligence.

- **references**:
>https://scout.cymru.com/

- **requirements**:
> - requests
> - misp-stix (included in the all extra)

-----

#### [Team Cymru Scout Search](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/team_cymru_scout_search.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `team_cymru_scout_search`

Run an explicit Scout search query and import the returned intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/team_cymru_scout_search.py)] · [Guide](expansion/team_cymru_scout_search.md)

- **features**:
>The text attribute is used verbatim as Scout search syntax; no MISP or STIX pattern is inferred. Uses GET /search with query and days parameters. days defaults to 7 (1-90). STIX 2 results are converted by misp-stix, preserving relationships, source context and markings. Install the all dependency extra for misp-stix support.

- **config**:
> - apikey
> - days

- **input**:
>text MISP attribute.

- **output**:
>MISP attributes, objects and tags converted from Scout search results.

- **references**:
>https://scout.cymru.com/

- **requirements**:
> - requests
> - misp-stix (included in the all extra)

-----

#### [ThreatCrowd Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatcrowd.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `threatcrowd`

<img src=logos/threatcrowd.png height=60>

Module to get information from ThreatCrowd.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatcrowd.py)]

- **features**:
>This module takes a MISP attribute as input and queries ThreatCrowd with it.
>
>The result of this query is then parsed and some data is mapped into MISP attributes in order to enrich the input attribute.

- **input**:
>A MISP attribute included in the following list:
>- hostname
>- domain
>- ip-src
>- ip-dst
>- md5
>- sha1
>- sha256
>- sha512
>- whois-registrant-email

- **output**:
>MISP attributes mapped from the result of the query on ThreatCrowd, included in the following list:
>- domain
>- ip-src
>- ip-dst
>- text
>- md5
>- sha1
>- sha256
>- sha512
>- hostname
>- whois-registrant-email

- **references**:
>https://www.threatcrowd.org/

-----

#### [ThreadFox Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatfox.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `threatfox`

Module to search for an IOC on ThreatFox by abuse.ch.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatfox.py)]

- **features**:
>

- **config**:
>auth_key

-----

#### [ThreatMiner Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatminer.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `threatminer`

<img src=logos/threatminer.png height=60>

Module to get information from ThreatMiner.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatminer.py)]

- **features**:
>This module takes a MISP attribute as input and queries ThreatMiner with it.
>
>The result of this query is then parsed and some data is mapped into MISP attributes in order to enrich the input attribute.

- **input**:
>A MISP attribute included in the following list:
>- hostname
>- domain
>- ip-src
>- ip-dst
>- md5
>- sha1
>- sha256
>- sha512

- **output**:
>MISP attributes mapped from the result of the query on ThreatMiner, included in the following list:
>- domain
>- ip-src
>- ip-dst
>- text
>- md5
>- sha1
>- sha256
>- sha512
>- ssdeep
>- authentihash
>- filename
>- whois-registrant-email
>- url
>- link

- **references**:
>https://www.threatminer.org/

-----

#### [Tines Record Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tines_record_lookup.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `tines_record_lookup`

Find a MISP observable in a selected Tines record type and field using Records v2 search.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tines_record_lookup.py)] · [Guide](expansion/tines_record_lookup.md)

- **features**:
>Uses a literal EQUAL filter against an explicit numeric field ID. Queries the read-only Records v2 search API, preserves source attributes and returns a referenced annotation with records and completeness. Artifact handles and pagination links are not fetched. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/tines_record_lookup.md.

- **config**:
> - url
> - api_key
> - record_type_id
> - field_id
> - limit
> - test_mode
> - timeout

- **data-source**:
>external

- **input**:
>A supported observable or text attribute with a UUID and a non-empty string value.

- **output**:
>Original attribute and a non-IDS annotation of Tines record matches and pagination completeness.

- **references**:
> - https://www.tines.com/stories/docs/api/authentication/
> - https://www.tines.com/stories/docs/api/records/search/

- **requirements**:
>Tines API access to the selected record type and its search field.

-----

#### [TLS Certificate Check](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tls_certificate_check.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys) · **Module** `tls_certificate_check`

Extract TLS certificate details from a domain and return as x509 MISP object.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tls_certificate_check.py)]

- **features**:
>The module takes a domain or hostname attribute as input, connects to port 443, performs a TLS handshake and extracts certificate details. Returns a structured x509 MISP object with subject, issuer, validity, SANs, serial number, and protocol version. No external API required.

- **input**:
>A domain or hostname attribute.

- **output**:
>x509 MISP object with certificate details.

- **references**:
>https://tools.ietf.org/html/rfc5246

-----

#### [Tor Project Exit Observations](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tor_project.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `tor_project`

Look up an IP address in the Tor Project's exit-address feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tor_project.py)] · [Guide](expansion/tor_project.md)

- **features**:
>Returns a tor-node object per matching relay fingerprint. Observation dates come from ExitAddress rows in the current feed. Relay descriptor publication is stored separately. An absent address produces no enrichment.

- **input**:
>An ip-src or ip-dst attribute.

- **output**:
>Linked tor-node objects with exit address, relay fingerprint and observation window.

- **references**:
> - https://check.torproject.org/exit-addresses
> - https://metrics.torproject.org/collector.html#tor-exit-lists

- **requirements**:
> - requests
> - pymisp

-----

#### [Torq Observable Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/torq_observable_lookup.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `torq_observable_lookup`

Look up a MISP observable in Torq and return verified matches with reputation and threat intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/torq_observable_lookup.py)] · [Guide](expansion/torq_observable_lookup.md)

- **features**:
>Uses the read-only observable query API and verifies typed values locally because search may be broader than equality. Returns a referenced non-IDS annotation with reputation, enrichment and completeness. Supports regional API bases, OAuth client credentials and existing bearer tokens. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/torq_observable_lookup.md.

- **config**:
> - region
> - client_id
> - client_secret
> - access_token
> - limit
> - timeout

- **data-source**:
>external

- **input**:
>Domain/hostname, IP, MD5/SHA1/SHA256, URL, email or filename attribute with a valid UUID.

- **output**:
>Original attribute and referenced annotation with exact typed matches and search completeness.

- **references**:
> - https://developers.torq.io/apidocs/overview
> - https://developers.torq.io/apidocs/authentication
> - https://developers.torq.io/apidocs/query-observables

- **requirements**:
>Torq API credentials for the workspace with permission to query observables.

-----

#### [Trellix EDR Investigation](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_edr_investigation.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `trellix_edr_investigation`

Look up a Trellix EDR investigation by UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_edr_investigation.py)] · [Guide](expansion/trellix_edr_investigation.md)

- **features**:
>Returns the investigation name, ID, summary, case type, priority and status. Excludes ownership and evidence details.

- **config**:
> - client_id
> - client_secret
> - api_key

- **input**:
>uuid

- **output**:
>Returns forensic-case objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix EDR Threat](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_edr_threat.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `trellix_edr_threat`

Look up an EDR threat by numeric threat ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_edr_threat.py)] · [Guide](expansion/trellix_edr_threat.md)

- **features**:
>Links an EDR report with the threat name, severity, score and status to an optional file containing the reported hashes.

- **config**:
> - client_id
> - client_secret
> - api_key

- **input**:
>counter

- **output**:
>Returns edr-report and file objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix ePO Device](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_epo_device.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `trellix_epo_device`

Look up ePO devices by computer name, IP, agent UUID or numeric device ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_epo_device.py)] · [Guide](expansion/trellix_epo_device.md)

- **features**:
>Checks exact matches locally and returns identifiers, network addresses, OS and management state. Reads up to four pages of 25 devices.

- **config**:
> - client_id
> - client_secret
> - api_key

- **input**:
>hostname, ip-src, ip-dst, uuid, counter

- **output**:
>Returns device objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix ePO Event](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_epo_event.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `trellix_epo_event`

Retrieve an ePO threat event by event UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_epo_event.py)] · [Guide](expansion/trellix_epo_event.md)

- **features**:
>Links the analyzer, threat details and action to an optional target file. Trellix documents a three-day retention period for events.

- **config**:
> - client_id
> - client_secret
> - api_key

- **input**:
>uuid

- **output**:
>Returns edr-report and file objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix Insights Campaign](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_insights_campaign.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `trellix_insights_campaign`

Find an Insights campaign by UUID or exact name and retrieve its indicators.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_insights_campaign.py)] · [Guide](expansion/trellix_insights_campaign.md)

- **features**:
>Links the campaign report to file hashes, IPs, domains, mutexes and URLs. Name lookups must match one campaign. The IOC query reads at most four pages of 25 entries.

- **config**:
> - client_id
> - client_secret
> - api_key
> - insights_scope

- **input**:
>uuid, campaign-name

- **output**:
>Returns report, domain-ip, file, mutex and url objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix Insights Event](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_insights_event.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `trellix_insights_event`

Retrieve Insights executions by file hash or campaign UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_insights_event.py)] · [Guide](expansion/trellix_insights_event.md)

- **features**:
>Fetches up to four pages of 25 events. Links execution IDs and agent IDs to the observed files and omits tenant and server IDs.

- **config**:
> - client_id
> - client_secret
> - api_key
> - insights_scope

- **input**:
>md5, sha256, uuid

- **output**:
>Returns edr-report and file objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix Insights File](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_insights_file.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `trellix_insights_file`

Look up a file by MD5 or SHA-256 in Trellix Insights.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_insights_file.py)] · [Guide](expansion/trellix_insights_file.md)

- **features**:
>Retrieves the available file hashes, size and classification without uploading file contents.

- **config**:
> - client_id
> - client_secret
> - api_key
> - insights_scope

- **input**:
>md5, sha256

- **output**:
>Returns file objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix Real Protect Samples](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_real_protect.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `trellix_real_protect`

Find samples associated with a file MD5 in Real Protect.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_real_protect.py)] · [Guide](expansion/trellix_real_protect.md)

- **features**:
>Returns distinct related hashes from up to four pages of 25 samples. Excludes the input hash and uses the API default lookback.

- **config**:
> - client_id
> - client_secret
> - api_key

- **input**:
>md5

- **output**:
>Returns file objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix XDR Alert](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_xdr_alert.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents) · **Module** `trellix_xdr_alert`

Retrieve an XDR alert by UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_xdr_alert.py)] · [Guide](expansion/trellix_xdr_alert.md)

- **features**:
>Includes the alert name, message, rule, risk, status and ATT&CK identifiers. Excludes assignee details and analyst notes.

- **config**:
> - client_id
> - client_secret
> - api_key

- **input**:
>uuid

- **output**:
>Returns edr-report objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [Trellix XDR Case](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_xdr_case.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management) · **Module** `trellix_xdr_case`

Look up an XDR case by numeric case ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trellix_xdr_case.py)] · [Guide](expansion/trellix_xdr_case.md)

- **features**:
>Returns the case name, summary, description, severity, status and alert count. Omits user records, notes and entries.

- **config**:
> - client_id
> - client_secret
> - api_key

- **input**:
>counter

- **output**:
>Returns forensic-case objects.

- **references**:
>https://developer.manage.trellix.com/public/mvision/apis/home

- **requirements**:
> - requests
> - pymisp
> - Trellix tenant API key and OAuth client credentials

-----

#### [TrendAI Vision One Email Activity](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trend_vision_one_email.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `trend_vision_one_email`

Find Vision One email activity by sender, recipient, Message-ID or destination URL.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trend_vision_one_email.py)] · [Guide](expansion/trend_vision_one_email.md)

- **features**:
>Checks the exact value in each matching message. Real links become URL objects linked to the email. Results omit message bodies, raw headers and mailbox identifiers.

- **config**:
>token

- **input**:
>email-src, email-dst, email-message-id, url

- **output**:
>Linked MISP objects (email, url).

- **references**:
> - https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response
> - https://github.com/trendmicro/tm-v1-schema/blob/main/doc/Email%20Activity%20Data.yaml
> - https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/search

- **requirements**:
> - requests
> - pymisp
> - TrendAI Vision One API read access

-----

#### [TrendAI Vision One Endpoint](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trend_vision_one_endpoint.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `trend_vision_one_endpoint`

Look up a Vision One endpoint by name, agent GUID or IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trend_vision_one_endpoint.py)] · [Guide](expansion/trend_vision_one_endpoint.md)

- **features**:
>Uses the endpoint inventory query and checks each result for an exact match. The device alias stores the agent GUID. Names, MAC addresses and IPs are read from the inventory value fields. Login accounts are omitted.

- **config**:
>token

- **input**:
>hostname, uuid, ip-src, ip-dst

- **output**:
>Linked MISP objects (device).

- **references**:
> - https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response
> - https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/search

- **requirements**:
> - requests
> - pymisp
> - TrendAI Vision One API read access

-----

#### [Triage Report Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/triage_query.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `triage_query`

Retrieve Triage overview reports by trusted report link or search existing analyses by file hash. api_url defaults to https://tria.ge/api; configure https://private.tria.ge/api for private accounts. Overview reports preserve verdicts, signatures, extracted configuration and available analysis metadata. This module performs lookups only. It does not submit samples or poll unfinished tasks.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/triage_query.py)] · [Guide](expansion/triage_query.md)

- **features**:
>Retrieve Triage overview reports by trusted report link or search existing analyses by file hash. api_url defaults to https://tria.ge/api; configure https://private.tria.ge/api for private accounts. Overview reports preserve verdicts, signatures, extracted configuration and available analysis metadata. This module performs lookups only. It does not submit samples or poll unfinished tasks.

- **config**:
> - api_key
> - api_url
> - max_results

- **data-source**:
>external

- **input**:
>link, md5, sha1, sha256

- **output**:
>MISP objects linked to the original attribute.

- **references**:
>https://tria.ge/docs/

- **requirements**:
> - requests
> - pymisp

-----

#### [Triage Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/triage_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `triage_submit`

Module to submit samples to tria.ge
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/triage_submit.py)]

- **config**:
> - apikey
> - url_mode

-----

#### [TruSTAR Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trustar_enrich.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `trustar_enrich`

<img src=logos/trustar.png height=60>

Module to get enrich indicators with TruSTAR.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trustar_enrich.py)]

- **features**:
>This module enriches MISP attributes with scoring and metadata from TruSTAR.
>
>The TruSTAR indicator summary is appended to the attributes along with links to any associated reports.

- **config**:
> - user_api_key
> - user_api_secret
> - enclave_ids

- **input**:
>Any of the following MISP attributes:
>- btc
>- domain
>- email-src
>- filename
>- hostname
>- ip-src
>- ip-dst
>- md5
>- sha1
>- sha256
>- url

- **output**:
>MISP attributes enriched with indicator summary data from the TruSTAR API. Data includes a severity level score and additional source and scoring info.

- **references**:
>https://docs.trustar.co/api/v13/indicators/get_indicator_summaries.html

-----

#### [TweetFeed Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tweetfeed.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `tweetfeed`

Look up an IOC in TweetFeed (tweetfeed.live), the free CC0 feed of URLs, domains, IPs and hashes shared by the infosec community on X/Twitter: who reported it and when, the source tweets and hashtags, cross-feed corroboration, AI-generated context and campaign membership.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tweetfeed.py)]

- **features**:
>The module takes an IP, domain, hostname, URL, MD5 or SHA-256 attribute and queries the TweetFeed API for it. Matches come back as microblog objects for the source tweets (reporter, hashtags, first/last seen), plus attributes for co-reported IOCs, AI-generated context, domain registration and hosting, IP network metadata, corroboration from other feeds and campaign membership. Everything returned is community reported and unverified: no MISP tag or confidence score is set from it. The live 365-day window is queried first, and IOCs older than that are looked up in TweetFeed's separate archive.

- **input**:
>An IP address, domain, hostname, URL, MD5 or SHA-256 attribute.

- **output**:
>microblog objects for the source tweets, domain-ip / text / link attributes with registration, network, corroboration, AI context and campaign data.

- **references**:
> - https://tweetfeed.live
> - https://tweetfeed.live/api/
> - https://tweetfeed.live/hunt/

- **requirements**:
>No API key required.

-----

#### [UnpacMe Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/unpac_me.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `unpac_me`

Find existing UnpacMe unpacking results for a SHA-256 hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/unpac_me.py)] · [Guide](expansion/unpac_me.md)

- **features**:
>Queries /api/v1/private/search/hash using Key authentication. max_results defaults to 25 (1-100). Each matching submission becomes a referenced annotation with its status, submission ID and timestamps. Unpacked child hashes become file objects linked to the original hash. Does not upload or download samples or wait for incomplete jobs. Result truncation is explicitly reported.

- **config**:
> - apikey
> - max_results

- **input**:
>sha256 MISP attribute.

- **output**:
>Submission annotations and unpacked-child file objects.

- **references**:
>https://api.unpac.me/

- **requirements**:
>requests

-----

#### [URL DNS and ASN Expansion](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/url_dns.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Routing and ASN](mkdocs/topics.md#routing-and-asn), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `url_dns`

Resolve URL hosts into IPv4/IPv6 IP-port objects and IPv4 ASN objects.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/url_dns.py)] · [Guide](expansion/url_dns.json)

- **features**:
>Resolve all A and AAAA records, create one TCP ip-port object per address, and query Team Cymru DNS for IPv4 origin ASNs. Explicit ports override HTTP/HTTPS defaults. Every object references the original URL attribute. ASN failures preserve endpoint results with an explanatory comment.

- **config**:
>nameserver

- **input**:
>A URL attribute with type, value and UUID.

- **output**:
>Linked ip-port objects for IPv4/IPv6 and asn objects for public IPv4 addresses.

- **references**:
>https://www.team-cymru.com/ip-asn-mapping

- **requirements**:
> - dnspython
> - PyMISP

-----

#### [URL Shortener Resolver](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/url_shortener.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `url_shortener`

Resolve known HTTP(S) URL shorteners into a shortened-link object.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/url_shortener.py)] · [Guide](expansion/url_shortener.json)

- **features**:
>Resolve known shorteners and optional additional_shorteners (comma-separated exact hostnames). Follow at most max_redirects HTTP redirects (default 10, maximum 20), using HEAD with streamed GET fallback on HTTP 405/501. timeout is per request (default 10 seconds, maximum 30); DNS uses the system resolver. Every hop must resolve exclusively to public addresses on ports 80/443. Connections are pinned to a validated address with TLS hostname verification. Return the original attribute and a shortened-link object with the final destination and ordered redirect history. No API key, proxy, browser, JavaScript or HTML redirect processing is used. Generated attributes have to_ids=false.

- **config**:
> - additional_shorteners
> - max_redirects
> - timeout

- **input**:
>A URL attribute containing type, value and UUID.

- **output**:
>A shortened-link object referencing the original URL attribute.

- **references**:
> - https://github.com/MISP/misp-modules/issues/260
> - https://github.com/MISP/misp-objects/blob/main/objects/shortened-link/definition.json

- **requirements**:
> - urllib3
> - certifi
> - idna
> - PyMISP
> - Direct outbound HTTP(S) and DNS access

-----

#### [URLhaus Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/urlhaus.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `urlhaus`

<img src=logos/urlhaus.png height=60>

Query of the URLhaus API to get additional information about the input attribute.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/urlhaus.py)]

- **features**:
>Module using the new format of modules able to return attributes and objects.
>
>The module takes one of the attribute type specified as input, and query the URLhaus API with it. If any result is returned by the API, attributes and objects are created accordingly.

- **config**:
>auth_key

- **input**:
>A domain, hostname, url, ip, md5 or sha256 attribute.

- **output**:
>MISP attributes & objects fetched from the result of the URLhaus API query.

- **references**:
>https://urlhaus.abuse.ch/

-----

#### [URLScan Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/urlscan.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `urlscan`

<img src=logos/urlscan.jpg height=60>

An expansion module to query urlscan.io.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/urlscan.py)] · [Guide](expansion/urlscan.md)

- **features**:
>This module takes a MISP attribute as input and queries urlscan.io with it.
>
>The scan result is returned as the objects it describes - the url and the domain-ip it resolved to, where it is hosted, the certificate it presented, the screenshot urlscan took and any verdict against it - rather than as a flat list of attributes that drops the relationships between them. Set mode=search to query existing results. Search accepts domains, hostnames, IPs, URLs and SHA-256, with an optional API key and a max_results limit (default 10, range 1-50). Observations are anchored to the provider's scan time.

- **config**:
> - apikey
> - mode
> - max_results

- **input**:
>A domain, hostname, IP, URL or (in search mode) SHA-256 attribute.

- **output**:
>url, domain-ip, geolocation, asn, x509, image and reputation objects describing the scan.

- **references**:
>https://urlscan.io/

- **requirements**:
>An access to the urlscan.io API

-----

#### [Validin DNS History](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/validin.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Network infrastructure](mkdocs/topics.md#network-infrastructure), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `validin`

<img src=logos/validin.png height=60>

Validin internet dataset expansion. Returns dns-records, web crawls, registration (WHOIS) records, and certificates from Validin's historic internet intelligence dataset.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/validin.py)]

- **features**:
>Queries Validin's datasets for: DNS history, subdomains, host responses, certificates and registration records (enterprise users only) to enrich domains and IPs in MISP. The configured lookback is 14 days for DNS, 21 days for web crawls, and 30 days for registration history. To set this up correctly, you need to configure: a Validin api key, a Validin endpoint (e.g. app.validin.com), and a result_limit, which defaults to 100.

- **config**:
> - endpoint
> - api_key
> - result_limit

- **input**:
>domain, hostname, or IP address.

- **output**:
>MISP dns-record objects plus optional subdomain attributes.

- **requirements**:
> - requests
> - pymisp

-----

#### [VARIoT db Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/variotdbs.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `variotdbs`

<img src=logos/variot.png height=60>

An expansion module to query the VARIoT db API for more information about a vulnerability.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/variotdbs.py)]

- **features**:
>The module takes a vulnerability attribute as input and queries que VARIoT db API to gather additional information.
>
>The `vuln` endpoint is queried first to look for additional information about the vulnerability itself.
>
>The `exploits` endpoint is also queried then to look for the information of the potential related exploits, which are parsed and added to the results using the `exploit` object template.

- **config**:
>API_key

- **input**:
>Vulnerability attribute.

- **output**:
>Additional information about the vulnerability, as it is stored on the VARIoT db, about the vulnerability itself, and the potential related exploits.

- **references**:
>https://www.variotdbs.pl/

- **requirements**:
>A VARIoT db API key (if you do not want to be limited to 100 queries / day)

-----

#### [VirusTotal v3 Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `virustotal`

<img src=logos/virustotal.png height=60>

Enrich observables with the VirusTotal v3 API
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal.py)]

- **features**:
>New format of modules able to return attributes and objects.
>
>A module to take a MISP attribute as input and query the VirusTotal API to get additional data about it.
>
>Compared to the [standard VirusTotal expansion module](https://github.com/MISP/misp-modules/blob/main/misp_modules/modules/expansion/virustotal_public.py), this module is made for advanced parsing of VirusTotal report, with a recursive analysis of the elements found after the first request.
>
>Thus, it requires a higher request rate limit to avoid the API to return a 204 error (Request rate limit exceeded), and the data parsed from the different requests are returned as MISP attributes and objects, with the corresponding relations between each one of them.

- **config**:
> - apikey
> - event_limit
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password

- **input**:
>A domain, hash (md5, sha1, sha256 or sha512), hostname or IP address attribute.

- **output**:
>MISP attributes and objects resulting from the parsing of the VirusTotal report concerning the input attribute.

- **references**:
> - https://www.virustotal.com/
> - https://docs.virustotal.com/reference/overview

- **requirements**:
>An access to the VirusTotal API (apikey), with a high request rate limit.

-----

#### [VirusTotal Sample Downloader](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_downloader.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `virustotal_downloader`

Download an existing file from VirusTotal by hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_downloader.py)] · [Guide](expansion/virustotal_downloader.md)

- **features**:
>Requires a VirusTotal API key with file download entitlement. Uses GET /api/v3/files/{hash}/download. Streams at most max_size_mb (default 50, range 1-100) and verifies the downloaded file against the requested hash. Signed HTTPS redirects are followed without forwarding the API key. Returns raw bytes as a MISP attachment in a file object with MD5, SHA-1 and SHA-256 hashes; no sample is executed or submitted.

- **config**:
> - apikey
> - max_size_mb

- **input**:
>md5, sha1, sha256 MISP attribute.

- **output**:
>A file object with a binary attachment and verified hashes.

- **references**:
>https://docs.virustotal.com/reference/files-download

- **requirements**:
>requests

-----

#### [VirusTotal Public API Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_public.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `virustotal_public`

<img src=logos/virustotal.png height=60>

Enrich observables with the VirusTotal v3 public API
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_public.py)]

- **features**:
>New format of modules able to return attributes and objects.
>
>A module to take a MISP attribute as input and query the VirusTotal API to get additional data about it.
>
>Compared to the [more advanced VirusTotal expansion module](https://github.com/MISP/misp-modules/blob/main/misp_modules/modules/expansion/virustotal.py), this module is made for VirusTotal users who have a low request rate limit.
>
>Thus, it only queries the API once and returns the results that is parsed into MISP attributes and objects.

- **config**:
> - apikey
> - event_limit
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password

- **input**:
>A domain, hostname, ip, url or hash (md5, sha1, sha256 or sha512) attribute.

- **output**:
>MISP attributes and objects resulting from the parsing of the VirusTotal report concerning the input attribute.

- **references**:
> - https://www.virustotal.com
> - https://docs.virustotal.com/reference/overview

- **requirements**:
>An access to the VirusTotal API (apikey)

-----

#### [VirusTotal Upload](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_upload.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation) · **Module** `virustotal_upload`

<img src=logos/virustotal.png height=60>

Module to push malware samples to VirusTotal
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_upload.py)]

- **config**:
>virustotal_apikey

- **requirements**:
>requests library

-----

#### [VMRay Analyzer Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmray_analyzer.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `vmray_analyzer`

Retrieve existing VMRay sample and analysis context by file hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmray_analyzer.py)] · [Guide](expansion/vmray_analyzer.md)

- **features**:
>Set url to the HTTPS VMRay server URL and apikey to its API key. Queries /rest/sample/{hash-type}/{hash}, followed by /rest/analysis/sample/{sample_id}. Returns sample hashes, names, classifications, threat names, score, analysis status and report links. max_results defaults to 25 (1-100) for samples and analyses; continuation pages are reported as truncated. This lookup does not submit samples or wait for pending analyses. For full artifact import, use the VMRay import module.

- **config**:
> - apikey
> - url
> - max_results

- **input**:
>md5, sha1, sha256 MISP attribute.

- **output**:
>File objects, report links and referenced analysis annotations.

- **references**:
>https://www.vmray.com/

- **requirements**:
>requests

-----

#### [VMRay Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmray_submit.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `vmray_submit`

<img src=logos/vmray.png height=60>

Module to submit a sample to VMRay.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmray_submit.py)]

- **features**:
>This module takes an attachment or malware-sample attribute as input to query the VMRay API.
>
>The sample contained within the attribute in then enriched with data from VMRay mapped into MISP attributes.

- **config**:
> - apikey
> - url
> - shareable
> - do_not_reanalyze
> - do_not_include_vmrayjobids

- **input**:
>An attachment or malware-sample attribute.

- **output**:
>MISP attributes mapped from the result of the query on VMRay API, included in the following list:
>- text
>- sha1
>- sha256
>- md5
>- link

- **references**:
>https://www.vmray.com/

- **requirements**:
>An access to the VMRay API (apikey & url)

-----

#### [VMware NSX Defender Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmware_nsx.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `vmware_nsx`

<img src=logos/vmware_nsx.png height=60>

Module to enrich a file or URL with VMware NSX Defender.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmware_nsx.py)]

- **features**:
>This module takes an IoC such as file hash, file attachment, malware-sample or url as input to query VMware NSX Defender.
>
>The IoC is then enriched with data from VMware NSX Defender.

- **config**:
> - analysis_url
> - analysis_verify_ssl
> - analysis_key
> - analysis_api_token
> - vt_key
> - misp_url
> - misp_verify_ssl
> - misp_key

- **input**:
>File hash, attachment or URL to be enriched with VMware NSX Defender.

- **output**:
>Objects and tags generated by VMware NSX Defender.

- **references**:
>https://www.vmware.com

- **requirements**:
>The module requires a VMware NSX Defender Analysis `api_token` and `key`.

-----

#### [VPNDetection Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vpndetection.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `vpndetection`

<img src=logos/vpndetection.png height=60>

An expansion and hover module to check an IP address for VPN, privacy relay, Tor, hosting, CDN and proxy use with VPNDetection, with its country and ASN. It works without an API key, and a free key keeps the VPN flag.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vpndetection.py)]

- **features**:
>The module takes an IP address attribute as input and looks it up with the [VPNDetection API](https://vpndetection.io/api). It returns a geolocation object, an asn object, and a vpndetection-ip object with the detection flags that are set, each with its provider where one is known, its confidence and the date the address was last seen as such.
>
>The `api_key` is optional: the module works without one. Without a key the API answers whether the address is a privacy relay or a Tor relay, the relay's provider, the anycast flag, the country, the ASN and the reverse DNS hostname, and the VPN flag only on a caller's first lookups of a day. A free key keeps the VPN flag. A paid key also answers the hosting, CDN and residential, datacenter, mobile, ISP and public proxy flags, the VPN and hosting providers, the mobile carrier and satellite flags, whether the address runs an SSH, SMTP or web server, an open DNS resolver or BitTorrent, its region, city, postal code and coordinates, the organization it is registered to and its abuse contact. An answer that lacks a flag is marked partial and names what was not checked, so the address never reads as clean. Only the address itself is marked for detection (IDS), never its network, hostname or contacts. The key is sent in the Authorization header. Private and reserved addresses are not looked up. Terms: https://vpndetection.io/terms?utm_source=github&utm_medium=referral&utm_campaign=integration-misp, privacy: https://vpndetection.io/privacy?utm_source=github&utm_medium=referral&utm_campaign=integration-misp.

- **config**:
>api_key

- **input**:
>An IP address attribute (ip-src or ip-dst).

- **output**:
>A geolocation object with the country (with a paid key, down to the city), an asn object, and a vpndetection-ip object with the flags that are set and the provider, confidence and last-seen date behind each detection, and with a paid key the organization and abuse contact.

- **references**:
> - https://vpndetection.io/api
> - https://docs.vpndetection.io

- **requirements**:
>A VPNDetection API key (optional: a free key keeps the VPN flag, a paid key adds the other flags)

-----

#### [VulDB](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vuldb.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `vuldb`

Expand CVEs, VulDB identifiers and CPEs using the VulDB API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vuldb.py)] · [Guide](expansion/vuldb.md)

- **features**:
>Look up CVEs with an exact advanced search, VulDB IDs with an ID request, or CPEs with a product search. Returns one vulnerability object per entry, linked to the original attribute. apikey is required. details defaults to false; enabling it consumes one API credit per returned entry and requires the appropriate subscription. limit defaults to 10 (1-100); timeout defaults to 30 seconds (maximum 120). Null or blank optional settings use these defaults. One request is made per enrichment, without automatic retries or pagination. CPE search is experimental in VulDB; check version applicability before using the results. See the usage guide: https://github.com/MISP/misp-modules/blob/main/documentation/expansion/vuldb.md

- **config**:
> - apikey
> - details
> - limit
> - timeout

- **data-source**:
>external

- **input**:
>A vulnerability attribute containing a CVE, VULDB-67685 or numeric VulDB ID; or a CPE attribute.

- **output**:
>Vulnerability objects with identifiers, titles, dates and references; optional descriptions, CPEs and CVSS.

- **references**:
> - https://vuldb.com/
> - https://vuldb.com/kb/api

- **requirements**:
> - requests
> - pymisp
> - A VulDB API key

-----

#### [VulnDB Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulndb.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `vulndb`

<img src=logos/vulndb.png height=60>

Module to query VulnDB (Flashpoint).
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulndb.py)]

- **features**:
>This module takes a vulnerability attribute as input and queries VulnDB in order to get some additional data about it.
>
>The API gives the result of the query which can be displayed in the screen, and/or mapped into MISP attributes to add in the event.
>
>Register an OAuth client application in VulnDB under API > Overview. Set apikey to its client ID and apisecret to its client secret. Legacy OAuth 1 consumer credentials must be replaced with OAuth 2.0 client credentials. Authentication uses requests; the legacy oauth2 package is no longer required.

- **config**:
> - apikey
> - apisecret
> - discard_dates
> - discard_external_references
> - discard_cvss
> - discard_productinformation
> - discard_classification
> - discard_cpe

- **input**:
>A vulnerability attribute.

- **output**:
>Additional data enriching the CVE input, fetched from VulnDB.

- **references**:
>https://vulndb.flashpoint.io/

- **requirements**:
>VulnDB OAuth 2.0 client credentials (apikey: client ID, apisecret: client secret)

-----

#### [Vulnerability Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulnerability_lookup.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `vulnerability_lookup`

<img src=logos/vulnerability_lookup.png height=60>

Expand vulnerabilities and CPEs with Vulnerability Lookup advisories and enrichment
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulnerability_lookup.py)]

- **features**:
>Query vulnerability identifiers or CPEs. Import linked advisories, comments, bundles, sightings, storage metadata, EPSS scores and known-exploited assertions as related MISP content. Vulnerability objects use publication and modification dates for first_seen and last_seen in UTC. A sighting uses its reported observation time for both fields. Enable with_timeline to include dated milestones as an annotation.
>api_url defaults to https://vulnerability.circl.lu (instance root, without /api). timeout defaults to 30 seconds per request (maximum 120). max_related defaults to 50 (0-100): it bounds alias lookup attempts, CPE results and each enrichment section. with_linked, with_comments, with_bundles, with_sightings, with_meta, with_epss and with_kev default to true; with_timeline defaults to false. Boolean options accept true/false or their string equivalents.
>Unset options (null or blank strings from MISP) use their documented defaults. The request's top-level timeout limits total module execution independently of config.timeout.
>CPE lookup uses cpe_source (default cvelistv5) and cpe_page (default 1). Results match vendor and product; exact version applicability must be checked. CPE search imports advisories from one bounded page; the optional community and priority lookups apply to vulnerability ID input.
>Original advisory JSON is retained as a base64 payload; community, EPSS and KEV records retain JSON attachments. Unavailable optional data does not discard the advisory. The companion vulnerability-sighting, epss-score and known-exploited-vulnerability templates are bundled for compatibility with existing PyMISP releases.

- **config**:
> - api_url
> - timeout
> - max_related
> - with_linked
> - with_comments
> - with_bundles
> - with_sightings
> - with_meta
> - with_epss
> - with_kev
> - with_timeline
> - cpe_source
> - cpe_page

- **input**:
>Vulnerability or CPE attribute

- **output**:
>Vulnerability, weakness, annotation, sighting, EPSS and KEV objects. Relationships are included in each object's ObjectReference list and in a deduplicated results.ObjectReference list, with source and target UUIDs and relationship types.

- **references**:
> - https://vulnerability.circl.lu
> - https://vulnerability.circl.lu/api/swagger.json

- **requirements**:
> - requests
> - pymisp

-----

#### [Vulners Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulners.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `vulners`

<img src=logos/vulners.png height=60>

An expansion hover module to expand information about CVE id using Vulners API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulners.py)]

- **features**:
>This module takes a vulnerability attribute as input and queries the Vulners API in order to get some additional data about it.
>
>The API then returns details about the vulnerability, the public exploits Vulners knows about, and the Vulners AI score.

- **config**:
>apikey

- **input**:
>A vulnerability attribute.

- **output**:
>A vulnerability object, one exploit object per public exploit, and the Vulners AI score.

- **references**:
>https://vulners.com/

- **requirements**:
> - Vulners python library
> - An access to the Vulners API

-----

#### [Vysion Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vysion.py)

**Topics** [Data breaches and exposure](mkdocs/topics.md#data-breaches-and-exposure), [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `vysion`

<img src=logos/vysion.png height=60>

Module to enrich the information by making use of the Vysion API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vysion.py)]

- **features**:
>This module gets correlated information from Byron Labs' dark web intelligence database. With this you will get several objects containing information related to, for example, an organization victim of a ransomware attack.

- **config**:
> - apikey
> - event_limit
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password

- **input**:
>company(target-org), country, info, BTC, XMR and DASH address.

- **output**:
>MISP objects containing title, link to our webapp and TOR, i2p or clearnet URLs.

- **references**:
> - https://vysion.ai/
> - https://developers.vysion.ai/
> - https://github.com/ByronLabs/vysion-cti/tree/main

- **requirements**:
> - Vysion python library
> - Vysion API Key

-----

#### [Webarchive (Wayback Machine)](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/webarchive.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `webarchive`

Query the Internet Archive Wayback Machine for an existing web page snapshot.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/webarchive.py)] · [Guide](expansion/webarchive.json)

- **features**:
>Query the Wayback Availability API for the latest accessible snapshot, or the snapshot closest to an optional timestamp (1-14 digits, YYYYMMDDhhmmss). Return a page-capture object containing the queried URL, archive link and UTC capture date, referencing the original attribute. Domain and hostname inputs query http://<value>/. No API key is needed. Only existing snapshots are queried; pages are neither submitted for archiving nor downloaded. No accessible snapshot returns an explanatory error.

- **config**:
>timestamp

- **input**:
>A url, link, domain or hostname attribute with type, value and UUID.

- **output**:
>A page-capture object linked to the original attribute, with to_ids=false on generated attributes.

- **references**:
>https://archive.org/help/wayback_api.php

- **requirements**:
> - requests
> - PyMISP

-----

#### [Webarchive Save Page Now](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/webarchive_save.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `webarchive_save`

Submit the supplied URL to Internet Archive Save Page Now for archiving.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/webarchive_save.py)] · [Guide](expansion/webarchive_save.md)

- **features**:
>Submit one URL using POST /save. Return an archive-job receipt and optionally poll the submitted job. Completed jobs produce a page-capture object; pending jobs retain their job ID and status link. Does not query existing archives or retry submissions. Invoking this module discloses the URL to Internet Archive for public archiving. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/webarchive_save.md.

- **config**:
> - access_key
> - secret_key
> - timeout
> - poll_attempts

- **input**:
>A url or link attribute containing an HTTP(S) URL, with type, value and uuid.

- **output**:
>An annotation with job receipt/status, plus a page-capture object for API-reported completed captures.

- **references**:
> - https://archive.org/account/s3.php
> - https://github.com/internetarchive/openlibrary/blob/master/openlibrary/core/ia.py

- **requirements**:
> - requests
> - pymisp
> - Internet Archive S3 access and secret keys

-----

#### [Website tracker extract](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/website_tracker_extract.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `website_tracker_extract`

Extract analytics, advertising, affiliate and publisher identifiers from HTML, scripts or HAR.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/website_tracker_extract.py)] · [Guide](expansion/website_tracker_extract.md)

- **features**:
>Offline extraction into tracking-id objects with provider-qualified correlation keys, source locations and references to the input. Supports HAR request URLs, POST data and embedded response bodies, including base64. All extracted attributes use to_ids=false. See https://github.com/MISP/misp-modules/blob/main/documentation/expansion/website_tracker_extract.md for supported providers, input examples, limits and interpretation.

- **input**:
>A text attribute or base64 attachment containing captured HTML, JavaScript or HAR 1.2 JSON.

- **output**:
>Deduplicated tracking-id objects with raw identifiers and source evidence in their descriptions.

- **references**:
>https://github.com/MISP/misp-objects/tree/main/objects/tracking-id

- **requirements**:
>pymisp

-----

#### [whatoblock IP Intelligence](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whatoblock.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `whatoblock`

<img src=logos/whatoblock.png height=60>

Tag IP addresses with the verdict and reasons of the whatoblock IP Intelligence API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whatoblock.py)] · [Guide](expansion/whatoblock.md)

- **features**:
>Looks up the address of an ip-src, ip-dst, ip-src|port or ip-dst|port attribute and tags it with one whatoblock:verdict tag (malicious, suspicious, known_service or not_seen) and whatoblock:reason tags. With taxonomy_tags set to true it also adds ioc:artifact-state="malicious", false-positive:risk="high" and RSIT and Tor tags for what the address did. Enriching again removes the tags the new answer no longer gives (MISP 2.5.53 or later, with the tagger permission). A text attribute holds the verdict and the reasons, with valid_until in its comment, and a link attribute points to the evidence. to_ids is never changed: MISP ignores it in enrichment results. A failed lookup returns an error and leaves the attribute as it was. Enable the whatoblock taxonomy so that users with only the tagger permission can use its tags.

- **config**:
>{'api_key': {'description': 'Your whatoblock API key, from your profile on whatoblock.com. Required.', 'redacted': True}, 'taxonomy_tags': 'true or false (default: false). When true, the module also adds ioc, rsit, tor and false-positive tags. Enriching again then removes the 9 tags of those taxonomies that the module sets when the new answer does not give them, also when an analyst added them.'}

- **data-source**:
>external

- **input**:
>An ip-src, ip-dst, ip-src|port or ip-dst|port attribute.

- **output**:
>Tags on the enriched attribute, a text attribute with the verdict and reasons, a link to the evidence.

- **references**:
>https://whatoblock.com/documentation/ip-lookup-api

- **requirements**:
> - requests
> - A whatoblock API key

-----

#### [Whisper](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whisper.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `whisper`

<img src=logos/whisper.png height=60>

Enrich IPs, domains, and ASNs with threat intelligence and infrastructure context from the Whisper graph.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whisper.py)]

- **features**:
>The module queries the Whisper graph for the input attribute and returns related infrastructure (DNS, ASN/BGP, WHOIS) and threat intelligence context as MISP attributes and objects.

- **config**:
> - api_url
> - api_key
> - max_tlp
> - timeout

- **input**:
>An IP address, domain, hostname or AS MISP attribute.

- **output**:
>MISP attributes and objects with the related infrastructure and threat intelligence context from the Whisper graph.

- **references**:
>https://whisper.security

- **requirements**:
>An access to the Whisper graph API (api_url + api_key)

-----

#### [Whois Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whois.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `whois`

Module to query a local instance of uwhois (https://github.com/rafiot/uwhoisd). It returns the registration record as raw text; the rdap module answers the same question as a structured whois object, over an unauthenticated protocol and without a local server, and is the better choice wherever RDAP covers the registry.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whois.py)]

- **features**:
>This module takes a domain or IP address attribute as input and queries a 'Univseral Whois proxy server' to get the correct details of the Whois query on the input value (check the references for more details about this whois server).

- **config**:
> - server
> - port

- **input**:
>A domain or IP address attribute.

- **output**:
>Text describing the result of a whois request for the input value. See the rdap module for objects.

- **references**:
> - https://github.com/Lookyloo/uwhoisd
> - https://about.rdap.org/

- **requirements**:
>uwhois: A whois python library

-----

#### [WhoisFreaks Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whoisfreaks.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `whoisfreaks`

<img src=logos/whoisfreaks.png height=60>

An expansion module for https://whoisfreaks.com/ that enriches a domain or an IP address. For a domain it queries the WHOIS, DNS and Domain Reputation APIs; for an IP address it queries the IP WHOIS, Geolocation and IP Security APIs. All lookups for a given attribute are executed in parallel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whoisfreaks.py)]

- **features**:
>The module takes a domain or an IP address as input.
>
>For a domain it queries the Whoisfreaks WHOIS (v1.0), DNS (v2.0) and Domain Reputation APIs in parallel. For an IP address it queries the IP WHOIS, Geolocation and IP Security APIs in parallel.
>
>The results are mapped to MISP attributes, objects (geolocation, asn, reputation and security) and tags.

- **config**:
>apikey

- **input**:
>A domain or an IP address (ip-src, ip-dst or ip).

- **output**:
>MISP attributes, objects and tags resulting from the WhoisFreaks WHOIS, DNS, Domain Reputation, IP WHOIS, Geolocation and IP Security APIs.

- **references**:
>https://whoisfreaks.com/

- **requirements**:
>An access to the Whoisfreaks API_KEY

-----

#### [WiGLE Wi-Fi Geolocation](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/wigle.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `wigle`

Look up the estimated location of a Wi-Fi access point by BSSID in WiGLE.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/wigle.py)] · [Guide](expansion/wigle.md)

- **features**:
>Sends one complete BSSID to WiGLE on expansion. An exact match provides the estimated location and available first and last observation times. Locations can be stale or imprecise.

- **config**:
> - api_name
> - api_token

- **input**:
>A mac-address attribute containing a Wi-Fi BSSID.

- **output**:
>A linked geolocation object or an annotation when no location is available.

- **references**:
> - https://api.wigle.net/swagger#/
> - https://wigle.net/account

- **requirements**:
> - requests
> - pymisp
> - WiGLE API name and token

-----

#### [Wikidata Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/wiki.py)

**Topics** [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `wiki`

<img src=logos/wikidata.png height=60>

Look up Wikidata labels and aliases and return related annotation objects.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/wiki.py)] · [Guide](expansion/wiki.json)

- **features**:
>Looks up exact labels and aliases in Wikidata without an API key. Returns bounded candidate matches with labels, descriptions and Wikidata links as annotation objects related to the source text attribute. Generated attributes have to_ids=false. language defaults to en; max_results defaults to 5 (1-25); timeout defaults to 15 seconds (1-60). Blank settings use defaults. Labels and descriptions fall back to English when unavailable in the requested language. No matches returns an empty Object list. Legacy top-level text requests are accepted, but all responses use misp_standard.

- **config**:
> - language
> - max_results
> - timeout

- **input**:
>A text attribute containing type, value and UUID; legacy top-level text is also accepted.

- **output**:
>Annotation objects with Wikidata links, labels and descriptions, in MISP standard format.

- **references**:
> - https://www.wikidata.org
> - https://www.wikidata.org/wiki/Wikidata:SPARQL_query_service

- **requirements**:
> - SPARQLWrapper
> - pymisp

-----

#### [WithSecure Elements Detections](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_detections.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `withsecure_detections`

List the detections of a Broad Context Detection (BCD) by incident UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_detections.py)] · [Guide](expansion/withsecure_detections.md)

- **features**:
>Links each detection report to the reported process and executable when available.

- **config**:
> - client_id
> - client_secret
> - organization_id

- **input**:
>uuid, text

- **output**:
>Returns edr-report, file, process objects.

- **references**:
>https://connect.withsecure.com/api-reference/elements/

- **requirements**:
> - requests
> - pymisp
> - WithSecure Elements API read access

-----

#### [WithSecure Elements Device](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_device.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `withsecure_device`

Look up a managed device by UUID, exact device name or public IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_device.py)] · [Guide](expansion/withsecure_device.md)

- **features**:
>Returns the device ID, name, alias, operating system, type, status and reported IP addresses.

- **config**:
> - client_id
> - client_secret
> - organization_id

- **input**:
>uuid, text, hostname, ip-src, ip-dst

- **output**:
>Returns device objects.

- **references**:
>https://connect.withsecure.com/api-reference/elements/

- **requirements**:
> - requests
> - pymisp
> - WithSecure Elements API read access

-----

#### [WithSecure Elements Incident](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_incident.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Case management](mkdocs/topics.md#case-management), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `withsecure_incident`

Look up a Broad Context Detection (BCD) by incident UUID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_incident.py)] · [Guide](expansion/withsecure_incident.md)

- **features**:
>Returns the BCD name, severity, risk score, categories, sources, investigation status and resolution.

- **config**:
> - client_id
> - client_secret
> - organization_id

- **input**:
>uuid, text

- **output**:
>Returns incident objects.

- **references**:
>https://connect.withsecure.com/api-reference/elements/

- **requirements**:
> - requests
> - pymisp
> - WithSecure Elements API read access

-----

#### [WithSecure Elements Security Event](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_security_event.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `withsecure_security_event`

Retrieve a security event by ID or recent events for a device UUID or email target.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/withsecure_security_event.py)] · [Guide](expansion/withsecure_security_event.md)

- **features**:
>Links security events to the reported device, file, URL, EDR incident or case when available.

- **config**:
> - client_id
> - client_secret
> - organization_id

- **input**:
>text, uuid, email, email-src, email-dst, target-email

- **output**:
>Returns event, incident, device, file, url objects.

- **references**:
> - https://connect.withsecure.com/api-reference/elements/
> - https://connect.withsecure.com/api-reference/security-events/

- **requirements**:
> - requests
> - pymisp
> - WithSecure Elements API read access

-----

#### [IBM X-Force Exchange Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/xforceexchange.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `xforceexchange`

<img src=logos/xforce.png height=60>

An expansion module for IBM X-Force Exchange.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/xforceexchange.py)]

- **features**:
>This module takes a MISP attribute as input to query the X-Force API. The API returns then additional information known in their threats data, that is mapped into MISP attributes.

- **config**:
> - apikey
> - apipassword

- **input**:
>A MISP attribute included in the following list:
>- ip-src
>- ip-dst
>- vulnerability
>- md5
>- sha1
>- sha256

- **output**:
>MISP attributes mapped from the result of the query on X-Force Exchange.

- **references**:
>https://exchange.xforce.ibmcloud.com/

- **requirements**:
>An access to the X-Force API (apikey)

-----

#### [XLXS Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/xlsx_enrich.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `xlsx_enrich`

<img src=logos/xlsx.png height=60>

Module to extract freetext from a .xlsx document.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/xlsx_enrich.py)]

- **features**:
>The module reads the text contained in a .xlsx document. The result is passed to the freetext import parser so IoCs can be extracted out of it.

- **input**:
>Attachment attribute containing a .xlsx document.

- **output**:
>Text and freetext parsed from the document.

- **requirements**:
>pandas: Python library to perform data analysis, time series and statistics.

-----

#### [XposedOrNot Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/xposedornot.py)

**Topics** [Data breaches and exposure](mkdocs/topics.md#data-breaches-and-exposure), [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `xposedornot`

<img src=logos/xposedornot.png height=60>

Query the XposedOrNot API to check whether an email address appears in known data breaches.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/xposedornot.py)]

- **features**:
>The module takes an email address as input and queries the XposedOrNot API to determine whether the address appears in known data breaches. Each exposure is returned as a breach object holding the breach name, date, number of exposed records, affected domain, exposed data classes and password storage risk. Without any configuration the free keyless API is used (rate limits apply: 2 requests/second, 25/hour per IP); an optional commercial api_key switches to the higher-limit Plus API. The queried email address is sent over TLS to xposedornot.com; nothing else leaves the MISP instance.

- **config**:
>api_key

- **input**:
>An email address.

- **output**:
>One breach object per data breach the email address appears in.

- **references**:
> - https://xposedornot.com
> - https://api.xposedornot.com/docs

- **requirements**:
>No API key required.

-----

#### [YARA Rule Generator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yara_query.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `yara_query`

<img src=logos/yara.png height=60>

The module takes a hash attribute (md5, sha1, sha256, imphash) as input, and is returning a YARA rule from it.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yara_query.py)]

- **features**:
>The module takes a hash attribute (md5, sha1, sha256, imphash) as input, and is returning a YARA rule from it. This YARA rule is also validated using the same method as in 'yara_syntax_validator' module.
>Both hover and expansion functionalities are supported with this module, where the hover part is displaying the resulting YARA rule and the expansion part allows you to add the rule as a new attribute, as usual with expansion modules.

- **input**:
>MISP Hash attribute (md5, sha1, sha256, imphash, or any of the composite attribute with filename and one of the previous hash type).

- **output**:
>YARA rule.

- **references**:
> - https://virustotal.github.io/yara/
> - https://github.com/virustotal/yara-python

- **require_standard_format**:
>True

- **requirements**:
>yara-python python library

-----

#### [YARA Syntax Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yara_syntax_validator.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `yara_syntax_validator`

<img src=logos/yara.png height=60>

An expansion hover module to perform a syntax check on if yara rules are valid or not.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yara_syntax_validator.py)]

- **features**:
>This modules simply takes a YARA rule as input, and checks its syntax. It returns then a confirmation if the syntax is valid, otherwise the syntax error is displayed. This modules can compile YARA rule even if there is externals variables or miss modules

- **input**:
>YARA rule attribute.

- **output**:
>Text to inform users if their rule is valid.

- **references**:
>http://virustotal.github.io/yara/

- **requirements**:
>yara_python python library

-----

#### [Yeti Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yeti.py)

**Topics** [Threat intelligence lookups](mkdocs/topics.md#threat-intelligence-lookups) · **Module** `yeti`

<img src=logos/yeti.png height=60>

Module to process a query on Yeti.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yeti.py)]

- **features**:
>This module add context and links between observables using yeti

- **config**:
> - apikey
> - url

- **input**:
>A domain, hostname,IP, sha256,sha1, md5, url of MISP attribute.

- **output**:
>MISP attributes and objects fetched from the Yeti instances.

- **references**:
> - https://github.com/yeti-platform/yeti
> - https://github.com/sebdraven/pyeti

- **requirements**:
> - pyeti
> - API key

-----

#### [YouTube Video Metadata](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/youtube_video.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis), [Identity and OSINT](mkdocs/topics.md#identity-and-osint) · **Module** `youtube_video`

Look up a supplied YouTube video link using the YouTube Data API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/youtube_video.py)] · [Guide](expansion/youtube_video.md)

- **features**:
>Extracts one video ID from a watch or youtu.be URL. No tracking parameters, video files or viewer information are requested. Publication is recorded as creation-date, separate from observations. Follow the YouTube API retention and refresh rules when storing results.

- **config**:
>apikey

- **input**:
>url, link

- **output**:
>Returns an annotation containing the video title and available publication time.

- **references**:
>https://developers.google.com/youtube/v3/docs/videos/list

- **requirements**:
> - requests
> - pymisp
> - YouTube Video Metadata credentials

-----

#### [Zetalytics Passive DNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/zetalytics.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `zetalytics`

Look up passive DNS records in Zetalytics.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/zetalytics.py)] · [Guide](expansion/zetalytics.md)

- **features**:
>Uses the Zonecruncher v2 domain2rrtypes or ip endpoint with token authentication. max_results defaults to 25 (1-100). Returns DNS record objects for A, AAAA, CNAME, MX, NS, PTR and TXT, with first/last observation times when available. Duplicate records are suppressed and unsupported record types remain in annotations. No additional SDK is required.

- **config**:
> - apikey
> - max_results

- **input**:
>domain, hostname, ip-src, ip-dst MISP attribute.

- **output**:
>Referenced DNS record objects with observation times.

- **references**:
> - https://zonecruncher.com/
> - https://github.com/ZETAlytics/community/tree/master/zetalytics-api

- **requirements**:
>requests

-----

#### [ZoomEye](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/zoomeye.py)

**Topics** [Certificates and keys](mkdocs/topics.md#certificates-and-keys), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `zoomeye`

Search ZoomEye API v2 for IP addresses, domains, hostnames and SHA-1 certificate fingerprints.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/zoomeye.py)] · [Guide](expansion/zoomeye.md)

- **features**:
>Requires `api_key`. Builds an escaped, Base64-encoded search query for API v2 and requests one page of up to `max_results` assets (default 20, maximum 100). Uses the v4/v6 dataset for IPs, web for domains, and all datasets for hostnames and certificate fingerprints. Leading/trailing API key whitespace is removed. A result-limit notice is included when total exceeds the returned records; additional pages are not fetched automatically. Returns referenced ip-port objects with service/banner context, and an annotation retaining result counts and observed metadata. Certificate searches identify assets using an observed certificate, not a malicious verdict. All enrichment has to_ids disabled.

- **config**:
> - api_key
> - max_results

- **input**:
>ip-src, ip-dst, domain, hostname, x509-fingerprint-sha1 MISP attribute.

- **output**:
>Referenced ip-port objects and an annotation with result count and search coverage.

- **references**:
>https://github.com/zoomeye-ai/ZoomEye-python/blob/master/api.md

- **requirements**:
> - requests
> - ZoomEye API key

-----

## Export Modules

#### [BPF Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/bpf_export.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Network traffic](mkdocs/topics.md#network-traffic) · **Module** `bpf_export`

Export IDS-marked event and object network attributes as a tcpdump/libpcap capture filter.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/bpf_export.py)] · [Guide](export_mod/bpf_export.md)

- **features**:
>Produces a sorted, deduplicated BPF capture expression for IPv4/IPv6 hosts and networks, IP/port pairs, domains, hostname/port pairs, domain/IP pairs, ports and MAC addresses. Only to_ids attributes are included; deleted data is excluded. Names are resolved by libpcap at filter compilation time. Empty matches return an error rather than an unfiltered capture. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/bpf_export.md).

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded libpcap capture filter for tcpdump -F; skipped counts and warnings in the API response.

- **references**:
>https://www.tcpdump.org/manpages/pcap-filter.7.html

-----

#### [CEF Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cef_export.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `cef_export`

Module to export a MISP event in CEF format.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cef_export.py)] · [Guide](export_mod/cef_export.md)

- **features**:
>Exports supported event and object attributes as UTF-8 CEF file records, with standard escaping and field validation. IPv6 address records use CEF:1; other records use CEF:0. Device settings and severity have defaults. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/cef_export.md) for mappings and compatibility changes.

- **config**:
> - Default_Severity
> - Device_Vendor
> - Device_Product
> - Device_Version

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Common Event Format file

- **references**:
>https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.3/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf

-----

#### [Cisco IOS ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_acl_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `cisco_acl_export`

<img src=logos/cisco.png height=60>

Export IDS-marked network attributes as Cisco IOS/IOS-XE IPv4 and IPv6 ACL fragments.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_acl_export.py)] · [Guide](export_mod/cisco_acl_export.md)

- **features**:
>Exports validated event and object network attributes as named IPv4 extended and IPv6 ACL fragments. Defaults to deny entries; mode=log emits permit entries with log. Cisco ACL logging is first-match and permits matching traffic, so it cannot preserve later deny decisions. Only to_ids attributes are included; deleted data is excluded. DNS-only attributes require opt-in resolve_dns. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/cisco_acl_export.md).

- **config**:
> - mode
> - acl_name
> - resolve_dns

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded IOS/IOS-XE ACL configuration fragments; skipped counts and integration warnings.

- **references**:
> - https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-create-ip-apply-0.html
> - https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_ip6-acls-xe.html

-----

#### [Cisco ASA ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_asa_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `cisco_asa_export`

Export IDS-marked network attributes as Cisco ASA 9.x IPv4/IPv6 extended ACL entries.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_asa_export.py)] · [Guide](export_mod/cisco_asa_export.md)

- **features**:
>Exports validated IDS-marked event and object network attributes as deduplicated IPv4/IPv6 configuration fragments. Preserves source/destination address and port constraints. Deleted data is excluded. DNS-only attributes require opt-in resolve_dns. No device connection or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/cisco_asa_export.md) for configuration, logging semantics and policy integration.

- **config**:
> - mode
> - name_prefix
> - resolve_dns

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded configuration fragment; rule counts, skipped counts and integration warnings.

- **references**:
>https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/A-H/asa-command-ref-A-H/aa-ac-commands.html

-----

#### [Cisco fireSIGHT blockrule Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_firesight_manager_ACL_rule_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `cisco_firesight_manager_ACL_rule_export`

<img src=logos/cisco.png height=60>

Module to export malicious network activity attributes to Cisco fireSIGHT manager block rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_firesight_manager_ACL_rule_export.py)]

- **features**:
>The module goes through the attributes to find all the network activity ones in order to create block rules for the Cisco fireSIGHT manager.

- **config**:
> - fmc_ip_addr
> - fmc_login
> - fmc_pass
> - domain_id
> - acpolicy_id

- **input**:
>Network activity attributes (IPs, URLs).

- **output**:
>Cisco fireSIGHT manager block rules.

- **requirements**:
>Firesight manager console credentials

-----

#### [CSV Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/csv_export.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `csv_export`

Export event and object attributes of any type as CSV.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/csv_export.py)] · [Guide](export_mod/csv_export.md)

- **features**:
>Exports one row per attribute, including object attributes and non-IDS attributes, from every supplied event. Retains event and object context, tags and composite values. Deleted events, objects and attributes are excluded. UTF-8 CSV cells are quoted as needed and formula-like cells are prefixed with an apostrophe for spreadsheet safety. No additional dependencies are required.

- **input**:
>MISP events in standard, bare or legacy export format.

- **output**:
>Base64-encoded UTF-8 CSV with a fixed header, including for empty input.

-----

#### [Microsoft Defender for Endpoint KQL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/defender_endpoint_export.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `defender_endpoint_export`

<img src=logos/defender_endpoing.png height=60>

Validated, table-specific Defender hunting queries with bounded indicator batches
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/defender_endpoint_export.py)] · [Guide](export_mod/defender_endpoint_export.md)

- **features**:
>Exports active event and object indicators as independently executable KQL batches. Validates and escapes literals, applies a time range to every table, and distinguishes exact URL matches from domain host matches. Defaults: 7d, exact domains, Endpoint and AlertEvidence tables, 100 indicators per batch. See the module guide for table selection, subdomains and absolute time ranges.

- **config**:
> - Period
> - start_time
> - end_time
> - domain_mode
> - tables
> - batch_size

- **input**:
>MISP event and object attributes

- **output**:
>One independently executable KQL query per line in a .kql file

- **references**:
> - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
> - https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/defender_endpoint_export.md

-----

#### [Elastic ECS Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/elastic_ecs_export.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `elastic_ecs_export`

Export event and object indicators as ECS threat indicators in Elasticsearch Bulk NDJSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/elastic_ecs_export.py)] · [Guide](export_mod/elastic_ecs_export.md)

- **features**:
>Exports all supplied events, including object attributes, to ECS 9.2 threat.indicator fields. Bulk index actions use stable source-based IDs. Only to_ids attributes are included by default; include_non_ids enables contextual attributes. Deleted data is excluded. Source UUIDs, object context, tags, observation times and TLP markings are preserved. No Elasticsearch connection is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/elastic_ecs_export.md) for the index template, import procedure, matching fields and lifecycle limitations.

- **config**:
> - index
> - include_non_ids
> - misp_url

- **input**:
>A list of MISP events in standard or legacy export format.

- **output**:
>Base64-encoded Bulk NDJSON containing ECS indicator documents; optional API warnings.

- **references**:
> - https://www.elastic.co/docs/reference/ecs/ecs-threat
> - https://github.com/elastic/ecs/blob/v9.2.0/schemas/threat.yml
> - https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk

-----

#### [Fortinet FortiOS ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/fortios_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `fortios_export`

Export IDS-marked network attributes as FortiOS 7.4+ address objects, services and firewall policies.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/fortios_export.py)] · [Guide](export_mod/fortios_export.md)

- **features**:
>Exports validated IDS-marked event and object network attributes as deduplicated IPv4/IPv6 configuration fragments. Preserves source/destination address and port constraints. Deleted data is excluded. DNS-only attributes require opt-in resolve_dns. No device connection or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/fortios_export.md) for configuration, logging semantics and policy integration.

- **config**:
> - mode
> - name_prefix
> - resolve_dns
> - srcintf
> - dstintf
> - start_policy_id

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded configuration fragment; rule counts, skipped counts and integration warnings.

- **references**:
>https://docs.fortinet.com/document/fortigate/7.4.8/cli-reference/333889629/config-firewall-policy

-----

#### [GeoJSON Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/geojson_export.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `geojson_export`

Export geojson attachments and geolocation objects as GeoJSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/geojson_export.py)] · [Guide](export_mod/geojson_export.md)

- **features**:
>Returns a single stored GeoJSON attachment unchanged, or combines datasets and standalone geolocation objects into a FeatureCollection. Retains geometries, feature properties and source metadata; excludes linked locations already represented by stored datasets. Includes contextual attributes regardless of to_ids and excludes deleted data. No external service or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/geojson_export.md).

- **input**:
>MISP geojson and geolocation objects; include attachment data when fetching events.

- **output**:
>Base64-encoded UTF-8 GeoJSON.

- **references**:
>https://www.rfc-editor.org/rfc/rfc7946.html

-----

#### [GoAML Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/goamlexport.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance), [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `goamlexport`

<img src=logos/goAML.jpg height=60>

This module is used to export MISP events containing transaction objects into GoAML format.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/goamlexport.py)]

- **features**:
>The module works as long as there is at least one transaction object in the Event.
>
>Then in order to have a valid GoAML document, please follow these guidelines:
>- For each transaction object, use either a bank-account, person, or legal-entity object to describe the origin of the transaction, and again one of them to describe the target of the transaction.
>- Create an object reference for both origin and target objects of the transaction.
>- A bank-account object needs a signatory, which is a person object, put as object reference of the bank-account.
>- A person can have an address, which is a geolocation object, put as object reference of the person.
>
>Supported relation types for object references that are recommended for each object are the folowing:
>- transaction:
>	- 'from', 'from_my_client': Origin of the transaction - at least one of them is required.
>	- 'to', 'to_my_client': Target of the transaction - at least one of them is required.
>	- 'address': Location of the transaction - optional.
>- bank-account:
>	- 'signatory': Signatory of a bank-account - the reference from bank-account to a signatory is required, but the relation-type is optional at the moment since this reference will always describe a signatory.
>	- 'entity': Entity owning the bank account - optional.
>- person:
>	- 'address': Address of a person - optional.

- **config**:
>rentity_id

- **input**:
>MISP objects (transaction, bank-account, person, legal-entity, geolocation), with references, describing financial transactions and their origin and target.

- **output**:
>GoAML format file, describing financial transactions, with their origin and target (bank accounts, persons or entities).

- **references**:
>http://goaml.unodc.org/

- **require_standard_format**:
>True

- **requirements**:
> - PyMISP
> - MISP objects

-----

#### [GPX Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/gpx_export.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `gpx_export`

Export gpx attachments and geolocation objects as GPX.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/gpx_export.py)] · [Guide](export_mod/gpx_export.md)

- **features**:
>Returns a single stored GPX attachment unchanged, or combines datasets and standalone geolocation objects into GPX 1.1. Routes, tracks, segments and vendor extensions are retained. Linked geolocations already represented by a stored dataset are excluded to prevent duplicate points. Contextual attributes are included regardless of to_ids; deleted data is excluded. No external service or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/gpx_export.md).

- **input**:
>MISP gpx and geolocation objects; include attachment data when fetching events.

- **output**:
>Base64-encoded GPX XML.

- **references**:
>https://www.topografix.com/gpx.asp

-----

#### [Cited Intelligence Briefing Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/intelligence_briefing_export.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `intelligence_briefing_export`

Export an intelligence briefing with key judgments, evidence citations and analyst review checks.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/intelligence_briefing_export.py)] · [Guide](export_mod/intelligence_briefing_export.md)

- **features**:
>Builds a Markdown briefing from a selected Event Report, referenced intelligence judgments, Analyst Data, and INTREP source assessments. Flags missing or unresolved citations, confidence and alternatives. Checks an Analyst Opinion against the briefing's SHA-256 fingerprint before marking it reviewed.

- **config**:
> - report_uuid
> - require_reviewed

- **fetch_options**:
>{'includeAnalystData': True, 'noEventReports': False, 'includeAttachments': False, 'includeEventCorrelations': False, 'includeGranularCorrelations': False}

- **input**:
>One MISP event with an Event Report, judgment objects, and the analyst data and evidence it cites.

- **output**:
>Base64-encoded Markdown with linked citations and release checks.

- **references**:
> - https://www.intelligence.gov/mission/our-values/objectivity
> - https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/intelligence_briefing_export.md

- **require_standard_format**:
>True

-----

#### [Juniper Junos ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/junos_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `junos_export`

Export IDS-marked network attributes as Junos inet/inet6 stateless firewall filter set commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/junos_export.py)] · [Guide](export_mod/junos_export.md)

- **features**:
>Exports validated IDS-marked event and object network attributes as deduplicated IPv4/IPv6 configuration fragments. Preserves source/destination address and port constraints. Deleted data is excluded. DNS-only attributes require opt-in resolve_dns. No device connection or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/junos_export.md) for configuration, logging semantics and policy integration.

- **config**:
> - mode
> - name_prefix
> - resolve_dns

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded configuration fragment; rule counts, skipped counts and integration warnings.

- **references**:
>https://www.juniper.net/documentation/us/en/software/junos/routing-policy/topics/concept/firewall-filter-overview.html

-----

#### [KML Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/kml_export.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `kml_export`

Export geolocations as KML or return a single original KML attachment unchanged.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/kml_export.py)] · [Guide](export_mod/kml_export.md)

- **features**:
>Exports WGS84 geolocations as Point Placemarks with observation times and contextual ExtendedData. Returns a single stored KML document unchanged when no additional points are needed. Use kmz_export for KMZ inputs or combinations of source datasets and additional locations. No network access or extra dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/kml_export.md).

- **input**:
>MISP kml or geolocation objects; include attachment data when fetching events.

- **output**:
>Base64-encoded KML XML.

- **references**:
>https://www.ogc.org/standards/kml/

-----

#### [KMZ Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/kmz_export.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `kmz_export`

Export original KML/KMZ datasets and geolocations as a KMZ package.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/kmz_export.py)]

- **features**:
>Returns a single stored KMZ unchanged or packages KML datasets, KMZ assets and standalone locations. Combined packages use a doc.kml index with local NetworkLinks to separate dataset directories, keeping styles, IDs and relative asset paths scoped to their original documents. Linked geolocations are not duplicated. No network access or extra dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/kml_export.md).

- **input**:
>MISP kml and geolocation objects; include attachment data when fetching events.

- **output**:
>Base64-encoded KMZ archive.

- **references**:
>https://developers.google.com/kml/documentation/kmzarchives

-----

#### [Lite Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/liteexport.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `liteexport`

Lite export of a MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/liteexport.py)]

- **features**:
>This module is simply producing a json MISP event format file, but exporting only Attributes from the Event. Thus, MISP Events exported with this module should have attributes that are not internal references, otherwise the resulting event would be empty.

- **config**:
>indent_json_export

- **input**:
>MISP Event attributes

- **output**:
>Lite MISP Event

-----

#### [EQL Query Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/mass_eql_export.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `mass_eql_export`

<img src=logos/eql.png height=60>

Export MISP event in Event Query Language
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/mass_eql_export.py)]

- **features**:
>This module produces EQL queries for all relevant attributes in a MISP event.

- **input**:
>MISP Event attributes

- **output**:
>Text file containing one or more EQL queries

- **references**:
>https://eql.readthedocs.io/en/latest/

-----

#### [MikroTik RouterOS ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/mikrotik_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `mikrotik_export`

Export IDS-marked network attributes as RouterOS IPv4/IPv6 firewall filter commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/mikrotik_export.py)] · [Guide](export_mod/mikrotik_export.md)

- **features**:
>Exports validated IDS-marked event and object network attributes as deduplicated IPv4/IPv6 configuration fragments. Preserves source/destination address and port constraints. Deleted data is excluded. DNS-only attributes require opt-in resolve_dns. No device connection or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/mikrotik_export.md) for configuration, logging semantics and policy integration.

- **config**:
> - mode
> - name_prefix
> - resolve_dns
> - chain

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded configuration fragment; rule counts, skipped counts and integration warnings.

- **references**:
>https://help.mikrotik.com/docs/spaces/ROS/pages/48660574/Filter

-----

#### [Netfilter nftables Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/netfilter_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `netfilter_export`

Export IDS-marked event and object network attributes as nftables block or logging rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/netfilter_export.py)] · [Guide](export_mod/netfilter_export.md)

- **features**:
>Exports validated IPv4/IPv6 addresses and networks, IP/port pairs, domain/IP pairs, ports and source MAC addresses as deduplicated nftables chain-body rules. Defaults to dropping matches; mode=log logs without changing the firewall verdict. Only to_ids attributes are included, and deleted data is excluded. DNS-only attributes require opt-in resolve_dns and are resolved to address snapshots at export time. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/netfilter_export.md).

- **config**:
> - mode
> - resolve_dns

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded nftables chain-body fragment; skipped counts and warnings in the API response.

- **references**:
> - https://netfilter.org/projects/nftables/
> - https://www.netfilter.org/projects/nftables/manpage.html

-----

#### [Nexthink NXQL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/nexthinkexport.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `nexthinkexport`

<img src=logos/nexthink.svg height=60>

Nexthink NXQL query export module
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/nexthinkexport.py)]

- **features**:
>This module export an event as Nexthink NXQL queries that can then be used in your own python3 tool or from wget/powershell

- **config**:
>Period

- **input**:
>MISP Event attributes

- **output**:
>Nexthink NXQL queries

- **references**:
>https://doc.nexthink.com/Documentation/Nexthink/latest/APIAndIntegrations/IntroducingtheWebAPIV2

-----

#### [NMEA 0183 Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/nmea_export.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `nmea_export`

Export original NMEA 0183 log attachments in a ZIP archive.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/nmea_export.py)] · [Guide](export_mod/nmea_export.md)

- **features**:
>Exports active nmea attachments with their exact original bytes, in separate ZIP members. Validates checksums and supported fields; excludes deleted events, objects and attributes. Does not join streams from different receivers or synthesize receiver measurements from geolocation objects. Includes contextual attachments regardless of to_ids. No network access or extra dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/nmea_export.md).

- **input**:
>MISP nmea objects; fetch events with attachment data included.

- **output**:
>Base64-encoded ZIP archive containing the original NMEA logs.

- **references**:
>https://gpsd.io/NMEA.html

-----

#### [OSQuery Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/osqueryexport.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `osqueryexport`

<img src=logos/osquery.png height=60>

Export MISP event and object indicators as an osquery query pack.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/osqueryexport.py)] · [Guide](export_mod/osqueryexport.md)

- **features**:
>Produces a JSON query pack with per-query platform selectors and intervals. Validated against osquery 5.24.0. Defaults to IDS-marked attributes, includes object attributes and excludes deleted data. File scans require an explicit scan_path. Set format=sql for legacy SQL text. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/osqueryexport.md).

- **config**:
> - format
> - interval
> - scan_path
> - include_non_ids

- **input**:
>MISP events and object attributes.

- **output**:
>Base64-encoded JSON query pack (default) or SQL text, with counts and provenance.

- **references**:
>https://osquery.readthedocs.io/en/stable/deployment/configuration/

-----

#### [OWASP CRS Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/owasp_crs_export.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `owasp_crs_export`

Export IDS-marked proxy and HTTP indicators as custom ModSecurity rules alongside OWASP CRS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/owasp_crs_export.py)] · [Guide](export_mod/owasp_crs_export.md)

- **features**:
>Exports validated source addresses/networks, source address/port pairs, domains, hostnames, hostname/port pairs, HTTP(S) URLs, request URIs and user agents. Only to_ids attributes are included; deleted data is excluded. Produces deterministic, deduplicated phase 1 deny rules with configurable local rule IDs. No network access or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/owasp_crs_export.md).

- **config**:
>rule_id_start

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded ModSecurity .conf fragment; skipped counts and integration warnings in the response.

- **references**:
> - https://coreruleset.org/
> - https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)

-----

#### [Palo Alto PAN-OS ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/panos_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `panos_export`

Export IDS-marked network attributes as PAN-OS local security policy set commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/panos_export.py)] · [Guide](export_mod/panos_export.md)

- **features**:
>Exports validated IDS-marked event and object network attributes as deduplicated IPv4/IPv6 configuration fragments. Preserves source/destination address and port constraints. Deleted data is excluded. DNS-only attributes require opt-in resolve_dns. No device connection or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/panos_export.md) for configuration, logging semantics and policy integration.

- **config**:
> - mode
> - name_prefix
> - resolve_dns
> - from_zone
> - to_zone

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded configuration fragment; rule counts, skipped counts and integration warnings.

- **references**:
>https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-cli-quick-start

-----

#### [Event to PDF Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/pdfexport.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `pdfexport`

Simple export of a MISP event to PDF.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/pdfexport.py)]

- **features**:
>The module takes care of the PDF file building, and work with any MISP Event. Except the requirement of reportlab, used to create the file, there is no special feature concerning the Event. Some parameters can be given through the config dict. 'MISP_base_url_for_dynamic_link' is your MISP URL, to attach an hyperlink to your event on your MISP instance from the PDF. Keep it clear to avoid hyperlinks in the generated pdf.
>  'MISP_name_for_metadata' is your CERT or MISP instance name. Used as text in the PDF' metadata
>  'Activate_textual_description' is a boolean (True or void) to activate the textual description/header abstract of an event
>  'Activate_galaxy_description' is a boolean (True or void) to activate the description of event related galaxies.
>  'Activate_related_events' is a boolean (True or void) to activate the description of related event. Be aware this might leak information on confidential events linked to the current event !
>  'Activate_internationalization_fonts' is a boolean (True or void) to activate Noto fonts instead of default fonts (Helvetica). This allows the support of CJK alphabet. Be sure to have followed the procedure to download Noto fonts (~70Mo) in the right place (/tools/pdf_fonts/Noto_TTF), to allow PyMisp to find and use them during PDF generation.
>  'Custom_fonts_path' is a text (path or void) to the TTF file of your choice, to create the PDF with it. Be aware the PDF won't support bold/italic/special style anymore with this option

- **config**:
> - MISP_base_url_for_dynamic_link
> - MISP_name_for_metadata
> - Activate_textual_description
> - Activate_galaxy_description
> - Activate_related_events
> - Activate_internationalization_fonts
> - Custom_fonts_path

- **input**:
>MISP Event

- **output**:
>MISP Event in a PDF file.

- **references**:
>https://acrobat.adobe.com/us/en/acrobat/about-adobe-pdf.html

- **require_standard_format**:
>True

- **requirements**:
> - PyMISP
> - reportlab

-----

#### [OpenBSD PF Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/pf_export.py)

**Topics** [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `pf_export`

Export IDS-marked event and object network attributes as OpenBSD PF block or logging rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/pf_export.py)] · [Guide](export_mod/pf_export.md)

- **features**:
>Exports validated IPv4/IPv6 addresses and networks, IP/port pairs, domains, hostnames, domain/IP pairs, hostname/port pairs and ports as deduplicated block drop quick rules by default, or match log (all) rules with mode=log. Logging preserves the existing pass/block policy. Only to_ids attributes are included; deleted data is excluded. DNS names are resolved by PF at ruleset load time. No network access or additional Python dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/pf_export.md).

- **config**:
>mode

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded PF ruleset fragment; skipped counts and warnings in the API response.

- **references**:
> - https://man.openbsd.org/pf.conf
> - https://man.openbsd.org/pfctl

-----

#### [QRadar Reference Set Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/qradar_reference_set_export.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `qradar_reference_set_export`

Export deduplicated, typed MISP indicators as QRadar reference-set CSV or JSON values.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/qradar_reference_set_export.py)] · [Guide](export_mod/qradar_reference_set_export.md)

- **features**:
>Exports one selected indicator type from supplied event and object attributes, with validation, normalization and deduplication. Produces a headerless single-column CSV for Reference Set Management, or a JSON value array. Defaults to IDS-marked IPv4 addresses; IPv6 uses a separate text set. No QRadar connection is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/qradar_reference_set_export.md).

- **config**:
> - indicator_type
> - format
> - include_non_ids

- **input**:
>MISP events, including object attributes, in standard, bare or legacy format.

- **output**:
>Base64-encoded UTF-8 CSV or JSON; counts and provenance are returned separately from the file.

- **references**:
>https://www.ibm.com/docs/en/qradar-on-cloud?topic=overview-importing-iocs-reference-set

-----

#### [Sigma Rule Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/sigma_export.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `sigma_export`

<img src=logos/sigma.png height=60>

Export stored Sigma rules and optionally generate Windows IOC detections.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/sigma_export.py)] · [Guide](export_mod/sigma_export.md)

- **features**:
>Produces a ZIP of Sigma YAML files and a provenance manifest. The default rules mode preserves stored Sigma attributes, including those in objects. Select indicators or both to generate experimental Windows process_creation, dns_query and network_connection rules from supported IDS-marked indicators. Deleted data is excluded; duplicate rules are combined with all source references. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/sigma_export.md).

- **config**:
> - mode
> - include_non_ids

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded ZIP containing rules/*.yml and manifest.json.

- **references**:
> - https://sigmahq.io/
> - https://github.com/SigmaHQ/sigma-specification

- **requirements**:
>PyYAML

-----

#### [Splunk Lookup Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/splunk_export.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `splunk_export`

Export event and object indicators as a Splunk CSV lookup with CIM field mapping hints.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/splunk_export.py)] · [Guide](export_mod/splunk_export.md)

- **features**:
>Exports attributes from every supplied event, including object attributes, to a UTF-8 CSV lookup. Only attributes marked to_ids are included by default; set include_non_ids to true to include other attributes. Deleted attributes and objects are always excluded. Composite attributes are split into independent hunting pivots while retaining the original value, port, UUIDs and object context. Event, object and attribute tags are combined in a JSON array. Unsupported or malformed indicators are counted in the API response warnings. No Splunk connection or additional Python package is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/splunk_export.md) for supported types, lookup setup and bounded SPL examples.

- **config**:
>include_non_ids

- **input**:
>A list of MISP events in standard or legacy export format.

- **output**:
>Base64-encoded UTF-8 CSV lookup; optional warnings describe skipped indicators.

- **references**:
> - https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/lookup
> - https://help.splunk.com/en/data-management/common-information-model/6.0/overview/overview-of-the-splunk-common-information-model

-----

#### [Squid Proxy Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/squid_export.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `squid_export`

Export IDS-marked event and object attributes as Squid proxy ACLs and deny rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/squid_export.py)] · [Guide](export_mod/squid_export.md)

- **features**:
>Exports validated addresses/networks, domains, hostnames, HTTP(S) URLs and destination ports as deduplicated Squid ACLs with http_access deny rules. Composite attributes retain their constraints. Only to_ids attributes are included; deleted data is excluded. No network access or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/squid_export.md).

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded Squid .conf fragment; skipped counts and integration warnings in the API response.

- **references**:
> - https://www.squid-cache.org/Doc/config/acl/
> - https://www.squid-cache.org/Doc/config/http_access/

-----

#### [STIX2 Pattern Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/stix2_pattern_export.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `stix2_pattern_export`

<img src=logos/stix.png height=60>

Export stored STIX patterns and generate patterns from IDS-marked MISP attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/stix2_pattern_export.py)] · [Guide](export_mod/stix2_pattern_export.md)

- **features**:
>Exports a JSON array of complete, validated STIX 2.1 patterns. Stored stix2-pattern attributes are included regardless of to_ids, as in the YARA export. Other attributes use the public misp-stix attribute converter and must be marked to_ids. Object attributes are processed individually; composites remain conjunctions. Deleted data is excluded. Patterns are deduplicated and sorted. Skipped conversions are reported in the response summary. No external service is contacted. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/stix2_pattern_export.md).

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded JSON array of STIX 2.1 pattern strings, plus conversion counts and warnings.

- **references**:
> - https://github.com/MISP/misp-stix
> - https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html

- **requirements**:
>misp-stix (included in the all extra)

-----

#### [Test Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/testexport.py)

**Topics** [Examples and testing](mkdocs/topics.md#examples-and-testing) · **Module** `testexport`

Skeleton export module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/testexport.py)]

- **features**:
>

-----

#### [ThreatStream Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/threatStream_misp_export.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `threatStream_misp_export`

<img src=logos/threatstream.png height=60>

Module to export a structured CSV file for uploading to threatStream.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/threatStream_misp_export.py)]

- **features**:
>The module takes a MISP event in input, to look every attribute. Each attribute matching with some predefined types is then exported in a CSV format recognized by ThreatStream.

- **input**:
>MISP Event attributes

- **output**:
>ThreatStream CSV format file

- **references**:
> - https://www.anomali.com/platform/threatstream
> - https://github.com/threatstream

- **requirements**:
>csv

-----

#### [ThreadConnect Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/threat_connect_export.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `threat_connect_export`

<img src=logos/threatconnect.png height=60>

Module to export a structured CSV file for uploading to ThreatConnect.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/threat_connect_export.py)]

- **features**:
>The module takes a MISP event in input, to look every attribute. Each attribute matching with some predefined types is then exported in a CSV format recognized by ThreatConnect.
>Users should then provide, as module configuration, the source of data they export, because it is required by the output format.

- **config**:
>Default_Source

- **input**:
>MISP Event attributes

- **output**:
>ThreatConnect CSV format file

- **references**:
>https://www.threatconnect.com

- **requirements**:
>csv

-----

#### [Timesketch Observations Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/timesketch_export.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting), [Digital forensics](mkdocs/topics.md#digital-forensics) · **Module** `timesketch_export`

Export supported timestamped observations as Timesketch JSONL with MISP and source references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/timesketch_export.py)] · [Guide](export_mod/timesketch_export.md)

- **features**:
>Exports existing timesketch-timeline and timesketch_message objects, supported forensic object times and attribute first_seen/last_seen observations. Emits exact microsecond timestamps and the mandatory Timesketch fields. MISP modification times are excluded; source identifiers/annotations are namespaced snapshots. Does not export attachments or contact Timesketch. Complements existing playbooks. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/timesketch_export.md).

- **config**:
>misp_url

- **input**:
>MISP events in standard, bare or legacy export format, restricted to the intended selection.

- **output**:
>Base64-encoded UTF-8 Timesketch JSONL with mandatory fields, source references and API warnings.

- **references**:
>https://timesketch.org/guides/user/importing-data/

- **requirements**:
>PyMISP

-----

#### [VirusTotal Collections Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/virustotal_collections.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `virustotal_collections`

<img src=logos/virustotal.png height=60>

Creates a VT Collection from an event iocs.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/virustotal_collections.py)]

- **features**:
>This export module which takes advantage of a new endpoint in VT APIv3 to create VT Collections from IOCs contained in a MISP event. With this module users will be able to create a collection just using the Download as... button.

- **config**:
> - vt_api_key
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password

- **input**:
>A domain, hash (md5, sha1, sha256 or sha512), hostname, url or IP address attribute.

- **output**:
>A VirusTotal collection in VT.

- **references**:
> - https://www.virustotal.com/
> - https://blog.virustotal.com/2021/11/introducing-virustotal-collections.html

- **requirements**:
>An access to the VirusTotal API (apikey).

-----

#### [VirusTotal Graph Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/vt_graph.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `vt_graph`

<img src=logos/virustotal.png height=60>

This module is used to create a VirusTotal Graph from a MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/vt_graph.py)] · [Guide](export_mod/vt_graph.md)

- **features**:
>The module takes the MISP event as input and queries the VirusTotal Graph API to create a new graph out of the event, or update an existing graph linked in the event. Supports flat and wrapped events, object attributes and filename/hash composites. Boolean configuration accepts true/false strings.
>
>Returns graph links as a text file. See https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/vt_graph.md for API v3 behavior, visibility and quota details.

- **config**:
> - vt_api_key
> - fetch_information
> - private
> - fetch_vt_enterprise
> - expand_one_level
> - user_editors
> - user_viewers
> - group_editors
> - group_viewers

- **input**:
>A MISP event.

- **output**:
>Link of the VirusTotal Graph created for the event.

- **references**:
> - https://docs.virustotal.com/reference/create-graphs
> - https://docs.virustotal.com/reference/graphs-update
> - https://docs.virustotal.com/reference/graph-object
> - https://github.com/VirusTotal/vt-graph-api

- **requirements**:
>vt-graph-api, the official VirusTotal Graph SDK (tested with 2.2.0)

-----

#### [Wazuh CDB Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/wazuh_cdb_export.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `wazuh_cdb_export`

Export MISP event and object indicators as a typed Wazuh CDB source list.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/wazuh_cdb_export.py)] · [Guide](export_mod/wazuh_cdb_export.md)

- **features**:
>Produces a sorted, deduplicated key-only CDB list for one indicator type: IPv4, IPv6, domain, MD5, SHA-1, SHA-256 or SHA-512. Defaults to to_ids IPv4 attributes. Includes object attributes, normalizes values, quotes IPv6 keys and excludes deleted data. No Wazuh connection is needed. Register the list and reload analysisd through the Wazuh API to activate detection. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/wazuh_cdb_export.md).

- **config**:
> - indicator_type
> - include_non_ids

- **input**:
>MISP events, including object attributes, in standard, bare or legacy format.

- **output**:
>Base64-encoded CDB source text, with counts, warnings and provenance outside the file.

- **references**:
>https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html

-----

#### [YARA Rule Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/yara_export.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries) · **Module** `yara_export`

<img src=logos/yara.png height=60>

Export stored YARA collections and optionally generate literal IOC content searches.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/yara_export.py)] · [Guide](export_mod/yara_export.md)

- **features**:
>Produces a ZIP of unchanged stored YARA collections in separate namespaces, with a provenance and exclusion manifest. The default both mode exports yara attributes regardless of to_ids and generates literal, case-sensitive UTF-8 byte searches from supported IDS-marked attributes. Select rules or indicators to export only stored collections or generated IOC searches, respectively. A filename or domain matches bytes in scanned content, not a file's name or DNS activity. Deleted data is excluded. Collections and the complete output are compiled with filesystem includes disabled. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/yara_export.md).

- **config**:
>mode

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded ZIP containing rules/*.yara and manifest.json; load using the manifest namespaces.

- **references**:
>https://virustotal.github.io/yara/

- **requirements**:
>yara-python python library

-----

#### [Zeek Intel Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/zeek_intel_export.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing), [Network traffic](mkdocs/topics.md#network-traffic) · **Module** `zeek_intel_export`

Export validated MISP event and object indicators as a Zeek Intel Framework feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/zeek_intel_export.py)] · [Guide](export_mod/zeek_intel_export.md)

- **features**:
>Produces a tab-separated Intel input file with native indicator types, escaped fields, stable source labels and MISP provenance. Supports addresses/subnets, domains, HTTP(S) URLs, emails, file names/hashes, certificate SHA-1 hashes and SSH MD5 fingerprints. Defaults to IDS-marked attributes and excludes deleted data. No Zeek connection or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/zeek_intel_export.md).

- **config**:
> - source
> - misp_url
> - include_non_ids

- **input**:
>MISP events and object attributes in standard, bare or legacy export format.

- **output**:
>Base64-encoded ASCII Zeek Intel TSV, with skipped counts and provenance in the API response.

- **references**:
> - https://docs.zeek.org/en/current/frameworks/intel.html
> - https://docs.zeek.org/en/current/scripts/base/frameworks/intel/main.zeek.html

-----

## Import Modules

#### [ADTimeline Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/adtimeline_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs), [Digital forensics](mkdocs/topics.md#digital-forensics) · **Module** `adtimeline_import`

Import ADTimeline CSV replication metadata with linked-value times, server-scoped counters and source provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/adtimeline_import.py)] · [Guide](import_mod/adtimeline_import.md)

- **features**:
>Imports native semicolon-delimited timeline CSV as unreviewed ad-replication-metadata objects with an exact source attachment. Preserves all columns and raw timestamps. Replication metadata is partial last-change evidence, not actor attribution or confirmed malicious activity. No LDAP access or code execution. Includes its object template. See the usage guide for supported inputs and limits.

- **input**:
>Base64-encoded native timeline_*.csv (UTF-8, or BOM-marked UTF-16).

- **output**:
>Source file and unreviewed AD replication metadata objects.

- **references**:
> - https://github.com/ANSSI-FR/ADTimeline
> - https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/adtimeline_import.md

- **requirements**:
>PyMISP

-----

#### [ANYRUN Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/anyrun_sandbox_import.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `anyrun_sandbox_import`

<img src=logos/anyrun.png height=60>

A module designed to retrieve an analysis report from the ANY.RUN Sandbox by its unique ID and extract results (such as verdict, malware tags, and IOCs), converting them into MISP attributes within your event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/anyrun_sandbox_import.py)]

- **features**:
>Fetches detailed JSON reports using the ANY.RUN API; parses key elements like verdict, extracted IOCs (hashes, IPs, URLs), malware tags; maps data to MISP attributes and galaxies (e.g., malware family or MITRE ATT&CK Techniques).

- **config**:
> - api_key
> - proxy_host
> - proxy_port
> - proxy_username
> - proxy_password

- **input**:
>ANY.RUN Sandbox analysis UUID.

- **output**:
>Analysis external references, verdict, IOCs (hashes, IPs, URLs), malware tags, MITRE ATT&CK Techniques

- **references**:
>https://any.run

- **requirements**:
> - anyrun-sdk: ANY.RUN API python3 library
> - ANY.RUN Sandbox API-KEY

-----

#### [Atlassian Cloud Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/atlassian_cloud_audit_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `atlassian_cloud_audit_import`

Import Atlassian Administration audit CSV and Organizations Events API JSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/atlassian_cloud_audit_import.py)] · [Guide](import_mod/atlassian_cloud_audit_import.md)

- **features**:
>Imports saved organization and site activity with reported actor, authentication, action and scope. Preserves affected entities and event containers with their source positions. Links every event to the original export. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/atlassian_cloud_audit_import.md).

- **data-source**:
>internal

- **input**:
>Saved Atlassian Administration audit CSV or Organizations Events API JSON, optionally gzip-compressed.

- **output**:
>A source file and linked Atlassian Cloud audit event and entity objects.

- **references**:
> - https://support.atlassian.com/security-and-access-policies/docs/export-audit-logs/
> - https://support.atlassian.com/security-and-access-policies/docs/view-audit-log-activities/
> - https://developer.atlassian.com/cloud/admin/organization/rest/api-group-events/

- **requirements**:
>PyMISP

-----

#### [Autopsy and Mobile Forensic Selected Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/autopsy_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics) · **Module** `autopsy_import`

Import selected browser, download, communication and application artifacts with forensic provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/autopsy_import.py)] · [Guide](import_mod/autopsy_import.md)

- **features**:
>Accepts Autopsy Export Selected Rows to CSV and a versioned selected-results JSON interchange for mobile parsers. Reuses tsk-web-history/bookmark/cookie/search-query/downloads, tsk-chats and software objects. Preserves selected raw rows, report hashes and case/device/source identifiers in forensic-artifact objects. Explicit row selection omits the full source attachment when rows are excluded. All attributes are unreviewed, non-IDS and non-correlating. Local timestamps need an explicit report offset; paths and URLs are never opened. Commercial native reports require sample fixtures and a named maintainer before an adapter is added. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/autopsy_import.md).

- **config**:
> - format
> - artifact_type
> - rows
> - timezone
> - case_id
> - data_source_id
> - device_id
> - evidence_id
> - report_id
> - tool_version

- **input**:
>Base64 UTF-8 Autopsy selected-row CSV or misp-forensic-selected version 1 JSON.

- **output**:
>Source report, forensic-artifact provenance and linked tsk-* or software observations.

- **references**:
> - https://www.autopsy.com/
> - https://github.com/sleuthkit/autopsy/blob/develop/Core/src/org/sleuthkit/autopsy/directorytree/ExportCSVAction.java

- **requirements**:
>PyMISP

-----

#### [AWS CloudTrail Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/aws_cloudtrail_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `aws_cloudtrail_import`

Import AWS CloudTrail JSON or JSON.gz audit records with source provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/aws_cloudtrail_import.py)] · [Guide](import_mod/aws_cloudtrail_import.md)

- **features**:
>Imports native Records envelopes and individual CloudTrail event JSON offline. Maps identity, action, resource, outcome and time to unreviewed MISP objects. Links each record to a SHA-256 source file descriptor. Can attach the exact upload on request. Includes compatible object templates.

- **input**:
>Base64-encoded UTF-8 CloudTrail JSON or gzip-compressed JSON.

- **output**:
>AWS CloudTrail audit event, source file, and linked cloud account, resource and IAM role objects.

- **references**:
> - https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
> - https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/aws_cloudtrail_import.md

- **requirements**:
>PyMISP

-----

#### [Azure Activity Log Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/azure_activity_log_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `azure_activity_log_import`

Import Azure Resource Manager Activity Log evidence from local JSON exports.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/azure_activity_log_import.py)] · [Guide](import_mod/azure_activity_log_import.md)

- **features**:
>Reads Azure CLI, REST, Azure Monitor diagnostic and AzureActivity Log Analytics JSON. Keeps caller, resource, operation, result and correlation identifiers with the source file. Preserves actor authorization and explicit role-assignment targets. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/azure_activity_log_import.md).

- **data-source**:
>internal

- **input**:
>Saved Azure Activity Log JSON, optionally gzip-compressed.

- **output**:
>A source file object and linked azure-activity-log-event objects.

- **references**:
> - https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema
> - https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity
> - https://learn.microsoft.com/en-us/azure/role-based-access-control/change-history-report

- **requirements**:
>PyMISP

-----

#### [PDNS COF Importer](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/cof2misp.py)

**Topics** [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns) · **Module** `cof2misp`

Passive DNS Common Output Format (COF) MISP importer
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/cof2misp.py)]

- **features**:
>Takes as input a valid COF file or the output of the dnsdbflex utility and creates MISP objects for the input.

- **input**:
>Passive DNS output in Common Output Format (COF)

- **output**:
>MISP objects

- **references**:
>https://tools.ietf.org/id/draft-dulaunoy-dnsop-passive-dns-cof-08.html

- **requirements**:
>PyMISP

-----

#### [Cortex Job Report Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/cortex_job_import.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `cortex_job_import`

Import a saved TheHive Cortex job report into MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/cortex_job_import.py)] · [Guide](import_mod/cortex_job_import.md)

- **features**:
>Works offline with saved Cortex job reports and successful worker reports. Imports report summary, job timings and linked structured observables. The optional include_full setting attaches the JSON worker details.

- **data-source**:
>internal

- **input**:
>A saved Cortex job or worker report in JSON format.

- **output**:
>A report annotation and linked MISP objects.

- **references**:
>https://github.com/TheHive-Project/Cortex/blob/master/app/org/thp/cortex/controllers/JobCtrl.scala

- **requirements**:
>pymisp

-----

#### [CSV Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/csvimport.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `csvimport`

Import MISP attributes from base64-encoded UTF-8 CSV contents.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/csvimport.py)] · [Guide](import_mod/csvimport.md)

- **features**:
>In order to parse data from a csv file, a header is required to let the module know which column is matching with known attribute fields / MISP types.
>
>This header either comes from the csv file itself or is part of the configuration of the module and should be filled out in MISP plugin settings, each field separated by COMMAS. Fields that do not match with any type known in MISP or are not MISP attribute fields should be ignored in import, using a space or simply nothing between two separators (example: 'ip-src, , comment, ').
>
>If the csv file already contains a header that does not start by a '#', you should tick the checkbox 'has_header' to avoid importing it and have potential issues. You can also redefine the header even if it is already contained in the file, by following the rules for headers explained earlier. One reason why you would redefine a header is for instance when you want to skip some fields, or some fields are not valid types.
>
>For REST API requests, put the base64-encoded UTF-8 CSV contents in data; file is not a server-side path to read. See the [REST API guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/csvimport.md).

- **input**:
>Base64-encoded UTF-8 CSV contents in the JSON data field.

- **output**:
>MISP Event attributes

- **references**:
> - https://tools.ietf.org/html/rfc4180
> - https://tools.ietf.org/html/rfc7111

- **requirements**:
>PyMISP

-----

#### [Cuckoo Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/cuckooimport.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `cuckooimport`

<img src=logos/cuckoo.png height=60>

Module to import Cuckoo and CAPE JSON reports or analysis archives.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/cuckooimport.py)] · [Guide](cuckooimport.md)

- **features**:
>Import a standalone Cuckoo/CAPE JSON report or an analysis archive (ZIP or bzip2 tarball) containing reports/report.json. Without bundled binaries, file metadata is imported without attachments.

- **input**:
>Cuckoo/CAPE JSON report, ZIP archive or bzip2 tarball

- **output**:
>MISP Event attributes

- **references**:
> - https://cuckoosandbox.org/
> - https://github.com/cuckoosandbox/cuckoo
> - https://capev2.readthedocs.io/en/latest/usage/api.html

-----

#### [Darkmoon Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/darkmoon_import.py)

**Topics** [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `darkmoon_import`

Module to import the JSON findings of the Darkmoon autonomous AI penetration testing platform.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/darkmoon_import.py)]

- **features**:
>Takes the JSON findings file written by the Darkmoon open source CLI (either a list of findings or an object with a `findings` list) and creates one `vulnerability` object per finding, with the CVE, the CVSS score and vector, the description, the remediation and the evidence that proves it. The endpoint of the finding is added as a `url` object that the vulnerability affects. The severity, the exploitation status (exploited, confirmed or unconfirmed) and the MITRE ATT&CK technique are added as tags.

- **input**:
>Darkmoon JSON findings file

- **output**:
>MISP vulnerability and url objects

- **references**:
>https://github.com/ASCIT31/Dark-Moon

- **requirements**:
>PyMISP

-----

#### [DMARC Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/dmarc_import.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `dmarc_import`

Import DMARC aggregate XML reports, including gzip and ZIP files.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/dmarc_import.py)]

- **features**:
>Upload an aggregate XML report (.xml, .xml.gz, or a ZIP containing exactly one XML file), or paste XML. Creates an annotation object with report metadata, published policy and the original XML attachment. Each aggregate record becomes a linked domain-ip object with its source IP (ip-src), header-from domain, reporting interval and a JSON text attribute preserving counts, disposition, SPF/DKIM results, identifiers and extension fields. Additional identifier and authentication domains are included for correlation. All attributes have to_ids disabled: DMARC observations do not by themselves identify malicious senders. No API key or network access is needed. Input and decompressed XML are limited to 20 MiB each, with at most 10,000 records and 32 XML nesting levels. DTDs, encrypted or multi-file ZIPs, nested archives and forensic/failure reports (RUF/ARF) are not supported. Invalid records reject the entire import.

- **input**:
>DMARC aggregate XML, optionally gzip- or ZIP-compressed

- **output**:
>MISP annotation and domain-ip objects with report context and authentication results

- **references**:
> - https://www.rfc-editor.org/rfc/rfc7489.html
> - https://github.com/MISP/misp-modules/issues/508

- **requirements**:
>PyMISP

-----

#### [Email Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/email_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [Email and phishing](mkdocs/topics.md#email-and-phishing) · **Module** `email_import`

Email import module for MISP
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/email_import.py)] · [Guide](import_mod/email_import.md)

- **features**:
>This module can be used to import e-mail text as well as attachments and urls.
>Configuration parameters are used to unzip attachments, guess zip attachment passwords, extract urls, remove common subject markers, and extract partial inline forwarded emails (extract_forwarded_emails, disabled by default): All switches default to False and accept JSON booleans, 0/1, and case-insensitive yes/no strings. ZIP extraction is limited per request to 100 members, 50 MiB expanded bytes, and 100 password candidates; each member is limited to 20 MiB. Originals are retained and skipped archives are reported.
>Forward extraction supports English From/To/Cc/Bcc/Reply-To/Sent/Date/Subject header blocks in plain text and HTML, including Outlook. Folded header values are supported. Each block needs a sender address, a subject, and a recipient or date. At most 20 partial email objects are linked to the carrier with includes references. Plain text is preferred; HTML is used if no forwards are found in plain text. Reconstructed attributes have to_ids disabled; the original email is retained as evidence. Local or unparseable timestamps are preserved as text in the reconstructed headers. Existing extract_urls and remove_subject_markers settings also apply to forwards. URL objects are shared between the carrier and forwards that contain the same URL. Submitted EML/MSG bytes are preserved separately from converted EML and heuristic forwards. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/email_import.md).

- **config**:
> - unzip_attachments
> - guess_zip_attachment_passwords
> - extract_urls
> - remove_subject_markers
> - extract_forwarded_emails

- **input**:
>E-mail file

- **output**:
>MISP Event attributes

- **references**:
>https://github.com/MISP/mail_to_misp

-----

#### [Hayabusa and Chainsaw Findings Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/evtx_findings_import.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Audit logs](mkdocs/topics.md#audit-logs), [Digital forensics](mkdocs/topics.md#digital-forensics) · **Module** `evtx_findings_import`

Import Hayabusa timelines and Chainsaw hunt results as unreviewed detections with linked Windows event context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/evtx_findings_import.py)] · [Guide](import_mod/evtx_findings_import.md)

- **features**:
>Accepts Hayabusa JSON, JSONL and CSV timelines and Chainsaw hunt JSON/JSONL, including aggregate and cached results. Preserves the original export, rule identity/severity, host, channel, provider, Windows Event ID, record ID, EVTX references and unmapped data. Aggregate event contexts remain separate linked objects. A rule match is unreviewed, not an analyst-confirmed malicious finding. All attributes are non-IDS and non-correlating. Includes compatible object templates; no tool execution, network access or new dependencies. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/evtx_findings_import.md).

- **input**:
>Base64-encoded UTF-8 detection export in data; optional filename and tool/format settings.

- **output**:
>Source file, windows-event-log-detection and windows-event-log-record objects.

- **references**:
> - https://github.com/Yamato-Security/hayabusa/blob/main/config/profiles.yaml
> - https://github.com/WithSecureOpenSource/chainsaw/blob/master/src/cli.rs

- **requirements**:
>PyMISP

-----

#### [File and Media Metadata Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/file_metadata_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `file_metadata_import`

Import metadata from an uploaded file without an external service.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/file_metadata_import.py)]

- **features**:
>Reads documents, images, audio and video with ExifTool. Preserves grouped raw parser values and unverified timestamp and location claims. Correlates selected names, identifiers and software across files. Optional embedded stream scanning and original file attachment. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/expansion/file_metadata.md).

- **data-source**:
>internal

- **input**:
>An uploaded file or base64 file data.

- **output**:
>A source file object and linked file-metadata object.

- **references**:
> - https://exiftool.org/exiftool_pod.html
> - https://exiftool.org/TagNames/

- **requirements**:
> - PyMISP
> - ExifTool 13.00 or later on PATH
> - Perl Archive::Zip for Office Open XML and OpenDocument metadata

-----

#### [GeoJSON Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/geojson_import.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `geojson_import`

Import GeoJSON datasets with linked geolocation objects for point features.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/geojson_import.py)] · [Guide](import_mod/geojson_import.md)

- **features**:
>Preserves the original GeoJSON attachment, hashes, feature count, geometry types and derived bounds. Point and MultiPoint geometries become linked geolocation objects. Lines, polygons, properties and foreign members remain in the attachment. All attributes have to_ids disabled. No network access or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/geojson_import.md).

- **input**:
>Base64-encoded UTF-8 GeoJSON in data; optional filename.

- **output**:
>MISP geojson and geolocation objects in misp_standard format.

- **references**:
>https://www.rfc-editor.org/rfc/rfc7946.html

- **requirements**:
>PyMISP with the geojson and geolocation object templates

-----

#### [GitHub Enterprise Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/github_enterprise_audit_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `github_enterprise_audit_import`

Import saved GitHub organization and enterprise audit logs and Git events.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/github_enterprise_audit_import.py)] · [Guide](import_mod/github_enterprise_audit_import.md)

- **features**:
>Reads audit log JSON and CSV, including GitHub's separate gzip-compressed Git-event JSON Lines export. Keeps reported enterprise, organization and repository scope and exposes actor, membership, policy and application fields. Links every event to the source file. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/github_enterprise_audit_import.md).

- **data-source**:
>internal

- **input**:
>Saved GitHub audit events as JSON, JSON Lines or CSV, optionally gzip-compressed.

- **output**:
>A source file and linked GitHub audit event objects.

- **references**:
> - https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/exporting-audit-log-activity-for-your-enterprise
> - https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise

- **requirements**:
>PyMISP

-----

#### [GoAML Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/goamlimport.py)

**Topics** [Cryptocurrency and finance](mkdocs/topics.md#cryptocurrency-and-finance), [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `goamlimport`

<img src=logos/goAML.jpg height=60>

Module to import MISP objects about financial transactions from GoAML files.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/goamlimport.py)]

- **features**:
>Unlike the GoAML export module, there is here no special feature to import data from GoAML external files, since the module will import MISP Objects with their References on its own, as it is required for the export module to rebuild a valid GoAML document.

- **input**:
>GoAML format file, describing financial transactions, with their origin and target (bank accounts, persons or entities).

- **output**:
>MISP objects (transaction, bank-account, person, legal-entity, geolocation), with references, describing financial transactions and their origin and target.

- **references**:
>http://goaml.unodc.org/

- **requirements**:
>PyMISP

-----

#### [Google Cloud Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/google_cloud_audit_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `google_cloud_audit_import`

Import native Google Cloud Audit Logs with authorization decisions and IAM binding changes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/google_cloud_audit_import.py)] · [Guide](import_mod/google_cloud_audit_import.md)

- **features**:
>Reads saved Cloud Logging LogEntry JSON, including gcloud arrays and Logging API pages. Maps principals, services, methods, resources, status codes, permission checks and IAM binding changes. Links each imported event to the source file and optionally attaches the exact upload. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/google_cloud_audit_import.md).

- **data-source**:
>internal

- **input**:
>A Google Cloud Logging LogEntry, JSON array or entries.list response, optionally gzip-compressed.

- **output**:
>A source file and linked Google Cloud audit events, permission checks and IAM binding changes.

- **references**:
> - https://docs.cloud.google.com/logging/docs/audit/understanding-audit-logs
> - https://docs.cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog
> - https://docs.cloud.google.com/iam/docs/review-iam-policy-history

- **requirements**:
>PyMISP

-----

#### [Google Workspace Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/google_workspace_audit_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `google_workspace_audit_import`

Import saved Google Workspace login, admin, Drive and OAuth token activity.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/google_workspace_audit_import.py)] · [Guide](import_mod/google_workspace_audit_import.md)

- **features**:
>Reads Reports API activities.list JSON and keeps every nested event linked to its original activity ID. Preserves event parameters and exposes actor, Drive and OAuth identifiers for investigation. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/google_workspace_audit_import.md).

- **data-source**:
>internal

- **input**:
>A saved activities.list JSON response, Activity or array of Activity records, optionally gzipped.

- **output**:
>A source file and linked Google Workspace audit activity and event objects.

- **references**:
> - https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list
> - https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login
> - https://developers.google.com/workspace/admin/reports/v1/appendix/activity/drive
> - https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token

- **requirements**:
>PyMISP

-----

#### [GPX Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/gpx_import.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `gpx_import`

Import GPX files as a gpx object with linked geolocation objects.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/gpx_import.py)] · [Guide](import_mod/gpx_import.md)

- **features**:
>Imports GPX 1.0 and 1.1, preserving the original bytes in a gpx attachment with hashes, metadata, counts and spatial bounds. Each waypoint, route point and track point becomes a linked geolocation object with WGS84 coordinates, elevation and observation time where available. All attributes have to_ids disabled. No external service or additional dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/gpx_import.md).

- **input**:
>Base64-encoded GPX XML in data; optional filename.

- **output**:
>MISP gpx and geolocation objects in misp_standard format.

- **references**:
>https://www.topografix.com/gpx.asp

- **requirements**:
>PyMISP with the gpx and geolocation object templates

-----

#### [Import Blueprint](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/import_blueprint.py)

**Topics** [Examples and testing](mkdocs/topics.md#examples-and-testing) · **Module** `import_blueprint`

Generic blueprint to be copy-pasted to quickly boostrap creation of import module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/import_blueprint.py)]

- **features**:
>

-----

#### [Joe Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/joe_import.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `joe_import`

<img src=logos/joesandbox.png height=60>

A module to import data from a Joe Sandbox analysis json report.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/joe_import.py)]

- **features**:
>Module using the new format of modules able to return attributes and objects.
>
>The module returns the same results as the expansion module [joesandbox_query](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/joesandbox_query.py) using the submission link of the analysis to get the json report.

- **input**:
>Json report of a Joe Sandbox analysis.

- **output**:
>MISP attributes & objects parsed from the analysis report.

- **references**:
> - https://www.joesecurity.org
> - https://www.joesandbox.com/

-----

#### [KML/KMZ Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/kml_import.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `kml_import`

Import KML documents and KMZ packages with linked Point and gx:Track geolocations.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/kml_import.py)] · [Guide](import_mod/kml_import.md)

- **features**:
>Preserves original XML or the complete KMZ archive, including assets, styles and extensions. Extracts Point and gx:Track observations, metadata, counts and derived bounds. Resolves local KML NetworkLinks inside KMZ only, with cycle detection; never fetches remote resources. Retains altitude modes and source heights as context without assuming ellipsoid heights. Includes the kml object template for older PyMISP releases. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/kml_import.md).

- **input**:
>Base64-encoded KML XML or KMZ archive in data; optional filename.

- **output**:
>MISP kml and geolocation objects in misp_standard format.

- **references**:
> - https://www.ogc.org/standards/kml/
> - https://developers.google.com/kml/documentation/kmlreference

- **requirements**:
>PyMISP

-----

#### [Kubernetes API Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/kubernetes_audit_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `kubernetes_audit_import`

Import Kubernetes API audit events and group stages by cluster and audit ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/kubernetes_audit_import.py)] · [Guide](import_mod/kubernetes_audit_import.md)

- **features**:
>Reads native audit.k8s.io/v1 JSON Lines, EKS CloudWatch Logs and AKS diagnostic or Log Analytics JSON. Preserves each stage, the reported identity, API target and response, and links them to the request and original export. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/kubernetes_audit_import.md).

- **data-source**:
>internal

- **input**:
>Native Kubernetes audit v1 JSON Lines or JSON, EKS CloudWatch Logs JSON, or AKS diagnostic JSON.

- **output**:
>A source file and linked Kubernetes audit request and stage objects.

- **references**:
> - https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
> - https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/
> - https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html
> - https://learn.microsoft.com/en-us/azure/aks/monitor-aks-reference

- **requirements**:
>PyMISP

-----

#### [Lastline Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/lastline_import.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `lastline_import`

<img src=logos/lastline.png height=60>

Deprecation notice: this module will be deprecated by December 2021, please use vmware_nsx module.

Module to import and parse reports from Lastline analysis links.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/lastline_import.py)]

- **features**:
>The module requires a Lastline Portal `username` and `password`.
>The module uses the new format and it is able to return MISP attributes and objects.
>The module returns the same results as the [lastline_query](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_query.py) expansion module.

- **config**:
> - username
> - password
> - verify_ssl

- **input**:
>Link to a Lastline analysis.

- **output**:
>MISP attributes and objects parsed from the analysis report.

- **references**:
>https://www.lastline.com

-----

#### [Microsoft Identity and Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/microsoft_audit_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `microsoft_audit_import`

Import Entra sign-in and directory audit logs and Microsoft Purview Unified Audit Log exports.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/microsoft_audit_import.py)] · [Guide](import_mod/microsoft_audit_import.md)

- **features**:
>Imports Entra sign-in and directory audit JSON and Purview Unified Audit Log JSON or AuditData CSV offline. Maps actions, actors, tenant and session context, results and times to unreviewed MISP objects. Links observations to a SHA-256 source file descriptor and supports attaching the exact upload by request.

- **input**:
>Base64-encoded UTF-8 Entra or Purview JSON, or a Purview CSV containing AuditData.

- **output**:
>Microsoft audit event, source file and optional linked cloud account objects.

- **references**:
> - https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0
> - https://learn.microsoft.com/en-us/purview/audit-log-export-records
> - https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/microsoft_audit_import.md

- **requirements**:
>PyMISP

-----

#### [MISP JSON Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/mispjson.py)

**Topics** [Data conversion and reporting](mkdocs/topics.md#data-conversion-and-reporting) · **Module** `mispjson`

Module to import MISP JSON format for merging MISP events.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/mispjson.py)]

- **features**:
>The module simply imports MISP Attributes from an other MISP Event in order to merge events together. There is thus no special feature to make it work.

- **input**:
>MISP Event

- **output**:
>MISP Event attributes

-----

#### [NMEA 0183 Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/nmea_import.py)

**Topics** [Geolocation and mapping](mkdocs/topics.md#geolocation-and-mapping) · **Module** `nmea_import`

Import NMEA 0183 receiver logs with linked geolocation observations.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/nmea_import.py)] · [Guide](import_mod/nmea_import.md)

- **features**:
>Preserves the original log with hashes, sentence counts, talkers and derived bounds in an nmea object. Extracts GGA, RMC and GLL positions with fix-quality context. RMC and ZDA supply UTC dates; undated observations retain time-of-day without guessing a date. Checksums are required and validated. All attributes have to_ids disabled. Includes the nmea template for older PyMISP releases. No network access or extra dependency is required. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/nmea_import.md).

- **input**:
>Base64-encoded ASCII NMEA 0183 log in data; optional filename.

- **output**:
>MISP nmea and geolocation objects in misp_standard format.

- **references**:
>https://gpsd.io/NMEA.html

- **requirements**:
>PyMISP

-----

#### [OCR Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/ocr.py)

**Topics** [File and media analysis](mkdocs/topics.md#file-and-media-analysis) · **Module** `ocr`

Optical Character Recognition (OCR) module for MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/ocr.py)]

- **features**:
>The module tries to recognize some text from an image and import the result as a freetext attribute, there is then no special feature asked to users to make it work.

- **input**:
>Image

- **output**:
>freetext MISP attribute

-----

#### [OCSF Event Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/ocsf_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `ocsf_import`

Import OCSF events and selected observables from a local JSON or JSON Lines export.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/ocsf_import.py)] · [Guide](import_mod/ocsf_import.md)

- **features**:
>Preserves exact per-event JSON, schema and product provenance, and the source file SHA-256. Supports gzip, mixed event classes and extension fields, and extracts typed observables and selected endpoint, identity, process, file and finding fields. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/ocsf_import.md).

- **data-source**:
>internal

- **input**:
>A UTF-8 JSON object, JSON array or JSON Lines upload, optionally gzip-compressed.

- **output**:
>A source file and linked ocsf-event objects.

- **references**:
> - https://schema.ocsf.io/
> - https://github.com/ocsf/examples
> - https://docs.aws.amazon.com/security-lake/latest/userguide/open-cybersecurity-schema-framework.html

- **requirements**:
>PyMISP

-----

#### [Okta System Log Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/okta_system_log_import.py)

**Topics** [Audit logs](mkdocs/topics.md#audit-logs) · **Module** `okta_system_log_import`

Import saved Okta System Log events with typed targets and investigation links.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/okta_system_log_import.py)] · [Guide](import_mod/okta_system_log_import.md)

- **features**:
>Reads native Okta System Log API JSON arrays or individual events. Captures actor, client IP, authentication context, outcome, targets, and distinct transaction, session and root session IDs. Connects events with shared reported identifiers and links them to the original upload. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/okta_system_log_import.md).

- **data-source**:
>internal

- **input**:
>Saved native Okta System Log API JSON, optionally gzip-compressed.

- **output**:
>A source file and linked Okta System Log event and target objects.

- **references**:
> - https://developer.okta.com/docs/reference/system-log-query/
> - https://developer.okta.com/docs/api/openapi/okta-management/management/tags/systemlog

- **requirements**:
>PyMISP

-----

#### [OpenIOC Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/openiocimport.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `openiocimport`

Import legacy OpenIOC 1.0 and 1.1 files into MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/openiocimport.py)]

- **features**:
>A backup import path for legacy .ioc files after removal of the core OpenIOC importer in MISP 3.0. Upload an OpenIOC 1.0 (ioc/definition) or 1.1 (OpenIOC/criteria) XML file through Import from modules, using openiocimport. Common file, network, email, registry, mutex and service fields become MISP attributes; unmapped fields are retained as other attributes. The original XML is attached by default; the existing not save ioc and default tag options are supported. XML DTDs and custom entities are rejected. This extracts observables, rather than evaluating OpenIOC rules: conditions, negation, case sensitivity, item IDs and the AND/OR group path are recorded in attribute comments. All attributes have to_ids=false for review. Correlation is disabled for grouped AND terms, non-exact or negated conditions and unmapped fields, so these are not treated as independent exact indicators. Keep the attachment for the full rule.

- **input**:
>OpenIOC 1.0 or 1.1 XML (.ioc or .xml), including namespace-free legacy files

- **output**:
>MISP Event attributes and the optional original IOC attachment

- **references**:
>https://github.com/mandiant/ioc_writer

- **requirements**:
>PyMISP

-----

#### [OSQuery Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/osquery_import.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Digital forensics](mkdocs/topics.md#digital-forensics), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `osquery_import`

<img src=logos/osquery.png height=60>

Import osquery snapshots and differential results with host, query/pack and source-indicator provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/osquery_import.py)] · [Guide](import_mod/osquery_import.md)

- **features**:
>Completes the return path from OSQuery Export and OSQuery Pack Publish. Accepts JSON/JSONL event, batch and snapshot logs, plus explicitly identified ad-hoc snapshots. Preserves host/query/pack identity, execution time, schedule epoch/counter, row action, decorations, raw rows and hunting source references. Empty results remain separate from matches, and removed rows do not delete MISP data. Includes an osquery-result template. No SQL execution, endpoint access or new dependencies. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/osquery_import.md).

- **input**:
>Base64-encoded UTF-8 JSON/JSONL result export; optional collector context and exporter sources map.

- **output**:
>Exact source file and unreviewed osquery-result objects, including explicit empty-result records.

- **references**:
>https://osquery.readthedocs.io/en/stable/deployment/logging/

- **requirements**:
>PyMISP

-----

#### [PCAP Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/pcap_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [Network traffic](mkdocs/topics.md#network-traffic) · **Module** `pcap_import`

Import a PCAP or PCAPNG capture, including reassembled files, emails and network indicators.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/pcap_import.py)] · [Guide](import_mod/pcap_import.md)

- **features**:
>Parses captures offline with TShark, without capture privileges or network lookups. Extracts IPv4/IPv6 endpoints, DNS names and answers, HTTP URLs, hosts and user agents, and TLS SNI hostnames. Reassembles HTTP files and SMTP messages; reuses email_import for email objects, attachments and body URLs. Requires complete, unencrypted application traffic for payload extraction; HTTPS yields visible TLS metadata only. Other file-transfer protocols and TLS decryption are not supported. Observed network attributes have to_ids disabled for analyst review. Captures are limited to 50 MiB, exported data and JSON metadata to 100 MiB each. timeout is a positive number of seconds, at most 300 (default 60). Output sizes, including diagnostics, are checked every 50 ms while TShark runs; exceeding a limit kills the process. Bursts can overshoot between checks; these checks are not filesystem quotas. Adds capture hashes and pcap-metadata, capture-scoped TCP/UDP network-connection objects, packet timestamps and observation intervals. Reconstructed content links to streams by exact payload hashes; identical content retains all observed sources. SMTP provenance uses a targeted second pass within the same timeout and combined metadata limit. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/pcap_import.md).

- **config**:
>timeout

- **input**:
>Base64-encoded PCAP or PCAPNG file

- **output**:
>MISP network attributes, pcap-metadata, network-connection, file and email objects with capture/stream provenance

- **references**:
> - https://github.com/MISP/misp-modules/issues/397
> - https://www.wireshark.org/docs/man-pages/tshark.html

- **requirements**:
> - TShark >= 4.0 on the service user's PATH (Debian/Ubuntu: apt install tshark)
> - PyMISP with email and fileobjects extras (included in misp-modules[all])

-----

#### [SOCRadar TAXII Feed Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/socradar_taxii_feed.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `socradar_taxii_feed`

<img src=logos/socradar.png height=60>

Import threat indicators from SOCRadar TAXII 2.1 feed with MITRE ATT&CK, malware family, confidence, and geo tagging. Leave collection_id empty and type 'list' to discover available collections.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/socradar_taxii_feed.py)]

- **features**:
>Connect to SOCRadar TAXII 2.1 server and import enriched threat indicators into MISP. Indicators are automatically tagged with MITRE ATT&CK techniques, malware families, confidence levels, feed sources, and country information. Supports collection auto-discovery — leave collection_id empty and type 'list' to see all available collections.

- **config**:
> - socradar_taxii_url
> - socradar_api_root
> - socradar_username
> - socradar_password

- **input**:
>SOCRadar TAXII 2.1 collection endpoint.

- **output**:
>MISP attributes with rich tagging.

- **references**:
> - https://socradar.io
> - https://docs.socradar.io/taxii

- **requirements**:
>requests

-----

#### [Sophos SIEM Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/sophos_siem_import.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents) · **Module** `sophos_siem_import`

Import a time interval of alerts or events from the Sophos SIEM Integration API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/sophos_siem_import.py)] · [Guide](import_mod/sophos_siem_import.md)

- **features**:
>Reads up to three pages of 200 records, following the cursor and skipping repeated record IDs.

- **config**:
> - client_id
> - client_secret

- **input**:
>Sophos tenant credentials, stream and lookback in minutes.

- **output**:
>EDR reports linked to available AV signatures, files and remote IP addresses.

- **references**:
>https://developer.sophos.com/siem/

- **requirements**:
> - requests
> - pymisp
> - Sophos tenant service principal

-----

#### [Suricata EVE Observations Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/suricata_import.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Network traffic](mkdocs/topics.md#network-traffic) · **Module** `suricata_import`

Import selected Suricata EVE findings with timestamps, flow/Community IDs, signatures and capture references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/suricata_import.py)] · [Guide](import_mod/suricata_import.md)

- **features**:
>Accepts native EVE JSON/JSONL, preserving flow/packet/transaction IDs, alert SID/GID/revision/message, severity, action, sensor/capture context and raw protocol records. Reuses network-connection and pcap-metadata with a bundled network-observation template. Event-type/flow-ID selection omits the full attachment when records are excluded. Sensor alerts remain unreviewed observations, not confirmed malicious findings. All attributes are non-IDS and non-correlating. No Suricata execution, capture access or network calls. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/suricata_import.md).

- **input**:
>Base64-encoded UTF-8 EVE JSON/JSONL, optionally selected by event type or flow ID.

- **output**:
>Source file, network-observation, network-connection and optional pcap-metadata objects.

- **references**:
>https://docs.suricata.io/en/latest/output/eve/eve-json-format.html

- **requirements**:
>PyMISP

-----

#### [TAXII 2.1 Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/taxii21.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `taxii21`

Import content from a TAXII 2.1 server
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/taxii21.py)]

- **features**:
>

- **config**:
>stix_object_limit

- **requirements**:
> - misp-lib-stix2
> - misp-stix

-----

#### [CSV Test Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/testimport.py)

**Topics** [Examples and testing](mkdocs/topics.md#examples-and-testing) · **Module** `testimport`

Simple CSV import tool with mapable columns
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/testimport.py)]

- **features**:
>

-----

#### [ThreadAnalyzer Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/threatanalyzer_import.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `threatanalyzer_import`

Module to import ThreatAnalyzer archive.zip / analysis.json files.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/threatanalyzer_import.py)]

- **features**:
>The module imports MISP Attributes from a ThreatAnalyzer format file. This file can be either ZIP, or JSON format.
>There is by the way no special feature for users to make the module work.

- **input**:
>ThreatAnalyzer format file

- **output**:
>MISP Event attributes

- **references**:
>https://www.threattrack.com/malware-analysis.aspx

-----

#### [Timesketch and Plaso Findings Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/timesketch_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics) · **Module** `timesketch_import`

Import selected or annotated Timesketch/Plaso entries with source references and annotation context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/timesketch_import.py)] · [Guide](import_mod/timesketch_import.md)

- **features**:
>Accepts Timesketch search JSON, JSONL and CSV exports and Plaso psort json_line output. Reuses the timesketch-timeline object, preserving event/sketch/timeline identifiers, annotations, raw entries and microsecond timestamps. Selection can include all supplied entries, explicit selections or annotations. Source annotations remain context, not malicious verdicts. Includes a compatible template and requires no API credentials or tool execution. Complements existing Timesketch playbooks. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/timesketch_import.md).

- **input**:
>Base64-encoded UTF-8 JSON, JSONL or CSV in data; optional filename and selection/source settings.

- **output**:
>Source file and timesketch-timeline objects, with unnormalized times retained and reported.

- **references**:
> - https://timesketch.org/
> - https://plaso.readthedocs.io/

- **requirements**:
>PyMISP

-----

#### [URL Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/url_import.py)

**Topics** [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `url_import`

Simple URL import tool with Faup
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/url_import.py)]

- **features**:
>

-----

#### [Velociraptor Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/velociraptor_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `velociraptor_import`

Import Velociraptor JSON, JSONL or CSV results with linked forensic observations and provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/velociraptor_import.py)] · [Guide](import_mod/velociraptor_import.md)

- **features**:
>Preserves the original export and every result row, including unmapped fields. Maps Windows.System.Pslist, Windows.System.Services, Windows.Network.NetstatEnriched/Netstat and Windows.Search.FileFinder into process, file, network-socket and windows-service objects. Other artifacts are retained as provenance rows with warnings. All attributes have to_ids disabled. No credentials, network access, VQL execution or additional dependencies are required. Includes the velociraptor-result template for older PyMISP. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/velociraptor_import.md).

- **input**:
>Base64-encoded UTF-8 JSON, JSONL or CSV in data; artifact/context in config or row metadata.

- **output**:
>MISP source file, velociraptor-result and derived observation objects in misp_standard format.

- **references**:
> - https://docs.velociraptor.app/
> - https://github.com/Velocidex/velociraptor/tree/master/artifacts/definitions

- **requirements**:
>PyMISP

-----

#### [VMRay API Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/vmray_import.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `vmray_import`

<img src=logos/vmray.png height=60>

Module to import VMRay (VTI) results.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/vmray_import.py)]

- **features**:
>The module imports MISP Attributes from VMRay format, using the VMRay api.
>Users should then provide as the module configuration the API Key as well as the server url in order to fetch their data to import.

- **config**:
> - apikey
> - url
> - disable_tags
> - disable_misp_objects
> - ignore_analysis_finished

- **input**:
>VMRay format

- **output**:
>MISP Event attributes

- **references**:
>https://www.vmray.com/

- **requirements**:
>vmray_rest_api

-----

#### [VMRay Summary JSON Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/vmray_summary_json_import.py)

**Topics** [Malware and file reputation](mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](mkdocs/topics.md#sandbox-analysis) · **Module** `vmray_summary_json_import`

Import a VMRay Summary JSON report.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/vmray_summary_json_import.py)]

- **features**:
>

- **config**:
>disable_tags

-----

#### [Volatility 3 Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/volatility3_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics) · **Module** `volatility3_import`

Import Volatility 3 process, network, suspicious-memory and YARA results with memory-image provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/volatility3_import.py)] · [Guide](import_mod/volatility3_import.md)

- **features**:
>Accepts native JSON/JSONL from Windows pslist, psscan, pstree, cmdline, netscan, netstat, malfind and vadyarascan, plus layer-wide yarascan. Preserves exact exports, image hashes, plugin/framework versions, offsets, process creation times, renderer hierarchy and unmapped fields. Reuses process and network-socket objects and includes a volatility3-result template. Suspicious memory and YARA matches remain unreviewed. No image access, Volatility execution, network calls or new dependencies. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/volatility3_import.md).

- **input**:
>Base64-encoded native JSON/JSONL in data, with plugin and optional image/version context in config or metadata.

- **output**:
>Source export, optional memory-image file, volatility3-result, process and network-socket objects.

- **references**:
> - https://github.com/volatilityfoundation/volatility3
> - https://volatility3.readthedocs.io/

- **requirements**:
>PyMISP

-----

#### [Portable Web Archive Evidence Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/web_archive_import.py)

**Topics** [Digital forensics](mkdocs/topics.md#digital-forensics), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `web_archive_import`

Import local HAR, WARC and WACZ captures with HTTP metadata and WACZ digest verification.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/web_archive_import.py)] · [Guide](import_mod/web_archive_import.md)

- **features**:
>Reads HAR 1.1/1.2, WARC 1.0/1.1, gzip-compressed WARC and WACZ. Links HTTP(S) capture records and selected response metadata to page-capture objects and the SHA-256 of the original upload. Verifies declared WACZ manifest and resource digests. Original archive attachment is optional. All processing is offline.

- **input**:
>Base64-encoded HAR, WARC, WARC.GZ or WACZ file.

- **output**:
>A source file, HAR entries or WARC record metadata, and linked page-capture objects.

- **references**:
> - https://w3c.github.io/web-performance/specs/HAR/Overview.html
> - https://specs.webrecorder.net/wacz/1.2.0/
> - https://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/
> - https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/web_archive_import.md

- **requirements**:
>PyMISP

-----

#### [Zeek Observations Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/zeek_import.py)

**Topics** [Network traffic](mkdocs/topics.md#network-traffic) · **Module** `zeek_import`

Import selected Zeek records with timestamps, connection/Community IDs and capture provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/zeek_import.py)] · [Guide](import_mod/zeek_import.md)

- **features**:
>Accepts native JSON/JSONL and typed Zeek ASCII logs, including escaped/unset fields. Preserves raw records, stream/sensor context, exact timestamps, UIDs, Community IDs, notices/signatures and capture references. Reuses network-connection and pcap-metadata with a bundled network-observation template. UID selection omits the full source attachment when records are excluded. All observations remain unreviewed and non-IDS. No Zeek execution, capture access or network calls. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/zeek_import.md).

- **input**:
>Base64-encoded UTF-8 Zeek JSON/JSONL or ASCII log; JSON requires explicit stream context.

- **output**:
>Source file, network-observation, network-connection and optional pcap-metadata objects.

- **references**:
>https://docs.zeek.org/en/stable/logs/index.html

- **requirements**:
>PyMISP

-----

## Action Modules

#### [AbuseIPDB IP Report](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/abuseipdb_report.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `abuseipdb_report`

Submit one public IP abuse report with selected categories.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/abuseipdb_report.py)] · [Guide](action_mod/abuseipdb_report.md)

- **config**:
>{'params': {'ip': {'type': 'string', 'description': 'Public IPv4 or IPv6 address'}, 'categories': {'type': 'string', 'description': 'Comma-separated AbuseIPDB category IDs'}, 'comment': {'type': 'string', 'description': 'Optional explicitly reviewed public comment'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://docs.abuseipdb.com/#report-endpoint

- **requirements**:
> - requests
> - pymisp
> - AbuseIPDB API credentials on the module server

-----

#### [AWS Lambda Reporting Job](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/aws_lambda_report.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `aws_lambda_report`

Queue a preconfigured AWS Lambda event reporting function.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/aws_lambda_report.py)] · [Guide](action_mod/aws_lambda_report.md)

- **config**:
>{'params': {'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html

- **requirements**:
> - pymisp
> - boto3 on the module server
> - An AWS role with lambda:InvokeFunction for the reporting function

-----

#### [Binalyze AIR Endpoint Response](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/binalyze_air_response.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `binalyze_air_response`

Request containment or approved event-log collection for a single Binalyze AIR asset.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/binalyze_air_response.py)] · [Guide](action_mod/binalyze_air_response.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'isolate, release or collect_event_logs'}, 'asset_id': {'type': 'string', 'description': 'Exact AIR asset ID'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
> - https://docs.binalyze.com/
> - https://kb.binalyze.ai/air/features/api/assertions-field-required-for-filter-based-api-endpoints.html

- **requirements**:
> - requests
> - pymisp
> - Binalyze AIR API credentials on the module server

-----

#### [Cisco Secure Endpoint Response](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cisco_secure_endpoint_response.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `cisco_secure_endpoint_response`

Manage connector isolation, configured group assignment and simple custom detections.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cisco_secure_endpoint_response.py)] · [Guide](action_mod/cisco_secure_endpoint_response.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'isolate, release, status, move_group, block_hash or unblock_hash'}, 'target': {'type': 'string', 'description': 'Connector GUID or SHA-256 for a hash operation'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
> - https://developer.cisco.com/docs/secure-endpoint/
> - https://github.com/CiscoSecurity/amp-01-isolation

- **requirements**:
> - requests
> - pymisp
> - Cisco Secure Endpoint API credentials on the module server

-----

#### [Cisco Umbrella Destination Enforcement](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cisco_umbrella_enforcement.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Domains and WHOIS](mkdocs/topics.md#domains-and-whois), [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `cisco_umbrella_enforcement`

Add a hostname to a Cisco Umbrella block list or remove a MISP-managed entry.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cisco_umbrella_enforcement.py)] · [Guide](action_mod/cisco_umbrella_enforcement.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'block or unblock'}, 'value': {'type': 'string', 'description': 'Domain, hostname or HTTP(S) URL'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
> - https://developer.cisco.com/docs/cloud-security/umbrella-api-authentication/
> - https://github.com/fortinet-fortisoar/connector-cisco-umbrella-enforcement

- **requirements**:
> - requests
> - pymisp
> - Cisco Umbrella API credentials on the module server

-----

#### [Cortex XDR IOC Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xdr_ioc_publish.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Endpoint security](mkdocs/topics.md#endpoint-security), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `cortex_xdr_ioc_publish`

Upload missing Cortex XDR IOC rules from IDS-marked MISP event and object attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xdr_ioc_publish.py)] · [Guide](action_mod/cortex_xdr_ioc_publish.md)

- **features**:
>Publishes MD5/SHA-256, domain and IP indicators through indicators/insert_jsons with validation. Skips observed existing rules, supports Standard/Advanced API keys and defaults to a credential-free dry run. Explicit expiry and per-indicator outcomes are reported. See https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/cortex_xdr_ioc_publish.md.

- **config**:
>{'params': {'source': {'type': 'string', 'description': 'Stable publisher label included in the IOC comment', 'value': 'misp-modules'}, 'severity': {'type': 'string', 'description': 'INFO, LOW, MEDIUM, HIGH or CRITICAL', 'value': 'MEDIUM'}, 'reputation': {'type': 'string', 'description': 'SUSPICIOUS or BAD', 'value': 'SUSPICIOUS'}, 'expiration_days': {'type': 'string', 'description': 'Explicit IOC lifetime: 7, 30, 90 or 180 days', 'value': '30'}, 'dry_run': {'type': 'string', 'description': 'true previews payloads without any network requests; false publishes', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>Selected MISP events in workflow data; only non-deleted IDS-marked supported attributes are eligible.

- **output**:
>Publication summary and per-indicator outcomes; an error signals incomplete or uncertain publication.

- **references**:
> - https://cortex-docs.paloaltonetworks.com/xdr-api/make-your-first-api-call
> - https://cortex-docs.paloaltonetworks.com/xdr-api/cortex-platform/iocs
> - https://cortex-docs.paloaltonetworks.com/xdr-api/cortex-platform/indicator-rules

- **requirements**:
>Cortex XDR Pro and API credentials with IOC lookup and upload permissions on the module server.

-----

#### [Cortex XSOAR Incident Create](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xsoar_incident_create.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Automation and workflows](mkdocs/topics.md#automation-and-workflows), [Case management](mkdocs/topics.md#case-management) · **Module** `cortex_xsoar_incident_create`

Create a Cortex XSOAR 8 incident with a MISP event reference and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xsoar_incident_create.py)] · [Guide](action_mod/cortex_xsoar_incident_create.md)

- **features**:
>Creates a new incident through /xsoar/public/v1/incident, with dry run enabled by default. Distinguishes HTTP 201 creation from HTTP 200 processing without creation. Supports Standard/Advanced keys and an explicit investigation opt-in. Sends source UUID/counts rather than event contents. See https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/cortex_xsoar_incident_create.md.

- **config**:
>{'params': {'incident_type': {'type': 'string', 'description': 'Existing XSOAR incident type', 'value': 'Unclassified'}, 'name_prefix': {'type': 'string', 'description': '1–64 ASCII letters, digits, spaces, ._-', 'value': 'MISP event'}, 'severity': {'type': 'string', 'description': 'Numeric XSOAR severity from 0 to 4', 'value': '2'}, 'create_investigation': {'type': 'string', 'description': "true starts the incident type's investigation/playbook", 'value': 'false'}, 'dry_run': {'type': 'string', 'description': 'true previews; false requests a new incident', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>Exactly one selected, non-deleted MISP event with a valid UUID in workflow data.

- **output**:
>Preview or created/not-created/uncertain incident outcome, source UUID and selected-data counts.

- **references**:
> - https://cortex-docs.paloaltonetworks.com/cortex-xsoar-8-saas/troubleshoot-and-reference/reference/cortex-xsoar-api
> - https://cortex-docs.paloaltonetworks.com/xsoar-8-api/make-your-first-api-call
> - https://cortex-docs.paloaltonetworks.com/xsoar-8-api/cortex-xsoar-8.x-apis/incidents

- **requirements**:
>Cortex XSOAR 8 API credentials with incident creation permissions.

-----

#### [CrowdStrike IOC Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/crowdstrike_ioc_publish.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `crowdstrike_ioc_publish`

<img src=logos/crowdstrike.png height=60>

Create and renew module-owned Falcon custom IOCs from MISP event and object attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/crowdstrike_ioc_publish.py)] · [Guide](action_mod/crowdstrike_ioc_publish.md)

- **features**:
>Publishes to_ids MD5, SHA-256, domain and IP attributes, including attributes in objects. Requires explicit host-group or global scope. Existing IOCs are updated only when both their source and module ownership tag match; foreign IOCs are left unchanged. Credentials come from server-side CROWDSTRIKE_CLIENT_ID and CROWDSTRIKE_CLIENT_SECRET environment variables. Supports expiration, dry runs and per-indicator outcomes. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/crowdstrike_ioc_publish.md).

- **config**:
>{'params': {'region': {'type': 'string', 'description': 'Falcon region: us1, us2 or eu1', 'value': 'us1'}, 'source': {'type': 'string', 'description': 'Stable ownership namespace, unique to this MISP publisher', 'value': 'misp-modules'}, 'action': {'type': 'string', 'description': 'detect or prevent (prevent is restricted to file hashes)', 'value': 'detect'}, 'severity': {'type': 'string', 'description': 'INFORMATIONAL, LOW, MEDIUM, HIGH or CRITICAL', 'value': 'MEDIUM'}, 'platforms': {'type': 'string', 'description': 'Comma-separated windows, mac and/or linux', 'value': 'windows,mac,linux'}, 'host_groups': {'type': 'string', 'description': 'Comma-separated Falcon host-group IDs (32 hexadecimal characters)'}, 'apply_globally': {'type': 'string', 'description': 'true applies across the tenant; otherwise host_groups is required', 'value': 'false'}, 'expiration_days': {'type': 'string', 'description': 'Days from this publication until expiration (1-365)', 'value': '30'}, 'dry_run': {'type': 'string', 'description': 'true returns planned payloads without authenticating or publishing', 'value': 'false'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>MISP events in standard, bare or legacy format, supplied in workflow data.

- **output**:
>Publishing summary and per-indicator outcomes; an error signals incomplete publication.

- **references**:
>https://www.falconpy.io/Service-Collections/IOC.html

- **requirements**:
> - crowdstrike-falconpy
> - Falcon IOC Management Read/Write API scopes

-----

#### [DNS RPZ Update](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/dns_rpz_update.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [DNS and passive DNS](mkdocs/topics.md#dns-and-passive-dns), [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `dns_rpz_update`

Add or remove one NXDOMAIN policy in an administrator-configured DNS Response Policy Zone.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/dns_rpz_update.py)] · [Guide](action_mod/dns_rpz_update.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'block or unblock'}, 'value': {'type': 'string', 'description': 'Exact domain or fully qualified hostname'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://www.rfc-editor.org/rfc/rfc2136

- **requirements**:
> - dnspython
> - pymisp
> - A TSIG key for the configured response policy zone

-----

#### [Doppel Alert and Takedown](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/doppel_alert_takedown.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Takedowns](mkdocs/topics.md#takedowns) · **Module** `doppel_alert_takedown`

Create Doppel alerts or explicitly request takedown for an existing alert.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/doppel_alert_takedown.py)] · [Guide](action_mod/doppel_alert_takedown.md)

- **features**:
>Actions use the Doppel V1 API. Existing actioned or resolved alerts are not actioned again.

- **config**:
>{'params': {'action': {'type': 'string', 'value': 'create_alert', 'description': 'create_alert or request_takedown'}, 'entity': {'type': 'string', 'description': 'HTTP(S) URL; exactly one of entity or alert_id for takedown'}, 'alert_id': {'type': 'string', 'description': 'Existing Doppel alert ID, such as ACM-1234'}, 'comment': {'type': 'large_string', 'description': 'Optional rationale, sent with a takedown request'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': False}

- **data-source**:
>external

- **input**:
>Explicit entity URL or alert ID and action parameters.

- **output**:
>Alert ID, workflow state, link and whether a request was performed.

- **references**:
>https://doppel.readme.io/docs/request-takedown

- **requirements**:
> - requests
> - DOPPEL_API_KEY in the module server environment

-----

#### [EclecticIQ Indicator Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/eclecticiq_indicator_publish.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `eclecticiq_indicator_publish`

Publish marked indicators from one MISP event to EclecticIQ Intelligence Center.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/eclecticiq_indicator_publish.py)] · [Guide](action_mod/eclecticiq_indicator_publish.md)

- **features**:
>Previews by default. Uses one EclecticIQ v2 entity upsert and stable external IDs for selected indicators. Carries forward source observation dates and TLP in the publication context.

- **config**:
>{'params': {'source_id': {'type': 'string', 'description': 'EclecticIQ group source UUID'}, 'dry_run': {'type': 'string', 'description': 'true previews; false publishes indicators', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>A MISP event with eligible IDS-marked attributes and a target group source UUID.

- **output**:
>A preview or confirmed entity IDs and linked annotations in workflow data.

- **references**:
>https://developers.eclecticiq.com/reference/put_entities

- **requirements**:
> - pymisp
> - requests
> - EclecticIQ API token and group source UUID

-----

#### [Elastic Security Alert Status](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/elastic_security_alert_status.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `elastic_security_alert_status`

Set an explicit set of Elastic Security detection alerts to a workflow status.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/elastic_security_alert_status.py)] · [Guide](action_mod/elastic_security_alert_status.md)

- **config**:
>{'params': {'alert_ids': {'type': 'string', 'description': 'Comma-separated Elastic alert IDs'}, 'status': {'type': 'string', 'description': 'open, acknowledged, in-progress or closed'}, 'reason': {'type': 'string', 'description': 'Optional Elastic reason for closing the alerts'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://www.elastic.co/docs/api/doc/kibana/operation/operation-setalertsstatus

- **requirements**:
> - requests
> - pymisp
> - Elastic Security API credentials on the module server

-----

#### [Export to Sentinel or Defender](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/export_sentinel.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `export_sentinel`

Export indicators to Microsoft Sentinel or Microsoft Defender. Requires an existing installation of MISP2Sentinel or MISP2Defender.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/export_sentinel.py)] · [Guide](action_mod/export_sentinel.md)

- **features**:
>The module server must set EXPORT_SENTINEL_VENV and EXPORT_SENTINEL_SCRIPT. Workflow paths are not accepted.

- **config**:
>{'params': {}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [Gatewatcher CTI Exposure Summary](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/gatewatcher_cti_exposure.py)

**Topics** [Data breaches and exposure](mkdocs/topics.md#data-breaches-and-exposure) · **Module** `gatewatcher_cti_exposure`

Summarize Gatewatcher CTI Identity exposure for one configured organization domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/gatewatcher_cti_exposure.py)] · [Guide](action_mod/gatewatcher_cti_exposure.md)

- **config**:
>{'params': {'domain': {'type': 'string', 'description': 'Configured organization domain'}, 'minutes': {'type': 'string', 'description': 'Lookback in minutes, defaults to 60 and accepts up to 10080'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/Gatewatcher_CTI

- **requirements**:
> - requests
> - pymisp
> - Gatewatcher CTI API credentials on the module server

-----

#### [HarfangLab Endpoint Containment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/harfanglab_containment.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `harfanglab_containment`

Request isolation or release and read the reported isolation state for one HarfangLab agent.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/harfanglab_containment.py)] · [Guide](action_mod/harfanglab_containment.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'isolate, release or status'}, 'agent_id': {'type': 'string', 'description': 'Exact HarfangLab agent ID'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/HarfangLab

- **requirements**:
> - requests
> - pymisp
> - HarfangLab API credentials on the module server

-----

#### [IRC](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/irc.py)

**Topics** [Messaging and notifications](mkdocs/topics.md#messaging-and-notifications) · **Module** `irc`

Send a message to an IRC channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/irc.py)] · [Guide](action_mod/irc.md)

- **features**:
>Renders Jinja2 templates using matchingData when present, otherwise data, with a JSON fallback. Supports verified TLS, server passwords and channel keys. Splits multiline and long UTF-8 messages into IRC PRIVMSG lines. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/irc.md).

- **config**:
>{'params': {'irc_server': {'type': 'string', 'description': 'IRC server hostname', 'value': 'irc.example.org'}, 'irc_port': {'type': 'string', 'description': 'IRC server port', 'value': '6697'}, 'use_tls': {'type': 'string', 'description': 'true for verified TLS, false for a plaintext connection', 'value': 'true'}, 'nickname': {'type': 'string', 'description': 'Nickname for this connection', 'value': 'misp'}, 'channel': {'type': 'string', 'description': 'IRC channel to join', 'value': '#misp'}, 'server_password': {'type': 'string', 'description': 'Optional server PASS password', 'value': ''}, 'channel_key': {'type': 'string', 'description': 'Optional channel JOIN key', 'value': ''}, 'message_template': {'type': 'large_string', 'description': 'Jinja2 message template; leave empty to send the workflow data as JSON', 'value': 'MISP event: {{ Event.info }}', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

- **input**:
>Workflow data or matchingData, and an optional Jinja2 message template.

- **output**:
>Boolean success after server processing; IRC provides no recipient delivery receipt.

- **references**:
>https://modern.ircdocs.horse/

-----

#### [Jamf Protect Prevent List](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/jamf_protect_prevent_list.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `jamf_protect_prevent_list`

Create or remove a MISP-managed single-hash prevent list in Jamf Protect.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/jamf_protect_prevent_list.py)] · [Guide](action_mod/jamf_protect_prevent_list.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'block_hash or unblock_hash'}, 'sha256': {'type': 'string', 'description': 'Exact SHA-256 digest'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
> - https://docs.jamf.com/jamf-protect/documentation/Jamf_Protect_API.html
> - https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/JAMFProtect

- **requirements**:
> - requests
> - pymisp
> - Jamf Protect API credentials on the module server

-----

#### [Matrix](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/matrix.py)

**Topics** [Messaging and notifications](mkdocs/topics.md#messaging-and-notifications) · **Module** `matrix`

Send a message to an unencrypted Matrix room.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/matrix.py)] · [Guide](action_mod/matrix.md)

- **features**:
>Renders Jinja2 templates using matchingData when present, otherwise data, with a JSON fallback. Sends plain-text m.room.message events using a bot access token. The bot must already be a room member with permission to send messages. End-to-end encrypted rooms and HTML/Markdown formatting are unsupported. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/matrix.md).

- **config**:
>{'params': {'matrix_homeserver': {'type': 'string', 'description': 'The Matrix homeserver base URL, including scheme and optional path prefix', 'value': 'https://matrix.example.org'}, 'bot_access_token': {'type': 'string', 'description': 'Access token for a Matrix bot that has joined the room'}, 'room_id': {'type': 'string', 'description': 'The unencrypted room ID (starting with !), not a room alias'}, 'message_template': {'type': 'large_string', 'description': 'Jinja2 template for the plain-text message; leave empty to send the workflow data as JSON', 'value': 'MISP event: {{ Event.info }}', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

- **input**:
>Workflow data or matchingData, and an optional Jinja2 message template.

- **output**:
>Boolean success; errors indicate an unsuccessful or unacknowledged send.

- **references**:
>https://spec.matrix.org/latest/client-server-api/#put_matrixclientv3roomsroomidsendeventtypetxnid

- **requirements**:
>requests

-----

#### [Mattermost](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/mattermost.py)

**Topics** [Messaging and notifications](mkdocs/topics.md#messaging-and-notifications) · **Module** `mattermost`

Simplistic module to send message to a Mattermost channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/mattermost.py)]

- **features**:
>

- **config**:
>{'params': {'mattermost_hostname': {'type': 'string', 'description': 'The Mattermost domain or URL', 'value': 'example.mattermost.com'}, 'bot_access_token': {'type': 'string', 'description': 'Access token generated when you created the bot account'}, 'channel_id': {'type': 'string', 'description': 'The channel you added the bot to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [MineMeld LocalDB Indicator Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/minemeld_indicator_publish.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `minemeld_indicator_publish`

Publish one IP, domain or URL indicator to an existing self-hosted MineMeld LocalDB node.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/minemeld_indicator_publish.py)] · [Guide](action_mod/minemeld_indicator_publish.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'ip, domain or url as the indicator type'}, 'value': {'type': 'string', 'description': 'One IP address, domain or HTTP(S) URL'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://github.com/PaloAltoNetworks/minemeld-core/blob/master/minemeld/flask/configdataapi.py

- **requirements**:
> - requests
> - pymisp
> - MineMeld API credentials on the module server

-----

#### [n8n Webhook](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/n8n_webhook.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `n8n_webhook`

Send selected MISP event attributes to an authenticated n8n Webhook trigger.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/n8n_webhook.py)] · [Guide](action_mod/n8n_webhook.md)

- **features**:
>Delivers one selected MISP event as bounded JSON to a server-configured webhook. Includes a credential-free dry run, optional IDS-only selection, source UUIDs and a deterministic payload digest. Excludes deleted data and binary attachments. HTTP delivery does not confirm downstream workflow execution. See https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/n8n_webhook.md.

- **config**:
>{'params': {'dry_run': {'type': 'string', 'description': 'true previews; false delivers once to n8n', 'value': 'true'}, 'to_ids_only': {'type': 'string', 'description': 'Only include IDS attributes when true', 'value': 'false'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One selected MISP event with event, object and attribute UUIDs in workflow data.

- **output**:
>Preview payload or HTTP delivery status, payload SHA-256 and selected/skipped counts.

- **references**:
> - https://docs.n8n.io/connect/n8n-api
> - https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook/

- **requirements**:
>Published n8n workflow with a POST Webhook trigger using Header authentication.

-----

#### [Netcraft Takedown Request](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/netcraft_takedown.py)

**Topics** [Email and phishing](mkdocs/topics.md#email-and-phishing), [Takedowns](mkdocs/topics.md#takedowns), [URLs and web archives](mkdocs/topics.md#urls-and-web-archives) · **Module** `netcraft_takedown`

Submit a reviewed phishing URL to a contracted Netcraft takedown endpoint.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/netcraft_takedown.py)] · [Guide](action_mod/netcraft_takedown.md)

- **config**:
>{'params': {'value': {'type': 'string', 'description': 'Exact public HTTP(S) URL or hostname'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/Netcraft

- **requirements**:
> - requests
> - pymisp
> - Netcraft API credentials on the module server

-----

#### [Nextcloud talk](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/nextcloud_talk.py)

**Topics** [Messaging and notifications](mkdocs/topics.md#messaging-and-notifications) · **Module** `nextcloud_talk`

Simplistic module to send a message to a Nextcloud talk conversation.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/nextcloud_talk.py)]

- **features**:
>

- **config**:
>{'params': {'nextcloud_baseurl': {'type': 'string', 'description': 'The Nexctloud domain or URL', 'value': 'https://example.nextcloud.org:443'}, 'nextcloud_app_uuid_login': {'type': 'string', 'description': 'The nextcloud username'}, 'app_access_token': {'type': 'string', 'description': 'The nextcloud application token'}, 'nextcloud_conversation_token': {'type': 'string', 'description': 'The token of the conversation the message should be sent to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [OSQuery Pack Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/osquery_pack_publish.py)

**Topics** [Detection rules and queries](mkdocs/topics.md#detection-rules-and-queries), [Endpoint security](mkdocs/topics.md#endpoint-security) · **Module** `osquery_pack_publish`

<img src=logos/osquery.png height=60>

Publish a MISP query pack to a configured local osquery pack directory.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/osquery_pack_publish.py)] · [Guide](action_mod/osquery_pack_publish.md)

- **features**:
>Atomically publishes a named pack under OSQUERY_PACK_DIRECTORY. Defaults to dry run; existing packs require explicit overwrite. Reuses the export's platform selectors, IDS filtering and bounded scan paths. Publication does not execute queries or reload osquery. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/osquery_pack_publish.md).

- **config**:
>{'params': {'pack_name': {'type': 'string', 'description': 'Required: pack basename, letters/digits/_/- only'}, 'interval': {'type': 'string', 'description': 'Query interval in seconds', 'value': '3600'}, 'scan_path': {'type': 'string', 'description': 'Absolute osquery file path pattern for file scans'}, 'dry_run': {'type': 'string', 'description': 'Preview without writing files', 'value': 'true'}, 'overwrite': {'type': 'string', 'description': 'Replace the complete named pack with this snapshot', 'value': 'false'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>Selected MISP events and object attributes in workflow data.

- **output**:
>Publication status, pack content, counts, provenance and content SHA-256.

- **references**:
>https://osquery.readthedocs.io/en/stable/deployment/configuration/#query-packs

- **requirements**:
>OSQUERY_PACK_DIRECTORY on the module server; filesystem pack distribution and config reload

-----

#### [QRadar Reference Set Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/qradar_reference_set_publish.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `qradar_reference_set_publish`

Publish typed MISP indicators to an existing QRadar reference set and explicit domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/qradar_reference_set_publish.py)] · [Guide](action_mod/qradar_reference_set_publish.md)

- **features**:
>Adds or refreshes IDS-marked event and object indicators through reference_data_collections/set_entries. Requires an existing reference-set ID and explicit domain ID, validates the target entry type and checks each write acknowledgement. Supports credential-free dry runs and reports partial failures. Set expiry remains controlled by QRadar. Credentials come from the module server environment. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/qradar_reference_set_publish.md).

- **config**:
>{'params': {'reference_set_id': {'type': 'string', 'description': 'Required: existing QRadar reference-set numeric ID'}, 'domain_id': {'type': 'string', 'description': 'Required: numeric domain ID (0 is Default Domain), or SHARED'}, 'indicator_type': {'type': 'string', 'description': 'ipv4, ipv6, domain, url, md5, sha1, sha256 or sha512', 'value': 'ipv4'}, 'source': {'type': 'string', 'description': 'QRadar entry source label', 'value': 'misp-modules'}, 'dry_run': {'type': 'string', 'description': 'true previews entry payloads without network access', 'value': 'false'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>Selected MISP events and object attributes in workflow data.

- **output**:
>Counts and per-value created, updated, planned or failed outcomes with MISP provenance.

- **references**:
> - https://ibmsecuritydocs.github.io/qradar_api_20.0/20.0--reference_data_collections-set_entries-POST.html
> - https://ibmsecuritydocs.github.io/qradar_api_20.0/20.0--reference_data_collections-sets-id-GET.html

- **requirements**:
> - requests
> - QRadar API 20.0 and an authorized service token with reference-data access

-----

#### [Redmine Issue Create](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/redmine_issue_create.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows), [Case management](mkdocs/topics.md#case-management) · **Module** `redmine_issue_create`

Create a Redmine issue from the selected MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/redmine_issue_create.py)] · [Guide](action_mod/redmine_issue_create.md)

- **features**:
>Uses the server-configured REDMINE_URL and REDMINE_API_KEY. Sends the event title and UUID to the configured project and returns the issue ID. The default dry run previews the issue payload locally.

- **config**:
>{'params': {'project_id': {'type': 'string', 'description': 'Numeric Redmine project ID'}, 'tracker_id': {'type': 'string', 'description': 'Optional numeric Redmine tracker ID'}, 'dry_run': {'type': 'string', 'description': 'true previews; false creates an issue', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One MISP event with UUID and title in workflow data.

- **output**:
>Planned Redmine issue payload or an acknowledged issue ID and link.

- **references**:
>https://www.redmine.org/projects/redmine/wiki/Rest_Issues#Creating-an-issue

- **requirements**:
> - requests
> - A Redmine API key with issue creation permission in the selected project

-----

#### [Request Tracker Ticket](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/request_tracker_ticket.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows), [Case management](mkdocs/topics.md#case-management) · **Module** `request_tracker_ticket`

Find or create a Request Tracker ticket for the selected MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/request_tracker_ticket.py)] · [Guide](action_mod/request_tracker_ticket.md)

- **features**:
>Uses the administrator-set REQUEST_TRACKER_URL and REQUEST_TRACKER_TOKEN. Preview is local by default. Live runs reuse a ticket with the same event UUID in the selected queue, or create one ticket.

- **config**:
>{'params': {'queue_id': {'type': 'string', 'description': 'Numeric Request Tracker queue ID'}, 'dry_run': {'type': 'string', 'description': 'true previews; false finds or creates a ticket', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>A selected MISP event and a Request Tracker queue ID.

- **output**:
>A planned ticket payload or an annotation describing the confirmed ticket.

- **references**:
>https://docs.bestpractical.com/rt/5.0.7/RT/REST2.html#Creating-Tickets

- **requirements**:
> - requests
> - pymisp
> - Request Tracker with REST2 and an API token

-----

#### [SentinelOne IOC Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/sentinelone_ioc_publish.py)

**Topics** [Endpoint security](mkdocs/topics.md#endpoint-security), [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `sentinelone_ioc_publish`

Publish MISP event and object indicators to SentinelOne Threat Intelligence with explicit scope.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/sentinelone_ioc_publish.py)] · [Guide](action_mod/sentinelone_ioc_publish.md)

- **features**:
>Publishes IDS-marked hashes, domains, URLs and IP addresses from supplied events and objects. Requires account or site scope, uses stable external IDs, checks existing records, and supports expiry and dry runs. Existing records are not changed or deleted. Credentials and console URL come from the module server environment. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/sentinelone_ioc_publish.md).

- **config**:
>{'params': {'scope': {'type': 'string', 'description': 'Required: account or site'}, 'scope_id': {'type': 'string', 'description': 'Required: the single SentinelOne account or site ID'}, 'source': {'type': 'string', 'description': 'Stable source namespace, unique to this MISP publisher', 'value': 'misp-modules'}, 'expiration_days': {'type': 'string', 'description': '1-180 days; maximum 30 when publishing IP addresses', 'value': '14'}, 'severity': {'type': 'string', 'description': 'SentinelOne severity score, integer 0-7', 'value': '4'}, 'dry_run': {'type': 'string', 'description': 'true previews payloads without credentials or network access', 'value': 'false'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>MISP events in standard, bare or legacy format, supplied in workflow data.

- **output**:
>Per-indicator publication outcomes and counts; errors signal incomplete publication.

- **references**:
>https://github.com/Sentinel-One/ai-siem/blob/main/plugins/s1-secops-skills/skills/mgmt-console-api/references/tags/Threat_Intelligence.md

- **requirements**:
> - requests
> - SentinelOne Threat Intelligence.view and Threat Intelligence.manage permissions

-----

#### [Shuffle Workflow Execute](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/shuffle_workflow_execute.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `shuffle_workflow_execute`

Start a Shuffle workflow with selected MISP event and object attributes as its JSON execution argument.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/shuffle_workflow_execute.py)] · [Guide](action_mod/shuffle_workflow_execute.md)

- **features**:
>Submits one selected event to the documented workflow execution API. Supports a credential-free dry run by default and optional IDS-only selection. Excludes deleted data and binary attachments, validates the execution acknowledgement, and returns the execution ID without its authorization token. See https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/shuffle_workflow_execute.md.

- **config**:
>{'params': {'workflow_id': {'type': 'string', 'description': 'Required UUID of the Shuffle workflow to execute'}, 'dry_run': {'type': 'string', 'description': 'true previews; false submits a new workflow execution', 'value': 'true'}, 'to_ids_only': {'type': 'string', 'description': 'Only include IDS attributes when true', 'value': 'false'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One explicitly selected MISP event with event, object and attribute UUIDs in workflow data.

- **output**:
>Preview request or submitted execution ID, source UUID, payload digest and selected/skipped counts.

- **references**:
> - https://shuffler.io/docs/API
> - https://github.com/Shuffle/shuffle-docs/blob/master/docs/API.md#execute-workflow

- **requirements**:
>Shuffle API key permitted to execute the selected workflow in the configured organization.

-----

#### [Signal](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/signal.py)

**Topics** [Messaging and notifications](mkdocs/topics.md#messaging-and-notifications) · **Module** `signal`

Send a message to Signal recipients or a group through signal-cli-rest-api.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/signal.py)] · [Guide](action_mod/signal.md)

- **features**:
>Renders Jinja2 templates using matchingData when present, otherwise data, with a JSON fallback. Sends plain-text messages through POST /v2/send. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/signal.md).

- **config**:
>{'params': {'signal_api_url': {'type': 'string', 'description': 'Base URL of your signal-cli-rest-api service, including any proxy path prefix', 'value': 'http://localhost:8080'}, 'sender_number': {'type': 'string', 'description': 'Registered or linked Signal account number in international format, e.g. +33123456789'}, 'recipients': {'type': 'string', 'description': 'Comma-separated international phone numbers or signal-cli-rest-api group IDs (group.…)'}, 'message_template': {'type': 'large_string', 'description': 'Jinja2 message template; leave empty to send the workflow data as JSON', 'value': 'MISP event: {{ Event.info }}', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

- **input**:
>Workflow data or matchingData, and an optional Jinja2 message template.

- **output**:
>Boolean success; errors indicate an unsuccessful or unacknowledged send.

- **references**:
>https://github.com/bbernhard/signal-cli-rest-api

- **requirements**:
> - requests
> - A configured signal-cli-rest-api service with a registered or linked account

-----

#### [Slack](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/slack.py)

**Topics** [Messaging and notifications](mkdocs/topics.md#messaging-and-notifications) · **Module** `slack`

Simplistic module to send messages to a Slack channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/slack.py)]

- **features**:
>

- **config**:
>{'params': {'slack_bot_token': {'type': 'string', 'description': 'The Slack bot token generated when you created the bot account'}, 'channel_id': {'type': 'string', 'description': 'The channel ID you want to post messages to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [Splunk ES Notable Status](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/splunk_es_notable_status.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Automation and workflows](mkdocs/topics.md#automation-and-workflows) · **Module** `splunk_es_notable_status`

Set the Incident Review status of explicitly identified Splunk ES notable events.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/splunk_es_notable_status.py)] · [Guide](action_mod/splunk_es_notable_status.md)

- **features**:
>Preview by default. Change the status of explicitly supplied notable IDs and optionally set their owner. Add a MISP event UUID to the Splunk audit comment and report independent per-notable results.

- **config**:
>{'params': {'rule_uids': {'type': 'string', 'description': 'One or more exact Splunk ES ruleUIDs separated by commas'}, 'status_id': {'type': 'string', 'description': 'Numeric ID from the Splunk ES reviewstatuses.conf'}, 'new_owner': {'type': 'string', 'description': 'Optional Splunk username for explicit reassignment'}, 'dry_run': {'type': 'string', 'description': 'true previews; false updates selected notables', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>A selected MISP event, Splunk notable ruleUIDs and the desired status ID.

- **output**:
>A local preview, or per-notable confirmation and annotation objects in workflow data.

- **references**:
>https://help.splunk.com/en/splunk-enterprise-security-7/api-reference/7.3/notable-event-endpoints/notable-event-api-reference

- **requirements**:
> - requests
> - pymisp
> - Splunk Enterprise Security with edit_notable_events access

-----

#### [Telegram Notification](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/telegram.py)

**Topics** [Messaging and notifications](mkdocs/topics.md#messaging-and-notifications) · **Module** `telegram`

Send a plain-text event notification to a configured Telegram chat.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/telegram.py)] · [Guide](action_mod/telegram.md)

- **features**:
>Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID on the module server. The action renders an optional Jinja2 message from selected event metadata, posts it once and checks the Telegram message acknowledgement.

- **config**:
>{'params': {'message_template': {'type': 'large_string', 'description': 'Plain-text Jinja2 message using the event info, UUID, date and ID', 'value': 'MISP event: {{ Event.info }}\nEvent UUID: {{ Event.uuid }}', 'jinja_supported': True}}, 'blocking': False, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One MISP event in workflow data.

- **output**:
>Boolean success from the Telegram send acknowledgement.

- **references**:
>https://core.telegram.org/bots/api#sendmessage

- **requirements**:
> - requests
> - A Telegram bot with permission to post in the configured chat

-----

#### [Test action](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/testaction.py)

**Topics** [Examples and testing](mkdocs/topics.md#examples-and-testing) · **Module** `testaction`

This module is merely a test, always returning true. Triggers on event publishing.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/testaction.py)]

- **features**:
>

- **config**:
>{'params': {'foo': {'type': 'string', 'description': 'blablabla', 'value': 'xyz'}, 'Data extraction path': {'type': 'hash_path', 'description': 'Only post content extracted from this path', 'value': 'Attribute.{n}.AttributeTag.{n}.Tag.name'}}, 'blocking': False, 'support_filters': False, 'expect_misp_core_format': False}

-----

#### [Tines Case Create](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/tines_case_create.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows), [Case management](mkdocs/topics.md#case-management) · **Module** `tines_case_create`

Create a Tines Cases v2 case with a MISP event reference and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/tines_case_create.py)] · [Guide](action_mod/tines_case_create.md)

- **features**:
>Creates one OPEN case with POST /api/v2/cases. Sends the selected event UUID, active attribute/object counts and an optional MISP link, without copying observable values or attachments. Supports a credential-free dry run (default), explicit team/priority and server-side connection settings. Each live invocation creates a new case; no automatic retries or duplicate suppression. See https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/tines_case_create.md.

- **config**:
>{'params': {'team_id': {'type': 'string', 'description': 'Required positive numeric Tines team ID'}, 'name_prefix': {'type': 'string', 'description': 'Case name prefix (1–64 ASCII letters, digits, spaces, ._-)', 'value': 'MISP event'}, 'priority': {'type': 'string', 'description': 'info, low, medium, high or critical', 'value': 'medium'}, 'dry_run': {'type': 'string', 'description': 'true previews without network access; false creates a new case', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>Exactly one selected MISP event in workflow data, with a valid event UUID.

- **output**:
>Planned case payload or acknowledged case ID, team, priority and event reference.

- **references**:
> - https://www.tines.com/stories/docs/api/authentication/
> - https://www.tines.com/stories/docs/api/cases/create/

- **requirements**:
>Tines API key permitted to create cases in the configured team.

-----

#### [Torq Case Create](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/torq_case_create.py)

**Topics** [Automation and workflows](mkdocs/topics.md#automation-and-workflows), [Case management](mkdocs/topics.md#case-management) · **Module** `torq_case_create`

Create a Torq case with a MISP event reference, provenance tags and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/torq_case_create.py)] · [Guide](action_mod/torq_case_create.md)

- **features**:
>Creates one new case using POST /public/v1alpha/cases. Includes a credential-free dry run by default, explicit reporter/severity and server-side credentials. Sends source UUID and counts rather than event contents. Repeated live invocations create new cases; no automatic retries. See https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/torq_case_create.md.

- **config**:
>{'params': {'reporter_email': {'type': 'string', 'description': 'Required email of the Torq case reporter'}, 'title_prefix': {'type': 'string', 'description': '1–64 ASCII letters, digits, spaces, ._-', 'value': 'MISP event'}, 'severity': {'type': 'string', 'description': 'informational, low, medium, high or critical', 'value': 'medium'}, 'dry_run': {'type': 'string', 'description': 'true previews; false creates a new case', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>Exactly one explicitly selected MISP event in workflow data, with a valid event UUID.

- **output**:
>Planned case payload or confirmed Torq case ID, state, severity and source event UUID.

- **references**:
> - https://developers.torq.io/apidocs/overview
> - https://developers.torq.io/apidocs/authentication
> - https://developers.torq.io/apidocs/create-a-case

- **requirements**:
>Torq API credentials permitted to create cases and a valid case reporter email.

-----

#### [Watcher Domain Response](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/watcher_domain.py)

**Topics** [Domains and WHOIS](mkdocs/topics.md#domains-and-whois) · **Module** `watcher_domain`

Manage event-owned entries in Watcher Legitimate Domains and Website Monitoring.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/watcher_domain.py)] · [Guide](action_mod/watcher_domain.md)

- **config**:
>{'params': {'domain': {'type': 'string', 'description': 'Exact domain name'}, 'operation': {'type': 'string', 'description': 'upsert, remove or transfer'}, 'collection': {'type': 'string', 'description': 'legitimate or monitoring'}, 'repurchased': {'type': 'string', 'description': 'true or false for the legitimate collection'}, 'legitimacy': {'type': 'string', 'description': '2 through 6 for the monitoring collection'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://github.com/TheHive-Project/Cortex-Analyzers/tree/master/responders/Watcher

- **requirements**:
> - requests
> - pymisp
> - Watcher API credentials on the module server

-----

#### [Wazuh CDB Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/wazuh_cdb_publish.py)

**Topics** [Indicator sharing](mkdocs/topics.md#indicator-sharing) · **Module** `wazuh_cdb_publish`

Upload MISP event and object indicators to an explicitly named Wazuh CDB source list.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/wazuh_cdb_publish.py)] · [Guide](action_mod/wazuh_cdb_publish.md)

- **features**:
>Uploads one typed, deduplicated list of to_ids indicators using PUT /lists/files/{filename}. Credentials come from the module server environment. Supports a credential-free dry run and explicit overwrite; overwrite replaces the entire list with the supplied snapshot. Checks the Wazuh acknowledgement, refuses empty lists and optionally requests an analysisd reload on the manager or cluster without a full manager restart. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/wazuh_cdb_publish.md).

- **config**:
>{'params': {'filename': {'type': 'string', 'description': 'Required: dedicated list basename, e.g. misp-ipv4'}, 'indicator_type': {'type': 'string', 'description': 'ipv4, ipv6, domain, md5, sha1, sha256 or sha512', 'value': 'ipv4'}, 'overwrite': {'type': 'string', 'description': 'true replaces the complete existing file with this snapshot', 'value': 'false'}, 'dry_run': {'type': 'string', 'description': 'true previews the upload without network access', 'value': 'false'}, 'reload': {'type': 'string', 'description': 'none (upload only), manager (local node) or cluster (all nodes): reload analysisd after upload', 'value': 'none'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>Selected MISP events and object attributes in workflow data.

- **output**:
>Upload and reload status, selected filename, indicator counts, content SHA-256 and activation notice.

- **references**:
> - https://documentation.wazuh.com/current/user-manual/api/reference.html#tag/Lists
> - https://documentation.wazuh.com/current/user-manual/api/reference.html#tag/Manager
> - https://documentation.wazuh.com/current/user-manual/api/reference.html#tag/Cluster
> - https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html

- **requirements**:
> - requests
> - Wazuh server API credentials with lists:update and lists:delete permissions
> - Optional reload: manager:read/manager:restart or cluster:read/cluster:restart permissions

-----

#### [ZeroFox Alert Response](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/zerofox_alert_action.py)

**Topics** [Alerts and incidents](mkdocs/topics.md#alerts-and-incidents), [Takedowns](mkdocs/topics.md#takedowns) · **Module** `zerofox_alert_action`

Close a ZeroFox alert or request a takedown for an existing alert.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/zerofox_alert_action.py)] · [Guide](action_mod/zerofox_alert_action.md)

- **config**:
>{'params': {'alert_id': {'type': 'string', 'description': 'Positive ZeroFox alert ID'}, 'operation': {'type': 'string', 'description': 'close or request_takedown'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
>https://api.zerofox.com/1.0/docs/

- **requirements**:
> - requests
> - pymisp
> - ZeroFox API credentials on the module server

-----

#### [Zscaler ZIA Block List Update](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/zscaler_zia_block.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Firewalls and access control](mkdocs/topics.md#firewalls-and-access-control) · **Module** `zscaler_zia_block`

Stage one incremental ZIA ATP denylist or custom block-category change using OneAPI.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/zscaler_zia_block.py)] · [Guide](action_mod/zscaler_zia_block.md)

- **config**:
>{'params': {'operation': {'type': 'string', 'description': 'block, unblock, add_to_category or remove_from_category'}, 'value': {'type': 'string', 'description': 'Domain, hostname or HTTP(S) URL'}, 'include_subdomains': {'type': 'string', 'description': 'Include subdomains of an exact registered domain', 'value': 'false'}, 'dry_run': {'type': 'string', 'description': 'true previews locally, false calls the API', 'value': 'true'}}, 'blocking': True, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One active MISP event and the workflow parameters for the selected operation.

- **output**:
>A local dry run or a dated MISP annotation and the vendor outcome in workflow data.

- **references**:
> - https://help.zscaler.com/oneapi
> - https://github.com/zscaler/zscaler-sdk-python/tree/master/zscaler/zia

- **requirements**:
> - requests
> - pymisp
> - Zscaler ZIA API credentials on the module server

-----

## Gathering Modules

See the [gathering guide](mkdocs/gathering-guide.md) for the feed contract and how to add a source.

#### [BeaconBeagle Gathering](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/beaconbeagle_gathering.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure), [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns) · **Module** `beaconbeagle_gathering`

Gather Cobalt Strike configurations, beacon hosts and C2 infrastructure into a MISP feed ZIP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/beaconbeagle_gathering.py)] · [Guide](gathering/beaconbeagle.md)

- **features**:
>Paginated collection with stable identities, complete source JSON and observation timestamps. See https://github.com/MISP/misp-modules/blob/main/documentation/gathering/beaconbeagle.md.

- **references**:
> - https://beaconbeagle.com/
> - https://beaconbeagle.com/api/

- **requirements**:
> - requests
> - PyMISP

- **timeout**:
>10

-----

#### [0DIN](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/odin.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns), [Vulnerabilities and advisories](mkdocs/topics.md#vulnerabilities-and-advisories) · **Module** `odin`

Gather public 0DIN GenAI vulnerability disclosures or licensed 0DIN Threat Feed reports into a MISP feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/odin.py)] · [Guide](gathering/odin.md)

- **config**:
>{'api_key': {'description': '0DIN Threat Feed API key; required only for feed=threatfeed', 'redacted': True}}

- **features**:
>Paginated collection with stable report identities, complete source JSON, detection signatures and source context. Public disclosures need no key; threatfeed requires the API key. See https://github.com/MISP/misp-modules/blob/main/documentation/gathering/odin.md.

- **references**:
> - https://0din.ai/marketing/threat_intel?utm_source=misp&utm_medium=module&utm_campaign=threatfeed&utm_content=module_info_references
> - https://0din.ai/contact?intent=intel-access&utm_source=misp&utm_medium=module&utm_campaign=threatfeed&utm_content=module_info_references_cta
> - https://0din.ai/docs/threat-feed/api
> - https://0din.ai/api-docs/v1/public.yaml

- **requirements**:
> - urllib3
> - certifi
> - PyMISP
> - 0DIN Threat Feed API key for feed=threatfeed

-----

#### [Offensive Agency](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/offensive_agency.py)

**Topics** [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `offensive_agency`

Gather daily Offensive Agency statistics and active IPs, inventory matches or the historical host export.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/offensive_agency.py)]

- **references**:
> - https://www.offensive.agency/
> - https://www.offensive.agency/about

- **requirements**:
> - requests
> - PyMISP

-----

#### [SinkDB](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/sinkdb.py)

**Topics** [Blocklists and reputation](mkdocs/topics.md#blocklists-and-reputation), [Network infrastructure](mkdocs/topics.md#network-infrastructure) · **Module** `sinkdb`

Gather the complete abuse.ch SinkDB sinkhole export into one fixed MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/sinkdb.py)]

- **config**:
>{'api_key': {'description': 'SinkDB HTTPS API key', 'redacted': True}}

- **references**:
> - https://sinkdb.abuse.ch/
> - https://sinkdb.abuse.ch/about/

- **requirements**:
>SinkDB HTTPS API key

-----

#### [WithAName](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/withaname.py)

**Topics** [Threat actors and campaigns](mkdocs/topics.md#threat-actors-and-campaigns) · **Module** `withaname`

Gather witha.name DDoSia configurations as a deterministic MISP feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/withaname.py)]

- **references**:
>https://witha.name/

- **timeout**:
>10

-----
