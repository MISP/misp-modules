
#### [Abuse IPDB](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/abuseipdb.py)

AbuseIPDB MISP expansion module
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/abuseipdb.py)]

- **features**:
>

- **config**:
> - api_key
> - max_age_in_days
> - abuse_threshold

-----

#### [ANYRUN Sandbox Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/anyrun_sandbox_submit.py)

A module designed to submit URLs or files to the ANY.RUN Sandbox for analysis and return the unique analysis link and ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/anyrun_sandbox_submit.py)]

- **features**:
>Supports submission of URLs and files via the ANY.RUN API; requires an API key for authentication; returns the task ID and permanent URL for tracking analysis progress; integrates seamlessly with MISP events by enriching attributes with submission results.

- **config**:
> - api_key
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

#### [OSINT DigitalSide](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apiosintds.py)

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

<img src=../logos/apivoid.png height=60>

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

#### [APIFreaks](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apifreaks.py)

<img src=logos/apifreaks.png height=60>

An expansion module for [APIFreaks](https://apifreaks.com/) that provides an
enriched analysis of a domain, hostname, IP address, ASN or email address,
including WHOIS, DNS, subdomains and domain-availability information.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apifreaks.py)]

- **features**:

> The module takes a domain, hostname, IP address, ASN or email attribute as
> input and queries the relevant APIFreaks WHOIS, Domain and DNS endpoints with
> it. The results of the queries are then parsed to extract as much information
> as possible and mapped into compatible MISP attributes. Each lookup family can
> be toggled on or off from the module configuration to control API credit
> usage.

- **config**:

> - apikey
> - do_whois
> - do_dns
> - do_subdomains
> - do_availability
> - do_history
> - do_reverse_dns

- **input**:

> A domain, hostname, IP address (ip-src/ip-dst), ASN (AS) or email
> (email-src/email-dst/target-email/whois-registrant-email) attribute.

- **output**:

> MISP attributes resulting from the queries on the APIFreaks API, included in
> the following list:
> - domain
> - hostname
> - ip-src
> - ip-dst
> - AS
> - whois-registrant-email
> - whois-registrant-phone
> - whois-registrant-name
> - whois-registrar
> - whois-creation-date
> - dns-soa-email
> - email-src
> - datetime
> - text

- **references**:

> - <https://apifreaks.com/>
> - <https://apifreaks.com/api>

- **requirements**:

> An access to the APIFreaks API (apikey)
---

#### [AssemblyLine Query](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/assemblyline_query.py)

<img src=../logos/assemblyline.png height=60>

A module tu query the AssemblyLine API with a submission ID to get the submission report and parse it.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/assemblyline_query.py)]

- **features**:
>The module requires the address of the AssemblyLine server you want to query as well as your credentials used for this instance. Credentials include the used-ID and an API key or the password associated to the user-ID.
>
>The submission ID extracted from the submission link is then used to query AssemblyLine and get the full submission report. This report is parsed to extract file objects and the associated IPs, domains or URLs the files are connecting to.
>
>Some more data may be parsed in the future.

- **config**:
> - apiurl
> - user_id
> - apikey
> - password
> - verifyssl

- **input**:
>Link of an AssemblyLine submission report.

- **output**:
>MISP attributes & objects parsed from the AssemblyLine submission.

- **references**:
>https://www.cyber.gc.ca/en/assemblyline

-----

#### [AssemblyLine Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/assemblyline_submit.py)

<img src=../logos/assemblyline.png height=60>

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

#### [Backscatter.io](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/backscatter_io.py)

<img src=../logos/backscatter_io.png height=60>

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

#### [BreachSpider Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/breachspider.py)

<img src=../logos/breachspider.png height=60>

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

<img src=../logos/bitcoin.png height=60>

An expansion hover module to query a special dns blacklist to check if a bitcoin address has been abused.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/btc_scam_check.py)]

- **features**:
>The module queries a dns blacklist directly with the bitcoin address and get a response if the address has been abused.

- **input**:
>btc address attribute.

- **output**:
>Text to indicate if the BTC address has been abused.

- **references**:
>https://btcblack.it/

- **requirements**:
>dnspython3: dns python library

-----

#### [BTC Steroids](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/btc_steroids.py)

<img src=../logos/bitcoin.png height=60>

An expansion hover module to get a blockchain balance from a BTC address in MISP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/btc_steroids.py)]

- **features**:
>

- **input**:
>btc address attribute.

- **output**:
>Text to describe the blockchain balance and the transactions related to the btc address in input.

-----

#### [CCCS YARA Metadata Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cccs_yara.py)

<img src=../logos/yara.png height=60>

Validate YARA rule metadata against the CCCS YARA specification.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cccs_yara.py)]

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

#### [CIRCL Passive DNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/circl_passivedns.py)

<img src=../logos/passivedns.png height=60>

Module to access CIRCL Passive DNS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/circl_passivedns.py)]

- **features**:
>This module takes a hostname, domain or ip-address (ip-src or ip-dst) attribute as input, and queries the CIRCL Passive DNS REST API to get the asssociated passive dns entries and return them as MISP objects.
>
>To make it work a username and a password are thus required to authenticate to the CIRCL Passive DNS API.

- **config**:
> - username
> - password

- **input**:
>Hostname, domain, or ip-address attribute.

- **ouput**:
>Passive DNS objects related to the input attribute.

- **references**:
> - https://www.circl.lu/services/passive-dns/
> - https://datatracker.ietf.org/doc/draft-dulaunoy-dnsop-passive-dns-cof/

- **requirements**:
> - pypdns: Passive DNS python library
> - A CIRCL passive DNS account with username & password

-----

#### [CIRCL Passive SSL](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/circl_passivessl.py)

<img src=../logos/passivessl.png height=60>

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

Retrieve Cisco PSIRT security advisories by CVE, Cisco advisory ID or Cisco bug ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cisco_psirt.py)]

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

Enrich a domain with Cisco Umbrella Investigate categorization and risk scores.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cisco_umbrella.py)]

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

Submit file to ClamAV
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/clamav.py)]

- **features**:
>

- **config**:
>connection

-----

#### [Cluster25 Expand](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cluster25_expand.py)

<img src=../logos/cluster25.png height=60>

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

#### [Markdown to PDF converter](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/convert_markdown_to_pdf.py)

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

Look up exact hash, domain and IP IOC rules in a Cortex XDR tenant.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cortex_xdr_ioc_lookup.py)]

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

Look up a MISP observable in Cortex XSOAR 8's indicator store with reputation and expiration metadata.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cortex_xsoar_indicator_lookup.py)]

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

<img src=../logos/cve.png height=60>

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

#### [CrowdSec CTI](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdsec.py)

<img src=../logos/crowdsec.png height=60>

Module to access CrowdSec CTI API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdsec.py)]

- **features**:
>This module enables IP lookup from CrowdSec CTI API. It provides information about the IP, such as what kind of attacks it has been participant of as seen by CrowdSec's network. It also includes enrichment by CrowdSec like background noise score, aggressivity over time etc.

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

#### [CrowdStrike Falcon](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_falcon.py)

<img src=../logos/crowdstrike.png height=60>

Query CrowdStrike Falcon Intelligence indicators on demand.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdstrike_falcon.py)]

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

#### [Cuckoo Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cuckoo_submit.py)

<img src=../logos/cuckoo.png height=60>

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

<img src=../logos/vulnerability_lookyp.png height=60>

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

<img src=../logos/cve.png height=60>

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

#### [Cytomic Orion Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cytomic_orion.py)

<img src=../logos/cytomic_orion.png height=60>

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

#### [DBL Spamhaus Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dbl_spamhaus.py)

<img src=../logos/spamhaus.jpg height=60>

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
>Information about the nature of the input.

- **references**:
>https://www.spamhaus.org/faq/section/Spamhaus%20DBL

- **requirements**:
>dnspython3: DNS python3 library

-----

#### [DNS Resolver](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dns.py)

Simple DNS expansion service to resolve IP address from MISP attributes
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dns.py)]

- **features**:
>The module takes a domain of hostname attribute as input, and tries to resolve it. If no error is encountered, the IP address that resolves the domain is returned, otherwise the origin of the error is displayed.
>
>The address of the DNS resolver to use is also configurable, but if no configuration is set, we use the Google public DNS address (8.8.8.8).
>
>Please note that composite MISP attributes containing domain or hostname are supported as well.

- **config**:
>nameserver

- **input**:
>Domain or hostname attribute.

- **output**:
>IP address resolving the input.

- **requirements**:
>dnspython3: DNS python3 library

-----

#### [DOCX Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/docx_enrich.py)

<img src=../logos/docx.png height=60>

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

<img src=../logos/domaintools.png height=60>

DomainTools MISP expansion module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/domaintools.py)]

- **features**:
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

#### [DShield SANS ISC](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dshield.py)

Look up IP reports, target counts, network ownership and threat-feed observations in DShield / SANS ISC.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dshield.py)]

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

#### [DuckDuckGo Search](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/duckduckgo_search.py)

Search DuckDuckGo for web references to an attribute without an API key.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/duckduckgo_search.py)]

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

#### [EQL Query Generator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eql.py)

<img src=../logos/eql.png height=60>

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

#### [EUPI Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eupi.py)

<img src=../logos/eupi.png height=60>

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

Extract URL components
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/extract_url_components.py)]

- **features**:
>

-----

#### [Farsight DNSDB Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/farsight_passivedns.py)

<img src=../logos/farsight.png height=60>

Module to access Farsight DNSDB Passive DNS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/farsight_passivedns.py)]

- **features**:
>This module takes a domain, hostname or IP address MISP attribute as input to query the Farsight Passive DNS API.
>  The results of rdata and rrset lookups are then returned and parsed into passive-dns objects.
>
>An API key is required to submit queries to the API.
>  It is also possible to define a custom server URL, and to set a limit of results to get.
>  This limit is set for each lookup, which means we can have an up to the limit number of passive-dns objects resulting from an rdata query about an IP address, but an up to the limit number of passive-dns objects for each lookup queries about a domain or a hostname (== twice the limit).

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

#### [File and Media Metadata](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/file_metadata.py)

Extract selected file, document and media metadata locally with ExifTool.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/file_metadata.py)]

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

#### [GCVE CPE](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/gcve_cpe.py)

Expand CPE attributes with GCVE CPE catalog metadata, package mappings and vulnerability references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/gcve_cpe.py)]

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

<img src=../logos/maxmind.png height=60>

Query a local copy of the MaxMind GeoLite2 ASN database (MMDB format)
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_asn.py)]

- **features**:
>The module takes an IP address attribute as input and queries a local copy of the MaxMind GeoLite2 ASN database to get information about the related AS number.

- **config**:
>local_geoip_db, local_geolite_db

Set `local_geoip_db` to the full path of the database on the **misp-modules server** (or inside its container). The service user must have read access to the file. Use an extracted GeoLite2 ASN `.mmdb` file. The ASN module requires the ASN database; GeoIP2 ISP and other database products are not compatible with this lookup. Download and extract the database before configuring the module; compressed archives, CSV files, and legacy `.dat` files are not supported.

Existing `local_geolite_db` configurations remain supported. A nonempty `local_geoip_db` takes precedence; if it cannot be loaded, the module returns an error without falling back to another database.

Example query configuration:

```json
{"config": {"local_geoip_db": "/var/lib/GeoIP/GeoLite2-ASN.mmdb"}}
```

- **descrption**:
>An expansion module to query a local copy of MaxMind GeoLite2 ASN database with an IP address, in order to get information about its related AS number.

- **input**:
>An IP address MISP attribute.

- **output**:
>Text containing information about the AS number of the IP address.

- **references**:
>https://www.maxmind.com/en/home

- **requirements**:
>A local copy of MaxMind GeoLite2 ASN database

-----

#### [GeoIP City Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_city.py)

<img src=../logos/maxmind.png height=60>

An expansion module to query a local copy of MaxMind GeoIP2 or GeoLite2 database with an IP address, in order to get information about the city where it is located.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_city.py)]

- **features**:
>The module takes an IP address attribute as input and queries a local copy of the MaxMind GeoIP2 or GeoLite2 database to get information about the city where this IP address is located.

- **config**:
>local_geoip_db, local_geolite_db

Set `local_geoip_db` to the full path of the database on the **misp-modules server** (or inside its container). The service user must have read access to the file. Use an extracted GeoIP2 City (paid) or GeoLite2 City `.mmdb` file. Download and extract the database before configuring the module; compressed archives, CSV files, and legacy `.dat` files are not supported.

Existing `local_geolite_db` configurations remain supported, including paths to paid databases. A nonempty `local_geoip_db` takes precedence; if it cannot be loaded, the module returns an error without falling back to another database.

Example query configuration:

```json
{"config": {"local_geoip_db": "/var/lib/GeoIP/GeoIP2-City.mmdb"}}
```

- **input**:
>An IP address MISP attribute.

- **output**:
>Text containing information about the city where the IP address is located.

- **references**:
>https://www.maxmind.com/en/home

- **requirements**:
>A local copy of MaxMind GeoIP2 or GeoLite2 database

-----

#### [GeoIP Country Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_country.py)

<img src=../logos/maxmind.png height=60>

Query a local MaxMind GeoIP2 or GeoLite2 Country database (MMDB format)
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoip_country.py)]

- **features**:
>This module takes an IP address MISP attribute as input and queries a local copy of the MaxMind GeoIP2 or GeoLite2 database to get information about the location of this IP address.
>
>Please note that composite attributes domain|ip are also supported.

- **config**:
>local_geoip_db, local_geolite_db

Set `local_geoip_db` to the full path of the database on the **misp-modules server** (or inside its container). The service user must have read access to the file. Use an extracted GeoIP2 Country (paid) or GeoLite2 Country `.mmdb` file. Download and extract the database before configuring the module; compressed archives, CSV files, and legacy `.dat` files are not supported.

Existing `local_geolite_db` configurations remain supported, including paths to paid databases. A nonempty `local_geoip_db` takes precedence; if it cannot be loaded, the module returns an error without falling back to another database.

Example query configuration:

```json
{"config": {"local_geoip_db": "/var/lib/GeoIP/GeoIP2-Country.mmdb"}}
```

- **input**:
>An IP address MISP Attribute.

- **output**:
>Text containing information about the location of the IP address.

- **references**:
>https://www.maxmind.com/en/home

- **requirements**:
>A local copy of MaxMind GeoIP2 or GeoLite2 database

-----

#### [geoPlugin Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoplugin.py)

An expansion and hover module to geolocate an IP address with geoPlugin.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/geoplugin.py)]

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

#### [Google Safe Browsing Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_safe_browsing.py)

Google safe browsing expansion module
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_safe_browsing.py)]

- **features**:
>

- **config**:
>api_key

-----

#### [Google Threat Intelligence Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/google_threat_intelligence.py)

<img src=../logos/google_threat_intelligence.png height=60>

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

<img src=../logos/greynoise.png height=60>

Module to query IP and CVE information from GreyNoise
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/greynoise.py)]

- **features**:
>This module supports: 1) Query an IP from GreyNoise to see if it is internet background noise or a common business service 2) Query a CVE from GreyNoise to see the total number of internet scanners looking for the CVE in the last 7 days.

- **config**:
> - api_key
> - api_type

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

#### [Hashdd Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hashdd.py)

A hover module to check hashes against hashdd.com including NSLR dataset.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hashdd.py)]

- **features**:
>This module takes a hash attribute as input to check its known level, using the hashdd API. This information is then displayed.

- **input**:
>A hash MISP attribute (md5).

- **output**:
>Text describing the known level of the hash in the hashdd databases.

- **references**:
>https://hashdd.com/

-----

#### [CIRCL Hashlookup Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hashlookup.py)

<img src=../logos/circl.png height=60>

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

<img src=../logos/hibp.png height=60>

Module to access haveibeenpwned.com API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hibp.py)]

- **features**:
>The module takes an email address as input and queries haveibeenpwned.com API to find additional information about it. This additional information actually tells if any account using the email address has already been compromised in a data breach, and returns one breach object per breach it appears in. Results are available in hover lookups and can be imported into an event through enrichment.

- **requirements**:
>A Have I Been Pwned API key with access to the breached account API.

- **config**:
>api_key

- **input**:
>An email address

- **output**:
>One breach object per data breach the email address appears in.

- **references**:
>https://haveibeenpwned.com/

-----

#### [HTML to Markdown](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/html_to_markdown.py)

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

#### [HYAS Insight Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/hyasinsight.py)

<img src=../logos/hyas.png height=60>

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

#### [Intel471 Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intel471.py)

<img src=../logos/intel471.png height=60>

Module to access Intel 471
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intel471.py)]

- **features**:
>The module uses the Intel471 python library to query the Intel471 API with the value of the input attribute. The result of the query is then returned as freetext so the Freetext import parses it.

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

#### [InternetData Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/internetdata.py)

<img src=../logos/internetdata.png height=60>

An expansion and hover module to look up an IP address or an AS with InternetData: its location, network, the organization it is registered to, its abuse contact, and Tor, relay, VPN, proxy, hosting, anycast, carrier and satellite detection. The API key is optional.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/internetdata.py)]

- **features**:
>The module takes an IP address or an AS attribute as input and looks it up with the [InternetData API](https://internetdata.io/api).
>
>For an IP address it returns a geolocation object, an asn object with the announced prefix, and an internetdata-ip object with the address's reverse DNS hostname, the organization it is registered to, its abuse contact and the detection flags that are set, each with its provider where one is known, its confidence and the date the address was last seen as such. For an AS it returns an asn object with its name and country.
>
>The `api_key` is optional. Without one the API answers the country, the network, the hostname, and the Tor, privacy relay and anycast flags. With a key on a paid plan, or on a free key's first lookups each day, it also answers the organization, the abuse contact, the VPN, hosting, CDN and residential, datacenter, mobile and public proxy flags with their providers, the mobile carrier, satellite, SSH, SMTP, web, DNS resolver and BitTorrent flags, and the city, region and coordinates. The key is sent in the Authorization header. Private and reserved addresses are not looked up. Terms: https://internetdata.io/terms, privacy: https://internetdata.io/privacy.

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

#### [IP2Location.io Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ip2locationio.py)

<img src=../logos/ip2locationio.png height=60>

An expansion module to query IP2Location.io to gather more information on a given IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ip2locationio.py)]

- **features**:
>The module takes an IP address attribute as input and queries the IP2Location.io API.  
>Free plan user will get the basic geolocation information, and different subscription plan will get more information on the IP address. 
> Refer to [pricing page](https://www.ip2location.io/pricing) for more information on data available for each plan. 
>
>More information on the responses content is available in the [documentation](https://www.ip2location.io/ip2location-documentation).

- **config**:
>key

- **input**:
>IP address attribute.

- **output**:
>Additional information on the IP address, such as geolocation, proxy and so on. Refer to the Response Format section in https://www.ip2location.io/ip2location-documentation to find out the full format of the data returned.

- **references**:
>https://www.ip2location.io/ip2location-documentation

- **requirements**:
>An IP2Location.io token

-----

#### [ipapi.is Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipapi_is.py)

<img src=../logos/ipapi_is.png height=60>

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

<img src=../logos/ipgeolocation.png height=60>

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

<img src=../logos/ipinfo.png height=60>

An expansion module to query ipinfo.io to gather more information on a given IP address.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipinfo.py)]

- **features**:
>The module takes an IP address attribute as input and queries the ipinfo.io API.  
>The geolocation information on the IP address is always returned.
>
>Depending on the subscription plan, the API returns different pieces of information then:
>- With a basic plan (free) you get the AS number and the AS organisation name concatenated in the `org` field.
>- With a paid subscription, the AS information is returned in the `asn` field with additional AS information, and depending on which plan the user has, you can also get information on the privacy method used to protect the IP address, the related domains, or the point of contact related to the IP address in case of an abuse.
>
>More information on the responses content is available in the [documentation](https://ipinfo.io/developers).

- **config**:
>token

- **input**:
>IP address attribute.

- **output**:
>Additional information on the IP address, like its geolocation, the autonomous system it is included in, and the related domain(s).

- **references**:
>https://ipinfo.io/developers

- **requirements**:
>An ipinfo.io token

-----

#### [IPQualityScore Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipqs_fraud_and_risk_scoring.py)

<img src=../logos/ipqualityscore.png height=60>

IPQualityScore MISP Expansion Module for IP reputation, Email Validation, Phone Number Validation, Malicious Domain and Malicious URL Scanner.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipqs_fraud_and_risk_scoring.py)]

- **features**:
>This Module takes the IP Address, Domain, URL, Email and Phone Number MISP Attributes as input to query the IPQualityScore API.
> The results of the IPQualityScore API are than returned as IPQS Fraud and Risk Scoring Object. 
> The object contains a copy of the enriched attribute with added tags presenting the verdict based on fraud score,risk score and other attributes from IPQualityScore.

- **config**:
>apikey

- **input**:
>A MISP attribute of type IP Address(ip-src, ip-dst), Domain(hostname, domain), URL(url, uri), Email Address(email, email-src, email-dst, target-email, whois-registrant-email) and Phone Number(phone-number, whois-registrant-phone).

- **output**:
>IPQualityScore object, resulting from the query on the IPQualityScore API.

- **references**:
>https://www.ipqualityscore.com/

- **requirements**:
>A IPQualityScore API Key.

-----

#### [IPRep Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/iprep.py)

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

#### [isMalicious Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ismalicious.py)

<img src=../logos/ismalicious.png height=60>

Query isMalicious for IP, domain, hostname, and URL reputation.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ismalicious.py)]

- **features**:
>The module takes an IP, domain, hostname or URL attribute (the domain side of a domain|ip) and queries GET /check on the isMalicious API. It returns a text summary with the malicious flag, risk score, categories and source count. Only threat listings are counted: listings that describe what an indicator is (cloud and CDN ranges, Tor exits, DoH resolvers, ad lists, allowlists) are left out of the categories and of the source count. Hover and expansion share the same handler. The queried indicator is sent over TLS; nothing else leaves the MISP instance besides the configured API key.

- **config**:
> - api_key
> - api_url

- **input**:
>An IP address, domain, hostname or URL.

- **output**:
>Text attributes with the isMalicious reputation summary.

- **references**:
> - https://ismalicious.com/integrations/misp
> - https://ismalicious.com/api-docs

- **requirements**:
>An isMalicious API key (free accounts are available): the X-API-KEY value, Base64 of apiKey:apiSecret, shown under API credentials on the isMalicious account page.

-----

#### [Ninja Template Rendering](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/jinja_template_rendering.py)

Render the template with the data passed
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/jinja_template_rendering.py)]

- **features**:
>

-----

#### [Joe Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/joesandbox_query.py)

<img src=../logos/joesandbox.png height=60>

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

<img src=../logos/joesandbox.png height=60>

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

#### [Lastline Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_query.py)

<img src=../logos/lastline.png height=60>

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

<img src=../logos/lastline.png height=60>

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

#### [Macaddress.io Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macaddress_io.py)

<img src=../logos/macaddress_io.png height=60>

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

#### [Macvendors Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macvendors.py)

<img src=../logos/macvendors.png height=60>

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

#### [MalShare Upload](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malshare_upload.py)

Module to push malware samples to MalShare
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malshare_upload.py)]

- **config**:
>malshare_apikey

- **requirements**:
>requests library

-----

#### [Malware Bazaar Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/malwarebazaar.py)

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

#### [McAfee MVISION Insights Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mcafee_insights_enrich.py)

Lookup McAfee MVISION Insights Details
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mcafee_insights_enrich.py)]

- **features**:
>

- **config**:
> - api_key
> - client_id
> - client_secret

-----

#### [GeoIP Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mmdb_lookup.py)

<img src=../logos/circl.png height=60>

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

#### [MWDB Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mwdb.py)

Module to push malware samples to a MWDB instance
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mwdb.py)]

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

Query an MWDB instance for an existing file by hash.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/mwdb_query.py)]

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

#### [n8n Data Table Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/n8n_data_table_lookup.py)

Find an observable in a selected n8n Data Table string column using the public REST API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/n8n_data_table_lookup.py)]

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

#### [NeutrinoAPI IP Blocklist](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/neutrino.py)

Enrich public IP addresses with NeutrinoAPI blocklist categories, detection flags, timestamps and sensor context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/neutrino.py)]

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

<img src=../logos/ods.png height=60>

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

<img src=../logos/odt.png height=60>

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

#### [Onion Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onion_lookup.py)

<img src=../logos/onion.png height=60>

MISP module using the MISP standard. Uses the onion-lookup service to get information about an onion.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onion_lookup.py)]

- **references**:
>https://onion.ail-project.org/

-----

#### [Onyphe Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe.py)

<img src=../logos/onyphe.jpg height=60>

Module to process a query on Onyphe.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe.py)]

- **features**:
>This module takes a domain, hostname, or IP address attribute as input in order to query the Onyphe API. Data fetched from the query is then parsed and MISP attributes are extracted.

- **config**:
>apikey

- **input**:
>A domain, hostname or IP address MISP attribute.

- **output**:
>MISP attributes fetched from the Onyphe query.

- **references**:
> - https://www.onyphe.io/
> - https://github.com/sebdraven/pyonyphe

- **requirements**:
> - onyphe python library
> - An access to the Onyphe API (apikey)

-----

#### [Onyphe Full Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe_full.py)

<img src=../logos/onyphe.jpg height=60>

Module to process a full query on Onyphe.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe_full.py)]

- **features**:
>This module takes a domain, hostname, or IP address attribute as input in order to query the Onyphe API. Data fetched from the query is then parsed and MISP attributes are extracted.
>
>The parsing is here more advanced than the one on onyphe module, and is returning more attributes, since more fields of the query result are watched and parsed.

- **config**:
>apikey

- **input**:
>A domain, hostname or IP address MISP attribute.

- **output**:
>MISP attributes fetched from the Onyphe query.

- **references**:
> - https://www.onyphe.io/
> - https://github.com/sebdraven/pyonyphe

- **requirements**:
> - onyphe python library
> - An access to the Onyphe API (apikey)

-----

#### [OpenCTI Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/opencti.py)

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

#### [AlienVault OTX Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/otx.py)

<img src=../logos/otx.png height=60>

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

#### [Passive SSH Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/passive_ssh.py)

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

<img src=../logos/passivetotal.png height=60>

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

<img src=../logos/pdf.jpg height=60>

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

#### [phishunt Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/phishunt.py)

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

#### [PPTX Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pptx_enrich.py)

<img src=../logos/pptx.png height=60>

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

#### [Pulsedive](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pulsedive.py)

Look up IP, domain and URL risk, linked threats, feeds and DNS observations in Pulsedive.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/pulsedive.py)]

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

<img src=../logos/qintel.png height=60>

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

Module to decode QR codes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/qrcode.py)]

- **features**:
>The module reads the QR code and returns the related address, which can be an URL or a bitcoin address.

- **input**:
>A QR code stored as attachment attribute.

- **output**:
>The URL or bitcoin address the QR code is pointing to.

- **requirements**:
> - cv2: The OpenCV python library.
> - pyzbar: Python library to read QR codes.

-----

#### [RandomcoinDB Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ransomcoindb.py)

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

#### [r7_akb](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rapid7_attackerkb.py)

Enrich CVEs via AttackerKB and return structured MISP events. Handles rate limits, regex CVE detection, and markdown cleanup.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rapid7_attackerkb.py)]

- **config**:
>api_key

- **input**:
>Vulnerability attribute (CVE ID or comment containing CVE).

- **output**:
>Structured MISP Objects.

- **requirements**:
> - pymisp
> - requests

-----

#### [Real-time Blackhost Lists Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rbl.py)

Module to check an IPv4 address against known RBLs.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rbl.py)]

- **features**:
>This module takes an IP address attribute as input and queries multiple know Real-time Blackhost Lists to check if they have already seen this IP address.
>
>We display then all the information we get from those different sources.

- **config**:
>timeout

- **input**:
>IP address attribute.

- **output**:
>Text with additional data from Real-time Blackhost Lists about the IP address.

- **references**:
>[RBLs list](https://github.com/MISP/misp-modules/blob/8817de476572a10a9c9d03258ec81ca70f3d926d/misp_modules/modules/expansion/rbl.py#L20)

- **requirements**:
>dnspython3: DNS python3 library

-----

#### [RST Cloud Cobalt Strike Beacon](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_cs_beacon.py)

<img src=../logos/rstcloud.png height=60>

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
>https://api.rstcloud.net/

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key

-----

#### [RST Cloud Favicon](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_favicon.py)

<img src=../logos/rstcloud.png height=60>

Fetch a target's favicon (image + all hashes for Shodan/Netlas/Censys pivoting) via RST Scan API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_favicon.py)]

- **features**:
>Retrieves the favicon image and cryptographic hashes via RST Scan GET /scan/favicon. Returns a file MISP object with MD5/SHA-1/SHA-256 and a standalone Murmur3 favicon-hash attribute for Shodan/FOFA-style pivoting.

- **config**:
> - api_key
> - base_url
> - timeout

- **input**:
>URL, domain, hostname, or IP attribute.

- **output**:
>file MISP object, favicon-hash attribute, and resolved favicon URL.

- **references**:
>https://api.rstcloud.net/

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key

-----

#### [RST Cloud HTML Fetcher](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_html.py)

<img src=../logos/rstcloud.png height=60>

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
>https://api.rstcloud.net/

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key

-----

#### [RST Cloud IoC Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_ioc.py)

<img src=../logos/rstcloud.png height=60>

Enrich indicators with RST Cloud threat intelligence.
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
>https://api.rstcloud.net/
>https://github.com/MISP/misp-objects/pull/526

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key
> - rst-ioc object template installed on MISP ([misp-objects #526](https://github.com/MISP/misp-objects/pull/526))

-----

#### [RST Cloud Noise Control](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_noise_control.py)

<img src=../logos/rstcloud.png height=60>

Check whether a value is known-good / noise via RST Noise Control.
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
>https://api.rstcloud.net/
>https://github.com/MISP/misp-taxonomies/pull/335

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key
> - rst-noise object template on MISP ([misp-objects #526](https://github.com/MISP/misp-objects/pull/526))
> - rstcloud taxonomy on MISP ([misp-taxonomies #335](https://github.com/MISP/misp-taxonomies/pull/335))

-----

#### [RST Cloud Screenshot](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_screenshot.py)

<img src=../logos/rstcloud.png height=60>

Capture a page screenshot of a URL/IP target via RST Scan API.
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
>https://api.rstcloud.net/

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key

-----

#### [RST Cloud SSL Certificate](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_ssl.py)

<img src=../logos/rstcloud.png height=60>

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
>https://api.rstcloud.net/

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key

-----

#### [RST Cloud Whois](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/rst_whois.py)

<img src=../logos/rstcloud.png height=60>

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
>https://api.rstcloud.net/

- **requirements**:
> - rstapi>=1.2.0 (PyPI)
> - An RST Cloud API key

-----

#### [Recorded Future Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/recordedfuture.py)

<img src=../logos/recordedfuture.png height=60>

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

#### [ReversingLabs Enrichment](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversinglabs_spectra_analyze.py)

<img src=../logos/reversinglabs.png height=60>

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

-----

#### [Reverse DNS](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversedns.py)

Simple Reverse DNS expansion service to resolve reverse DNS from MISP attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/reversedns.py)]

- **features**:
>The module takes an IP address as input and tries to find the hostname this IP address is resolved into.
>
>The address of the DNS resolver to use is also configurable, but if no configuration is set, we use the Google public DNS address (8.8.8.8).
>
>Please note that composite MISP attributes containing IP addresses are supported as well.

- **config**:
>nameserver

- **input**:
>An IP address attribute.

- **output**:
>Hostname attribute the input is resolved into.

- **requirements**:
>DNS python library

-----

#### [SecurityTrails Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/securitytrails.py)

<img src=../logos/securitytrails.png height=60>

An expansion modules for SecurityTrails.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/securitytrails.py)]

- **features**:
>The module takes a domain, hostname or IP address attribute as input and queries the SecurityTrails API with it.
>
>Multiple parsing operations are then processed on the result of the query to extract a much information as possible.
>
>From this data extracted are then mapped MISP attributes.

- **config**:
>apikey

- **input**:
>A domain, hostname or IP address attribute.

- **output**:
>MISP attributes resulting from the query on SecurityTrails API, included in the following list:
>- hostname
>- domain
>- ip-src
>- ip-dst
>- dns-soa-email
>- whois-registrant-email
>- whois-registrant-phone
>- whois-registrant-name
>- whois-registrar
>- whois-creation-date
>- domain

- **references**:
>https://securitytrails.com/

- **requirements**:
> - dnstrails python library
> - An access to the SecurityTrails API (apikey)

-----

#### [Sherlock Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sherlock.py)

Find social media accounts by username with Sherlock.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sherlock.py)]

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

**Troubleshooting**

Restart the module server with `--debug` (or keep `--debug-extended`). The
`misp-modules.sherlock` logger records the exact command, CLI output and a
"still running" message every five seconds, exit status, elapsed time, and
report summary. Debug mode also passes `--verbose` to Sherlock and disables
Python stdout buffering. Each scan has a temporary-directory label to distinguish
concurrent requests. Output is polled every five seconds and when the process exits;
each logged chunk is limited to its last 8192 characters. Failed scans include the
last 2000 characters of CLI output in the module error response. Reports are removed
after the request, including on failure.

`--debug-extended` instruments HTTP calls inside the module server. Sherlock runs
in a separate process, so its HTTP exchanges are outside that tracing. For deeper
inspection, run Sherlock directly with `--verbose`; add `--dump-response` to inspect
site response bodies.

Start with a single site to distinguish CLI or permission problems from a slow
full scan. This request uses a five-second per-site timeout, a 40-second whole-scan
timeout, and a 60-second module-server request timeout:

```bash
curl --max-time 65 -sS http://127.0.0.1:6666/query \
  -H 'Content-Type: application/json' \
  --data-binary '{
    "module": "sherlock",
    "timeout": 60,
    "config": {
      "sherlock_path": "/home/adulau/.venv/bin/sherlock",
      "sites": "GitHub",
      "timeout": "5",
      "scan_timeout": "40"
    },
    "attribute": {
      "type": "text",
      "value": "chess",
      "uuid": "3850286d-e887-5ab4-beae-1c33095b60d0"
    }
  }'
```

The top-level `timeout` bounds the module-server request; `config.timeout` bounds
each site request. Keep `config.scan_timeout` below both the module-server request
timeout and MISP's enrichment HTTP timeout. An empty `sites` setting for `text`
searches all default Sherlock sites, which can exceed those limits. Sherlock also
makes startup requests for site definitions and update checks.

If it still fails, run the following as the same operating-system user that runs
misp-modules, so executable permissions, network settings and environment match:

```bash
/home/adulau/.venv/bin/sherlock --version
sherlock_debug_dir=$(mktemp -d)
PYTHONUNBUFFERED=1 /home/adulau/.venv/bin/sherlock \
  --verbose --csv --print-all --no-color --site GitHub --timeout 5 \
  --folderoutput "$sherlock_debug_dir" -- chess
cat "$sherlock_debug_dir/chess.csv"
```

This keeps the CLI report available for inspection. A nonzero exit, missing CSV,
or traceback should now be visible directly and in the module diagnostics.

-----

#### [Shodan Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shodan.py)

<img src=../logos/shodan.png height=60>

Module to query on Shodan.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shodan.py)]

- **features**:
>The module takes an IP address as input and queries the Shodan API to get some additional data about it.

- **config**:
>apikey

- **input**:
>An IP address MISP attribute.

- **output**:
>Text with additional data about the input, resulting from the query on Shodan.

- **references**:
>https://www.shodan.io/

- **requirements**:
> - shodan python library
> - An access to the Shodan API (apikey)

-----

#### [Shuffle Datastore Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shuffle_datastore_lookup.py)

Look up a MISP observable's key in a selected Shuffle organization and Datastore category.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/shuffle_datastore_lookup.py)]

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

#### [Sigma Rule Converter](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigma_queries.py)

<img src=../logos/sigma.png height=60>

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

<img src=../logos/sigma.png height=60>

An expansion hover module to perform a syntax check on sigma rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigma_syntax_validator.py)]

- **features**:
>This module takes a Sigma rule attribute as input and performs a syntax check on it.
>
>It displays then that the rule is valid if it is the case, and the error related to the rule otherwise.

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

Expands a SigMF Recording object into a SigMF Expanded Recording object, extracts a SigMF archive into a SigMF Recording object.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigmf_expand.py)]

- **features**:
>

-----

#### [SoChain](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sochain.py)

Get the balance, activity, counterparties and address poisoning findings of a BTC, LTC, DOGE or ZEC address from SoChain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sochain.py)]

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

A hover module to get information on the availability of an email address or username on some online platforms.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/socialscan.py)]

- **features**:
>The module takes an email address or username as input and check its availability on some online platforms. The results for each platform are then returned to see if the email address or the username is used, available or if there is an issue with it.

- **input**:
>An email address or usename attribute.

- **output**:
>Text containing information about the availability of an email address or a username in some online platforms.

- **references**:
>https://github.com/iojw/socialscan

- **requirements**:
>The socialscan python library

-----

#### [SophosLabs Intelix Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sophoslabs_intelix.py)

<img src=../logos/sophoslabs_intelix.svg height=60>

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

Module to cache web pages of analysis reports, OSINT sources. The module returns a link of the cached page.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sourcecache.py)]

- **features**:
>This module takes a link or url attribute as input and caches the related web page. It returns then a link of the cached page.

- **config**:
>archivepath

- **input**:
>A link or url attribute.

- **output**:
>A malware-sample attribute describing the cached page.

- **references**:
>https://github.com/adulau/url_archiver

- **requirements**:
>urlarchiver: python library to fetch and archive URL on the file-system

-----

#### [SpamCop Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/spamcop.py)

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

#### [Qualys SSL Labs](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ssllabs.py)

Retrieve SSL Labs API v4 TLS assessments, endpoint grades and certificate details for a hostname.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ssllabs.py)]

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

<img src=../logos/stairwell.png height=60>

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

#### [STIX2 Pattern Syntax Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stix2_pattern_syntax_validator.py)

<img src=../logos/stix.png height=60>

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

#### [ThreatCrowd Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatcrowd.py)

<img src=../logos/threatcrowd.png height=60>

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

Module to search for an IOC on ThreatFox by abuse.ch.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatfox.py)]

- **features**:
>

- **config**:
>auth_key

-----

#### [ThreatMiner Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatminer.py)

<img src=../logos/threatminer.png height=60>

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

Find a MISP observable in a selected Tines record type and field using Records v2 search.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/tines_record_lookup.py)]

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

#### [Torq Observable Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/torq_observable_lookup.py)

Look up a MISP observable in Torq and return verified matches with reputation and threat intelligence.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/torq_observable_lookup.py)]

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

#### [Triage Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/triage_submit.py)

Module to submit samples to tria.ge
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/triage_submit.py)]

- **config**:
> - apikey
> - url_mode

-----

#### [TruSTAR Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/trustar_enrich.py)

<img src=../logos/trustar.png height=60>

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

#### [URL Shortener Resolver](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/url_shortener.py)

Resolve known HTTP(S) URL shorteners into a shortened-link object.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/url_shortener.py)]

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

<img src=../logos/urlhaus.png height=60>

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

<img src=../logos/urlscan.jpg height=60>

An expansion module to query urlscan.io.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/urlscan.py)]

- **features**:
>This module takes a MISP attribute as input and queries urlscan.io with it.
>
>The result of this query is then parsed and some data is mapped into MISP attributes in order to enrich the input attribute.

- **config**:
>apikey

- **input**:
>A domain, hostname or url attribute.

- **output**:
>MISP attributes mapped from the result of the query on urlscan.io.

- **references**:
>https://urlscan.io/

- **requirements**:
>An access to the urlscan.io API

-----

#### [Validin Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/validin.py)

<img src=logos/validin.png height=60>

An expansion module to query the Validin historic internet dataset including: DNS, Subdomains, Host Responses, Certificates, and Registration.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/validin.py)]

- **features**:
>Queries Validin's datasets for: DNS history, subdomains, host responses, certificates and registration
>records (enterprise users only) to enrich domains and IPs in MISP.
>The configured lookback is 14 days for DNS, 21 days for web crawls, and
>30 days for registration history. To set this up correctly, you need to configure: a Validin api key,
>a Validin endpoint (e.g. app.validin.com), and a result_limit, which defaults to 100.

- **config**:
> - endpoint
> - api_key
> - result_limit

- **input**:
>A domain, hostname, ip-src, or ip-dst attribute.

- **output**:
>MISP attributes mapped from the result of the query on Validin.

- **references**:
>https://www.validin.com

- **requirements**:
>An account on the Validin Community or Enterprise platforms, and an API key (found in your profile on the Validin platform).

-----

#### [VARIoT db Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/variotdbs.py)

<img src=../logos/variot.png height=60>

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

<img src=../logos/virustotal.png height=60>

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

#### [VirusTotal Public API Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_public.py)

<img src=../logos/virustotal.png height=60>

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

<img src=../logos/virustotal.png height=60>

Module to push malware samples to VirusTotal
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_upload.py)]

- **config**:
>virustotal_apikey

- **requirements**:
>requests library

-----

#### [VMRay Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmray_submit.py)

<img src=../logos/vmray.png height=60>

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

<img src=../logos/vmware_nsx.png height=60>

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

<img src=../logos/vpndetection.png height=60>

An expansion and hover module to check an IP address for VPN, privacy relay, Tor, hosting, CDN and proxy use with VPNDetection, with its country and ASN. It works without an API key, and a free key keeps the VPN flag.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vpndetection.py)]

- **features**:
>The module takes an IP address attribute as input and looks it up with the [VPNDetection API](https://vpndetection.io/api). It returns a geolocation object, an asn object, and a vpndetection-ip object with the detection flags that are set, each with its provider where one is known, its confidence and the date the address was last seen as such.
>
>The `api_key` is optional: the module works without one, unlimited. Without a key the API answers whether the address is a privacy relay or a Tor relay, the relay's provider, the anycast flag, the country, the ASN and the reverse DNS hostname, and the VPN flag only on a caller's first lookups of a day. A free key keeps the VPN flag. A paid key also answers the hosting, CDN and residential, datacenter, mobile and public proxy flags, the VPN and hosting providers, the mobile carrier and satellite flags, whether the address runs an SSH, SMTP or web server, an open DNS resolver or BitTorrent, its region, city, postal code and coordinates, the organization it is registered to and its abuse contact. An answer without the VPN flag is marked partial, so the address never reads as no VPN. The key is sent in the Authorization header. Private and reserved addresses are not looked up. Terms: https://vpndetection.io/terms, privacy: https://vpndetection.io/privacy.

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

#### [VulnDB Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulndb.py)

<img src=../logos/vulndb.png height=60>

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

<img src=../logos/vulnerability_lookup.png height=60>

An expansion module to query Vulnerability Lookup
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulnerability_lookup.py)]

- **features**:
>The module takes a vulnerability attribute as input and queries Vulnerability Lookup to gather additional information based on the Vulnerability ID. The result of the query is then parsed and converted into MISP content which can be added to the original event to enrich the input attribute.

- **input**:
>Vulnerability Attribute

- **output**:
>Additional information on the vulnerability, gathered from the Vulnerability Lookup API.

- **references**:
>https://vulnerability.circl.lu

-----

#### [Vulners Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulners.py)

<img src=../logos/vulners.png height=60>

An expansion hover module to expand information about CVE id using Vulners API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vulners.py)]

- **features**:
>This module takes a vulnerability attribute as input and queries the Vulners API in order to get some additional data about it.
>
>The API then returns details about the vulnerability.

- **config**:
>apikey

- **input**:
>A vulnerability attribute.

- **output**:
>Text giving additional information about the CVE in input.

- **references**:
>https://vulners.com/

- **requirements**:
> - Vulners python library
> - An access to the Vulners API

-----

#### [Vysion Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vysion.py)

<img src=../logos/vysion.png height=60>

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

#### [Whisper](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whisper.py)

<img src=../logos/whisper.png height=60>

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

Module to query a local instance of uwhois (https://github.com/rafiot/uwhoisd).
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whois.py)]

- **features**:
>This module takes a domain or IP address attribute as input and queries a 'Univseral Whois proxy server' to get the correct details of the Whois query on the input value (check the references for more details about this whois server).

- **config**:
> - server
> - port

- **input**:
>A domain or IP address attribute.

- **output**:
>Text describing the result of a whois request for the input value.

- **references**:
>https://github.com/Lookyloo/uwhoisd

- **requirements**:
>uwhois: A whois python library

-----

#### [WhoisFreaks Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whoisfreaks.py)

<img src=../logos/whoisfreaks.png height=60>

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

#### [Wikidata Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/wiki.py)

<img src=../logos/wikidata.png height=60>

Look up Wikidata labels and aliases and return related annotation objects.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/wiki.py)]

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

#### [IBM X-Force Exchange Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/xforceexchange.py)

<img src=../logos/xforce.png height=60>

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

<img src=../logos/xlsx.png height=60>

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

#### [YARA Rule Generator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yara_query.py)

<img src=../logos/yara.png height=60>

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

<img src=../logos/yara.png height=60>

An expansion hover module to perform a syntax check on if yara rules are valid or not.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yara_syntax_validator.py)]

- **features**:
>This modules simply takes a YARA rule as input, and checks its syntax. It returns then a confirmation if the syntax is valid, otherwise the syntax error is displayed.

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

<img src=../logos/yeti.png height=60>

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

#### [ZoomEye](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/zoomeye.py)

Search ZoomEye API v2 for IP addresses, domains, hostnames and SHA-1 certificate fingerprints.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/zoomeye.py)]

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
