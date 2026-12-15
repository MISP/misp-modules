# MISP modules documentation

## Expansion Modules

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

#### [APIFreaks Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/apifreaks.py)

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

<img src=logos/assemblyline.png height=60>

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

#### [Backscatter.io](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/backscatter_io.py)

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

#### [BreachSpider Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/breachspider.py)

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

<img src=logos/bitcoin.png height=60>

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

<img src=logos/bitcoin.png height=60>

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

<img src=logos/yara.png height=60>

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

<img src=logos/passivedns.png height=60>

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

#### [CrowdSec CTI](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/crowdsec.py)

<img src=logos/crowdsec.png height=60>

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

<img src=logos/crowdstrike.png height=60>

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

<img src=logos/vulnerability_lookyp.png height=60>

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

#### [Cytomic Orion Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/cytomic_orion.py)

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

#### [DBL Spamhaus Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/dbl_spamhaus.py)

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

<img src=logos/domaintools.png height=60>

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

#### [EUPI Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/eupi.py)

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

Extract URL components
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/extract_url_components.py)]

- **features**:
>

-----

#### [Farsight DNSDB Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/farsight_passivedns.py)

<img src=logos/farsight.png height=60>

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

<img src=logos/maxmind.png height=60>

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

<img src=logos/maxmind.png height=60>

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

<img src=logos/maxmind.png height=60>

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

<img src=logos/greynoise.png height=60>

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

<img src=logos/hibp.png height=60>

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

#### [Intel471 Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/intel471.py)

<img src=logos/intel471.png height=60>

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

<img src=logos/internetdata.png height=60>

An expansion and hover module to look up an IP address or an AS with InternetData: its location, network, the organization it is registered to, its abuse contact, and Tor, relay, VPN, proxy, hosting, anycast, carrier and satellite detection. The API key is optional.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/internetdata.py)]

- **features**:
>The module takes an IP address or an AS attribute as input and looks it up with the [InternetData API](https://internetdata.io/api).
>
>For an IP address it returns a geolocation object, an asn object with the announced prefix, and an internetdata-ip object with the address's reverse DNS hostname, the organization it is registered to, its abuse contact and the detection flags that are set, each with its provider where one is known, its confidence and the date the address was last seen as such. For an AS it returns an asn object with its name and country.
>
>The `api_key` is optional. Without one the API answers the country, the network, the hostname, and the Tor, privacy relay and anycast flags. With a key on a paid plan it also answers the organization, the abuse contact, the VPN, hosting, CDN and residential, datacenter, mobile and public proxy flags with their providers, the mobile carrier, satellite, SSH, SMTP, web, DNS resolver and BitTorrent flags, and the city, region and coordinates. The key is sent in the Authorization header. Private and reserved addresses are not looked up. Terms: https://internetdata.io/terms, privacy: https://internetdata.io/privacy.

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

<img src=logos/ip2locationio.png height=60>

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

<img src=logos/ipinfo.png height=60>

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

<img src=logos/ipqualityscore.png height=60>

IPQualityScore MISP Expansion Module for IP reputation, Email Validation, Phone Number Validation, Malicious Domain and Malicious URL Scanner.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/ipqs_fraud_and_risk_scoring.py)]

- **features**:
> This Module takes the IP Address, Domain, URL, Email, Phone Number, Username MISP Attributes as input to query the IPQualityScore API.
> The results of the IPQualityScore API are than returned as IPQS Fraud and Risk Scoring Object. 
> The object contains a copy of the enriched attribute with added tags presenting the verdict based on fraud score,risk score and other attributes from IPQualityScore.
> This module takes an attachment or malware-sample attribute as input to query the IPQS Malware Scanner API.

- **config**:
>apikey

- **input**:
>A MISP attribute of type IP Address(ip-src, ip-dst), Domain(hostname, domain), URL(url, uri), Email Address(email, email-src, email-dst, target-email, whois-registrant-email), Phone Number(phone-number, whois-registrant-phone), File(attachment, malware-sample), Username(first-name, last-name, middle-name,github-username) and Password(text).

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

<img src=logos/ismalicious.png height=60>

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

#### [Lastline Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/lastline_query.py)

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

#### [Macaddress.io Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macaddress_io.py)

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

#### [Macvendors Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/macvendors.py)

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

#### [Onion Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onion_lookup.py)

<img src=logos/onion.png height=60>

MISP module using the MISP standard. Uses the onion-lookup service to get information about an onion.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onion_lookup.py)]

- **references**:
>https://onion.ail-project.org/

-----

#### [Onyphe Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/onyphe.py)

<img src=logos/onyphe.jpg height=60>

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

<img src=logos/onyphe.jpg height=60>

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

#### [Recorded Future Enrich](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/recordedfuture.py)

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

<img src=logos/securitytrails.png height=60>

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

<img src=logos/shodan.png height=60>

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

<img src=logos/sigma.png height=60>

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

#### [STIX2 Pattern Syntax Validator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/stix2_pattern_syntax_validator.py)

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

#### [ThreatCrowd Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatcrowd.py)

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

Module to search for an IOC on ThreatFox by abuse.ch.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatfox.py)]

- **features**:
>

- **config**:
>auth_key

-----

#### [ThreatMiner Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/threatminer.py)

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

<img src=logos/urlscan.jpg height=60>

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

#### [VARIoT db Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/variotdbs.py)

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

#### [VirusTotal Public API Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_public.py)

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

<img src=logos/virustotal.png height=60>

Module to push malware samples to VirusTotal
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/virustotal_upload.py)]

- **config**:
>virustotal_apikey

- **requirements**:
>requests library

-----

#### [VMRay Submit](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/vmray_submit.py)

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

<img src=logos/vpndetection.png height=60>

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

<img src=logos/vulnerability_lookup.png height=60>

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

<img src=logos/vulners.png height=60>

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

#### [Whisper](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/whisper.py)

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

#### [Wikidata Lookup](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/wiki.py)

<img src=logos/wikidata.png height=60>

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

#### [YARA Rule Generator](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/yara_query.py)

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

<img src=logos/yara.png height=60>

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

## Export Modules

#### [CEF Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cef_export.py)

Module to export a MISP event in CEF format.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cef_export.py)]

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

#### [Cisco ASA ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_asa_export.py)

Export IDS-marked network attributes as Cisco ASA 9.x IPv4/IPv6 extended ACL entries.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_asa_export.py)]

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

Export event and object attributes of any type as CSV.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/csv_export.py)]

- **features**:
>Exports one row per attribute, including object attributes and non-IDS attributes, from every supplied event. Retains event and object context, tags and composite values. Deleted events, objects and attributes are excluded. UTF-8 CSV cells are quoted as needed and formula-like cells are prefixed with an apostrophe for spreadsheet safety. No additional dependencies are required.

- **input**:
>MISP events in standard, bare or legacy export format.

- **output**:
>Base64-encoded UTF-8 CSV with a fixed header, including for empty input.

-----

#### [Microsoft Defender for Endpoint KQL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/defender_endpoint_export.py)

<img src=logos/defender_endpoing.png height=60>

Validated, table-specific Defender hunting queries with bounded indicator batches
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/defender_endpoint_export.py)]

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

Export event and object indicators as ECS threat indicators in Elasticsearch Bulk NDJSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/elastic_ecs_export.py)]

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

Export IDS-marked network attributes as FortiOS 7.4+ address objects, services and firewall policies.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/fortios_export.py)]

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

#### [GoAML Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/goamlexport.py)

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

#### [Cited Intelligence Briefing Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/intelligence_briefing_export.py)

Export an intelligence briefing with key judgments, evidence citations and analyst review checks.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/intelligence_briefing_export.py)]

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

Export IDS-marked network attributes as Junos inet/inet6 stateless firewall filter set commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/junos_export.py)]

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

#### [Lite Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/liteexport.py)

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

Export IDS-marked network attributes as RouterOS IPv4/IPv6 firewall filter commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/mikrotik_export.py)]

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

#### [MISP Feed Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/misp_feed.py)

Generate a MISP feed ZIP from the selected events, with a manifest and hash index.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/misp_feed.py)]

- **features**:
>Uses PyMISP to_feed to create manifest.json, hashes.csv and UUID-named event files. Accepts multiple events and supports bounded one-event parts for MISP background collection generation. Returns a ZIP without fetching other events or publishing files. Defaults to published events with distribution All and inheriting data. See the usage guide at https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/misp_feed.md.

- **collection_export**:
>misp-feed-v1

- **config**:
> - valid_distributions
> - include_unpublished
> - with_distribution
> - with_local_tags
> - exclude_attribute_types
> - max_events
> - max_size_mb
> - max_event_size_mb

- **fetch_options**:
>{'includeAttachments': True, 'includeEventCorrelations': False, 'noSightings': True, 'noShadowAttributes': True, 'excludeGalaxy': True, 'fetchFullClusters': False}

- **input**:
>A selected collection of complete MISP events, in standard, flat or legacy export format.

- **output**:
>Base64-encoded ZIP containing a standard MISP feed directory.

- **references**:
>https://github.com/MISP/PyMISP/tree/main/examples/feed-generator

- **requirements**:
>PyMISP

- **timeout**:
>120

-----

#### [Nexthink NXQL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/nexthinkexport.py)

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

#### [OSQuery Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/osqueryexport.py)

<img src=logos/osquery.png height=60>

Export MISP event and object indicators as an osquery query pack.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/osqueryexport.py)]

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

#### [Palo Alto PAN-OS ACL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/panos_export.py)

Export IDS-marked network attributes as PAN-OS local security policy set commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/panos_export.py)]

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

#### [QRadar Reference Set Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/qradar_reference_set_export.py)

Export deduplicated, typed MISP indicators as QRadar reference-set CSV or JSON values.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/qradar_reference_set_export.py)]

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

<img src=logos/sigma.png height=60>

Export stored Sigma rules and optionally generate Windows IOC detections.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/sigma_export.py)]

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

Export event and object indicators as a Splunk CSV lookup with CIM field mapping hints.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/splunk_export.py)]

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

Export IDS-marked event and object attributes as Squid proxy ACLs and deny rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/squid_export.py)]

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

#### [Test Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/testexport.py)

Skeleton export module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/testexport.py)]

- **features**:
>

-----

#### [ThreatStream Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/threatStream_misp_export.py)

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

Export supported timestamped observations as Timesketch JSONL with MISP and source references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/timesketch_export.py)]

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

<img src=logos/virustotal.png height=60>

This module is used to create a VirusTotal Graph from a MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/vt_graph.py)]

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

Export MISP event and object indicators as a typed Wazuh CDB source list.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/wazuh_cdb_export.py)]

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

<img src=logos/yara.png height=60>

Export stored YARA collections and optionally generate literal IOC content searches.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/yara_export.py)]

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

Export validated MISP event and object indicators as a Zeek Intel Framework feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/zeek_intel_export.py)]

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

Import ADTimeline CSV replication metadata with linked-value times, server-scoped counters and source provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/adtimeline_import.py)]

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

<img src=logos/anyrun.png height=60>

A module designed to retrieve an analysis report from the ANY.RUN Sandbox by its unique ID and extract results (such as verdict, malware tags, and IOCs), converting them into MISP attributes within your event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/anyrun_sandbox_import.py)]

- **features**:
>Fetches detailed JSON reports using the ANY.RUN API; parses key elements like verdict, extracted IOCs (hashes, IPs, URLs), malware tags; maps data to MISP attributes and galaxies (e.g., malware family or MITRE ATT&CK Techniques).

- **config**:
>api_key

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

#### [AWS CloudTrail Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/aws_cloudtrail_import.py)

Import AWS CloudTrail JSON or JSON.gz audit records with source provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/aws_cloudtrail_import.py)]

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

#### [Atlassian Cloud Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/atlassian_cloud_audit_import.py)

Import Atlassian Administration audit CSV and Organizations Events API JSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/atlassian_cloud_audit_import.py)]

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
> PyMISP

-----

#### [Autopsy and Mobile Forensic Selected Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/autopsy_import.py)

Import selected browser, download, communication and application artifacts with forensic provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/autopsy_import.py)]

- **features**:
>Accepts Autopsy Export Selected Rows to CSV and a versioned selected-results JSON interchange for mobile parsers. Reuses tsk-web-history/bookmark/cookie/search-query/downloads, tsk-chats and software objects. Preserves selected raw rows, report hashes and case/device/source identifiers in forensic-artifact objects. Explicit row selection omits the full source attachment when rows are excluded. All attributes are unreviewed, non-IDS and non-correlating. Local timestamps need an explicit report offset; paths and URLs are never opened. Commercial native reports require sample fixtures and a named maintainer before an adapter is added. See the [usage guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/autopsy_import.md).

- **config**:
> - format
> - artifact_type
> - rows
> - case_id
> - data_source_id
> - device_id
> - evidence_id
> - report_id
> - tool_version
> - timezone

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

#### [Azure Activity Log Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/azure_activity_log_import.py)

Import Azure Resource Manager Activity Log evidence from local JSON exports.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/azure_activity_log_import.py)]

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

#### [CSV Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/csvimport.py)

Import MISP attributes from base64-encoded UTF-8 CSV contents.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/csvimport.py)]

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

<img src=logos/cuckoo.png height=60>

Module to import Cuckoo JSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/cuckooimport.py)]

- **features**:
>Import a Cuckoo archive (zipfile or bzip2 tarball), either downloaded manually or exported from the API (/tasks/report/<task_id>/all).

- **input**:
>Cuckoo JSON file

- **output**:
>MISP Event attributes

- **references**:
> - https://cuckoosandbox.org/
> - https://github.com/cuckoosandbox/cuckoo

-----

#### [DMARC Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/dmarc_import.py)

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

Email import module for MISP
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/email_import.py)]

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

Import Hayabusa timelines and Chainsaw hunt results as unreviewed detections with linked Windows event context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/evtx_findings_import.py)]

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

#### [GoAML Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/goamlimport.py)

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

#### [GitHub Enterprise Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/github_enterprise_audit_import.py)

Import saved GitHub organization and enterprise audit logs and Git events.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/github_enterprise_audit_import.py)]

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
> PyMISP

-----

#### [Google Cloud Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/google_cloud_audit_import.py)

Import native Google Cloud Audit Logs with authorization decisions and IAM binding changes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/google_cloud_audit_import.py)]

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

Import saved Google Workspace login, admin, Drive and OAuth token activity.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/google_workspace_audit_import.py)]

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
> PyMISP

-----

#### [Import Blueprint](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/import_blueprint.py)

Generic blueprint to be copy-pasted to quickly boostrap creation of import module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/import_blueprint.py)]

- **features**:
>

-----

#### [Joe Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/joe_import.py)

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

#### [Lastline Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/lastline_import.py)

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

#### [Kubernetes API Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/kubernetes_audit_import.py)

Import Kubernetes API audit events and group stages by cluster and audit ID.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/kubernetes_audit_import.py)]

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
> PyMISP

-----

#### [Microsoft Identity and Audit Logs Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/microsoft_audit_import.py)

Import Entra sign-in and directory audit logs and Microsoft Purview Unified Audit Log exports.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/microsoft_audit_import.py)]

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

Module to import MISP JSON format for merging MISP events.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/mispjson.py)]

- **features**:
>The module simply imports MISP Attributes from an other MISP Event in order to merge events together. There is thus no special feature to make it work.

- **input**:
>MISP Event

- **output**:
>MISP Event attributes

-----

#### [OCR Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/ocr.py)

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

Import OCSF events and selected observables from a local JSON or JSON Lines export.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/ocsf_import.py)]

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

Import saved Okta System Log events with typed targets and investigation links.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/okta_system_log_import.py)]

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

#### [Suricata EVE Observations Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/suricata_import.py)

Import selected Suricata EVE findings with timestamps, flow/Community IDs, signatures and capture references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/suricata_import.py)]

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

Simple CSV import tool with mapable columns
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/testimport.py)]

- **features**:
>

-----

#### [OSQuery Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/osquery_import.py)

<img src=logos/osquery.png height=60>

Import osquery snapshots and differential results with host, query/pack and source-indicator provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/osquery_import.py)]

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

Import a PCAP or PCAPNG capture, including reassembled files, emails and network indicators.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/pcap_import.py)]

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

#### [ThreadAnalyzer Sandbox Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/threatanalyzer_import.py)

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

Import selected or annotated Timesketch/Plaso entries with source references and annotation context.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/timesketch_import.py)]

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

Simple URL import tool with Faup
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/url_import.py)]

- **features**:
>

-----

#### [Velociraptor Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/velociraptor_import.py)

Import Velociraptor JSON, JSONL or CSV results with linked forensic observations and provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/velociraptor_import.py)]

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

Import a VMRay Summary JSON report.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/vmray_summary_json_import.py)]

- **features**:
>

- **config**:
>disable_tags

-----

#### [Volatility 3 Results Import](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/volatility3_import.py)

Import Volatility 3 process, network, suspicious-memory and YARA results with memory-image provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/volatility3_import.py)]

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

Import local HAR, WARC and WACZ captures with HTTP metadata and WACZ digest verification.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/web_archive_import.py)]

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

Import selected Zeek records with timestamps, connection/Community IDs and capture provenance.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/zeek_import.py)]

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

#### [Cortex XDR IOC Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xdr_ioc_publish.py)

Upload missing Cortex XDR IOC rules from IDS-marked MISP event and object attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xdr_ioc_publish.py)]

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

Create a Cortex XSOAR 8 incident with a MISP event reference and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xsoar_incident_create.py)]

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

<img src=logos/crowdstrike.png height=60>

Create and renew module-owned Falcon custom IOCs from MISP event and object attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/crowdstrike_ioc_publish.py)]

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

#### [IRC](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/irc.py)

Send a message to an IRC channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/irc.py)]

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

#### [Matrix](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/matrix.py)

Send a message to an unencrypted Matrix room.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/matrix.py)]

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

Simplistic module to send message to a Mattermost channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/mattermost.py)]

- **features**:
>

- **config**:
>{'params': {'mattermost_hostname': {'type': 'string', 'description': 'The Mattermost domain or URL', 'value': 'example.mattermost.com'}, 'bot_access_token': {'type': 'string', 'description': 'Access token generated when you created the bot account'}, 'channel_id': {'type': 'string', 'description': 'The channel you added the bot to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [n8n Webhook](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/n8n_webhook.py)

Send selected MISP event attributes to an authenticated n8n Webhook trigger.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/n8n_webhook.py)]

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

#### [Nextcloud talk](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/nextcloud_talk.py)

Simplistic module to send a message to a Nextcloud talk conversation.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/nextcloud_talk.py)]

- **features**:
>

- **config**:
>{'params': {'nextcloud_baseurl': {'type': 'string', 'description': 'The Nexctloud domain or URL', 'value': 'https://example.nextcloud.org:443'}, 'nextcloud_app_uuid_login': {'type': 'string', 'description': 'The nextcloud username'}, 'app_access_token': {'type': 'string', 'description': 'The nextcloud application token'}, 'nextcloud_conversation_token': {'type': 'string', 'description': 'The token of the conversation the message should be sent to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [OSQuery Pack Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/osquery_pack_publish.py)

<img src=logos/osquery.png height=60>

Publish a MISP query pack to a configured local osquery pack directory.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/osquery_pack_publish.py)]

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

Publish typed MISP indicators to an existing QRadar reference set and explicit domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/qradar_reference_set_publish.py)]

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

#### [SentinelOne IOC Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/sentinelone_ioc_publish.py)

Publish MISP event and object indicators to SentinelOne Threat Intelligence with explicit scope.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/sentinelone_ioc_publish.py)]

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

Start a Shuffle workflow with selected MISP event and object attributes as its JSON execution argument.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/shuffle_workflow_execute.py)]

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

Send a message to Signal recipients or a group through signal-cli-rest-api.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/signal.py)]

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

Simplistic module to send messages to a Slack channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/slack.py)]

- **features**:
>

- **config**:
>{'params': {'slack_bot_token': {'type': 'string', 'description': 'The Slack bot token generated when you created the bot account'}, 'channel_id': {'type': 'string', 'description': 'The channel ID you want to post messages to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [Test action](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/testaction.py)

This module is merely a test, always returning true. Triggers on event publishing.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/testaction.py)]

- **features**:
>

- **config**:
>{'params': {'foo': {'type': 'string', 'description': 'blablabla', 'value': 'xyz'}, 'Data extraction path': {'type': 'hash_path', 'description': 'Only post content extracted from this path', 'value': 'Attribute.{n}.AttributeTag.{n}.Tag.name'}}, 'blocking': False, 'support_filters': False, 'expect_misp_core_format': False}

-----

#### [Tines Case Create](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/tines_case_create.py)

Create a Tines Cases v2 case with a MISP event reference and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/tines_case_create.py)]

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

Create a Torq case with a MISP event reference, provenance tags and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/torq_case_create.py)]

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

#### [Wazuh CDB Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/wazuh_cdb_publish.py)

Upload MISP event and object indicators to an explicitly named Wazuh CDB source list.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/wazuh_cdb_publish.py)]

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
