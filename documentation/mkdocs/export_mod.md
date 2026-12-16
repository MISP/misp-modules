# Export Modules

[Browse by topic](topics.md)

#### [BPF Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/bpf_export.py)

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries), [Network traffic](topics.md#network-traffic) · **Module** `bpf_export`

Export IDS-marked event and object network attributes as a tcpdump/libpcap capture filter.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/bpf_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/bpf_export.md)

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

**Topics** [Data conversion and reporting](topics.md#data-conversion-and-reporting) · **Module** `cef_export`

Module to export a MISP event in CEF format.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cef_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/cef_export.md)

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `cisco_acl_export`

<img src=../logos/cisco.png height=60>

Export IDS-marked network attributes as Cisco IOS/IOS-XE IPv4 and IPv6 ACL fragments.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_acl_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/cisco_acl_export.md)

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `cisco_asa_export`

Export IDS-marked network attributes as Cisco ASA 9.x IPv4/IPv6 extended ACL entries.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/cisco_asa_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/cisco_asa_export.md)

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `cisco_firesight_manager_ACL_rule_export`

<img src=../logos/cisco.png height=60>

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

**Topics** [Data conversion and reporting](topics.md#data-conversion-and-reporting) · **Module** `csv_export`

Export event and object attributes of any type as CSV.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/csv_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/csv_export.md)

- **features**:
>Exports one row per attribute, including object attributes and non-IDS attributes, from every supplied event. Retains event and object context, tags and composite values. Deleted events, objects and attributes are excluded. UTF-8 CSV cells are quoted as needed and formula-like cells are prefixed with an apostrophe for spreadsheet safety. No additional dependencies are required.

- **input**:
>MISP events in standard, bare or legacy export format.

- **output**:
>Base64-encoded UTF-8 CSV with a fixed header, including for empty input.

-----

#### [Microsoft Defender for Endpoint KQL Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/defender_endpoint_export.py)

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries), [Endpoint security](topics.md#endpoint-security) · **Module** `defender_endpoint_export`

<img src=../logos/defender_endpoing.png height=60>

Validated, table-specific Defender hunting queries with bounded indicator batches
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/defender_endpoint_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/defender_endpoint_export.md)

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

**Topics** [Data conversion and reporting](topics.md#data-conversion-and-reporting), [Indicator sharing](topics.md#indicator-sharing) · **Module** `elastic_ecs_export`

Export event and object indicators as ECS threat indicators in Elasticsearch Bulk NDJSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/elastic_ecs_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/elastic_ecs_export.md)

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `fortios_export`

Export IDS-marked network attributes as FortiOS 7.4+ address objects, services and firewall policies.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/fortios_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/fortios_export.md)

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

**Topics** [Geolocation and mapping](topics.md#geolocation-and-mapping) · **Module** `geojson_export`

Export geojson attachments and geolocation objects as GeoJSON.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/geojson_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/geojson_export.md)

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

**Topics** [Cryptocurrency and finance](topics.md#cryptocurrency-and-finance), [Data conversion and reporting](topics.md#data-conversion-and-reporting) · **Module** `goamlexport`

<img src=../logos/goAML.jpg height=60>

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

**Topics** [Geolocation and mapping](topics.md#geolocation-and-mapping) · **Module** `gpx_export`

Export gpx attachments and geolocation objects as GPX.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/gpx_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/gpx_export.md)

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

**Topics** [Data conversion and reporting](topics.md#data-conversion-and-reporting) · **Module** `intelligence_briefing_export`

Export an intelligence briefing with key judgments, evidence citations and analyst review checks.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/intelligence_briefing_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/intelligence_briefing_export.md)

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `junos_export`

Export IDS-marked network attributes as Junos inet/inet6 stateless firewall filter set commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/junos_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/junos_export.md)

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

**Topics** [Geolocation and mapping](topics.md#geolocation-and-mapping) · **Module** `kml_export`

Export geolocations as KML or return a single original KML attachment unchanged.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/kml_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/kml_export.md)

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

**Topics** [Geolocation and mapping](topics.md#geolocation-and-mapping) · **Module** `kmz_export`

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

**Topics** [Data conversion and reporting](topics.md#data-conversion-and-reporting) · **Module** `liteexport`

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries) · **Module** `mass_eql_export`

<img src=../logos/eql.png height=60>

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `mikrotik_export`

Export IDS-marked network attributes as RouterOS IPv4/IPv6 firewall filter commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/mikrotik_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/mikrotik_export.md)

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `netfilter_export`

Export IDS-marked event and object network attributes as nftables block or logging rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/netfilter_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/netfilter_export.md)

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries) · **Module** `nexthinkexport`

<img src=../logos/nexthink.svg height=60>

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

**Topics** [Geolocation and mapping](topics.md#geolocation-and-mapping) · **Module** `nmea_export`

Export original NMEA 0183 log attachments in a ZIP archive.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/nmea_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/nmea_export.md)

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries), [Endpoint security](topics.md#endpoint-security) · **Module** `osqueryexport`

<img src=../logos/osquery.png height=60>

Export MISP event and object indicators as an osquery query pack.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/osqueryexport.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/osqueryexport.md)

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries), [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `owasp_crs_export`

Export IDS-marked proxy and HTTP indicators as custom ModSecurity rules alongside OWASP CRS.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/owasp_crs_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/owasp_crs_export.md)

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `panos_export`

Export IDS-marked network attributes as PAN-OS local security policy set commands.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/panos_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/panos_export.md)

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

**Topics** [Data conversion and reporting](topics.md#data-conversion-and-reporting) · **Module** `pdfexport`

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

**Topics** [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `pf_export`

Export IDS-marked event and object network attributes as OpenBSD PF block or logging rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/pf_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/pf_export.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `qradar_reference_set_export`

Export deduplicated, typed MISP indicators as QRadar reference-set CSV or JSON values.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/qradar_reference_set_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/qradar_reference_set_export.md)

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries) · **Module** `sigma_export`

<img src=../logos/sigma.png height=60>

Export stored Sigma rules and optionally generate Windows IOC detections.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/sigma_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/sigma_export.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `splunk_export`

Export event and object indicators as a Splunk CSV lookup with CIM field mapping hints.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/splunk_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/splunk_export.md)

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

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `squid_export`

Export IDS-marked event and object attributes as Squid proxy ACLs and deny rules.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/squid_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/squid_export.md)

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries), [Indicator sharing](topics.md#indicator-sharing) · **Module** `stix2_pattern_export`

<img src=../logos/stix.png height=60>

Export stored STIX patterns and generate patterns from IDS-marked MISP attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/stix2_pattern_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/stix2_pattern_export.md)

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

**Topics** [Examples and testing](topics.md#examples-and-testing) · **Module** `testexport`

Skeleton export module.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/testexport.py)]

- **features**:
>

-----

#### [ThreatStream Export](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/threatStream_misp_export.py)

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `threatStream_misp_export`

<img src=../logos/threatstream.png height=60>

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `threat_connect_export`

<img src=../logos/threatconnect.png height=60>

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

**Topics** [Data conversion and reporting](topics.md#data-conversion-and-reporting), [Digital forensics](topics.md#digital-forensics) · **Module** `timesketch_export`

Export supported timestamped observations as Timesketch JSONL with MISP and source references.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/timesketch_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/timesketch_export.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `virustotal_collections`

<img src=../logos/virustotal.png height=60>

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `vt_graph`

<img src=../logos/virustotal.png height=60>

This module is used to create a VirusTotal Graph from a MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/vt_graph.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/vt_graph.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `wazuh_cdb_export`

Export MISP event and object indicators as a typed Wazuh CDB source list.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/wazuh_cdb_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/wazuh_cdb_export.md)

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries) · **Module** `yara_export`

<img src=../logos/yara.png height=60>

Export stored YARA collections and optionally generate literal IOC content searches.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/yara_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/yara_export.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing), [Network traffic](topics.md#network-traffic) · **Module** `zeek_intel_export`

Export validated MISP event and object indicators as a Zeek Intel Framework feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/zeek_intel_export.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/export_mod/zeek_intel_export.md)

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
