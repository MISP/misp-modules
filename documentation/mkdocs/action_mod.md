# Action Modules

[Browse by topic](topics.md)

#### [AbuseIPDB IP Report](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/abuseipdb_report.py)

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [Indicator sharing](topics.md#indicator-sharing) · **Module** `abuseipdb_report`

Submit one public IP abuse report with selected categories.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/abuseipdb_report.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/abuseipdb_report.md)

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

#### [ArabyBot WhatsApp Notification](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/arabybot.py)

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `arabybot`

Send an event notification to WhatsApp numbers through ArabyBot and the WhatsApp Business API.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/arabybot.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/arabybot.md)

- **features**:
>Set ARABYBOT_SEND_KEY on the module server. The action renders an optional Jinja2 message from selected event metadata and sends it once to each number, as an ordinary text or inside an approved WhatsApp template. WhatsApp delivers an ordinary text only within 24 hours of the recipient's last message to the sending number; a template can be sent at any time.

- **config**:
>{'params': {'recipients': {'type': 'string', 'description': 'Comma-separated WhatsApp numbers with country code, e.g. +33123456789'}, 'message_template': {'type': 'large_string', 'description': 'Plain-text Jinja2 message using the event info, UUID, date and ID', 'value': 'MISP event: {{ Event.info }}\nEvent UUID: {{ Event.uuid }}', 'jinja_supported': True}, 'whatsapp_template': {'type': 'string', 'description': 'Name of an approved WhatsApp template with one body variable, which receives the message. Leave empty to send an ordinary text'}, 'whatsapp_template_language': {'type': 'string', 'description': 'Language code of the WhatsApp template', 'value': 'en'}, 'sender_number': {'type': 'string', 'description': 'Number to send from, when the ArabyBot account has more than one'}}, 'blocking': False, 'support_filters': False, 'expect_misp_core_format': True}

- **input**:
>One MISP event in workflow data.

- **output**:
>Boolean success when the API accepted the message for every number.

- **references**:
> - https://arabybot.com
> - https://arabybot.com/guides/api-send-whatsapp-template?lang=en

- **requirements**:
> - requests
> - An ArabyBot account with a connected WhatsApp number, and its send key

-----

#### [AWS Lambda Reporting Job](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/aws_lambda_report.py)

**Topics** [Automation and workflows](topics.md#automation-and-workflows) · **Module** `aws_lambda_report`

Queue a preconfigured AWS Lambda event reporting function.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/aws_lambda_report.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/aws_lambda_report.md)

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

**Topics** [Endpoint security](topics.md#endpoint-security) · **Module** `binalyze_air_response`

Request containment or approved event-log collection for a single Binalyze AIR asset.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/binalyze_air_response.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/binalyze_air_response.md)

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

**Topics** [Endpoint security](topics.md#endpoint-security) · **Module** `cisco_secure_endpoint_response`

Manage connector isolation, configured group assignment and simple custom detections.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cisco_secure_endpoint_response.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/cisco_secure_endpoint_response.md)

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

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [Domains and WHOIS](topics.md#domains-and-whois), [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `cisco_umbrella_enforcement`

Add a hostname to a Cisco Umbrella block list or remove a MISP-managed entry.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cisco_umbrella_enforcement.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/cisco_umbrella_enforcement.md)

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

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries), [Endpoint security](topics.md#endpoint-security), [Indicator sharing](topics.md#indicator-sharing) · **Module** `cortex_xdr_ioc_publish`

Upload missing Cortex XDR IOC rules from IDS-marked MISP event and object attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xdr_ioc_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/cortex_xdr_ioc_publish.md)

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

**Topics** [Alerts and incidents](topics.md#alerts-and-incidents), [Automation and workflows](topics.md#automation-and-workflows), [Case management](topics.md#case-management) · **Module** `cortex_xsoar_incident_create`

Create a Cortex XSOAR 8 incident with a MISP event reference and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/cortex_xsoar_incident_create.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/cortex_xsoar_incident_create.md)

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

**Topics** [Endpoint security](topics.md#endpoint-security), [Indicator sharing](topics.md#indicator-sharing) · **Module** `crowdstrike_ioc_publish`

<img src=../logos/crowdstrike.png height=60>

Create and renew module-owned Falcon custom IOCs from MISP event and object attributes.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/crowdstrike_ioc_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/crowdstrike_ioc_publish.md)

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

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [DNS and passive DNS](topics.md#dns-and-passive-dns), [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `dns_rpz_update`

Add or remove one NXDOMAIN policy in an administrator-configured DNS Response Policy Zone.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/dns_rpz_update.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/dns_rpz_update.md)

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

**Topics** [Alerts and incidents](topics.md#alerts-and-incidents), [Takedowns](topics.md#takedowns) · **Module** `doppel_alert_takedown`

Create Doppel alerts or explicitly request takedown for an existing alert.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/doppel_alert_takedown.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/doppel_alert_takedown.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `eclecticiq_indicator_publish`

Publish marked indicators from one MISP event to EclecticIQ Intelligence Center.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/eclecticiq_indicator_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/eclecticiq_indicator_publish.md)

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

**Topics** [Alerts and incidents](topics.md#alerts-and-incidents), [Automation and workflows](topics.md#automation-and-workflows) · **Module** `elastic_security_alert_status`

Set an explicit set of Elastic Security detection alerts to a workflow status.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/elastic_security_alert_status.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/elastic_security_alert_status.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `export_sentinel`

Export indicators to Microsoft Sentinel or Microsoft Defender. Requires an existing installation of MISP2Sentinel or MISP2Defender.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/export_sentinel.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/export_sentinel.md)

- **features**:
>The module server must set EXPORT_SENTINEL_VENV and EXPORT_SENTINEL_SCRIPT. Workflow paths are not accepted.

- **config**:
>{'params': {}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [Gatewatcher CTI Exposure Summary](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/gatewatcher_cti_exposure.py)

**Topics** [Data breaches and exposure](topics.md#data-breaches-and-exposure) · **Module** `gatewatcher_cti_exposure`

Summarize Gatewatcher CTI Identity exposure for one configured organization domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/gatewatcher_cti_exposure.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/gatewatcher_cti_exposure.md)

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

**Topics** [Endpoint security](topics.md#endpoint-security) · **Module** `harfanglab_containment`

Request isolation or release and read the reported isolation state for one HarfangLab agent.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/harfanglab_containment.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/harfanglab_containment.md)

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

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `irc`

Send a message to an IRC channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/irc.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/irc.md)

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

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [Endpoint security](topics.md#endpoint-security) · **Module** `jamf_protect_prevent_list`

Create or remove a MISP-managed single-hash prevent list in Jamf Protect.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/jamf_protect_prevent_list.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/jamf_protect_prevent_list.md)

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

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `matrix`

Send a message to an unencrypted Matrix room.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/matrix.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/matrix.md)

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

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `mattermost`

Simplistic module to send message to a Mattermost channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/mattermost.py)]

- **features**:
>

- **config**:
>{'params': {'mattermost_hostname': {'type': 'string', 'description': 'The Mattermost domain or URL', 'value': 'example.mattermost.com'}, 'bot_access_token': {'type': 'string', 'description': 'Access token generated when you created the bot account'}, 'channel_id': {'type': 'string', 'description': 'The channel you added the bot to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [MineMeld LocalDB Indicator Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/minemeld_indicator_publish.py)

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [Indicator sharing](topics.md#indicator-sharing) · **Module** `minemeld_indicator_publish`

Publish one IP, domain or URL indicator to an existing self-hosted MineMeld LocalDB node.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/minemeld_indicator_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/minemeld_indicator_publish.md)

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

**Topics** [Automation and workflows](topics.md#automation-and-workflows) · **Module** `n8n_webhook`

Send selected MISP event attributes to an authenticated n8n Webhook trigger.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/n8n_webhook.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/n8n_webhook.md)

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

**Topics** [Email and phishing](topics.md#email-and-phishing), [Takedowns](topics.md#takedowns), [URLs and web archives](topics.md#urls-and-web-archives) · **Module** `netcraft_takedown`

Submit a reviewed phishing URL to a contracted Netcraft takedown endpoint.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/netcraft_takedown.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/netcraft_takedown.md)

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

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `nextcloud_talk`

Simplistic module to send a message to a Nextcloud talk conversation.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/nextcloud_talk.py)]

- **features**:
>

- **config**:
>{'params': {'nextcloud_baseurl': {'type': 'string', 'description': 'The Nexctloud domain or URL', 'value': 'https://example.nextcloud.org:443'}, 'nextcloud_app_uuid_login': {'type': 'string', 'description': 'The nextcloud username'}, 'app_access_token': {'type': 'string', 'description': 'The nextcloud application token'}, 'nextcloud_conversation_token': {'type': 'string', 'description': 'The token of the conversation the message should be sent to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [OSQuery Pack Publish](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/osquery_pack_publish.py)

**Topics** [Detection rules and queries](topics.md#detection-rules-and-queries), [Endpoint security](topics.md#endpoint-security) · **Module** `osquery_pack_publish`

<img src=../logos/osquery.png height=60>

Publish a MISP query pack to a configured local osquery pack directory.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/osquery_pack_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/osquery_pack_publish.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `qradar_reference_set_publish`

Publish typed MISP indicators to an existing QRadar reference set and explicit domain.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/qradar_reference_set_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/qradar_reference_set_publish.md)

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

**Topics** [Automation and workflows](topics.md#automation-and-workflows), [Case management](topics.md#case-management) · **Module** `redmine_issue_create`

Create a Redmine issue from the selected MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/redmine_issue_create.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/redmine_issue_create.md)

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

**Topics** [Automation and workflows](topics.md#automation-and-workflows), [Case management](topics.md#case-management) · **Module** `request_tracker_ticket`

Find or create a Request Tracker ticket for the selected MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/request_tracker_ticket.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/request_tracker_ticket.md)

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

**Topics** [Endpoint security](topics.md#endpoint-security), [Indicator sharing](topics.md#indicator-sharing) · **Module** `sentinelone_ioc_publish`

Publish MISP event and object indicators to SentinelOne Threat Intelligence with explicit scope.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/sentinelone_ioc_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/sentinelone_ioc_publish.md)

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

**Topics** [Automation and workflows](topics.md#automation-and-workflows) · **Module** `shuffle_workflow_execute`

Start a Shuffle workflow with selected MISP event and object attributes as its JSON execution argument.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/shuffle_workflow_execute.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/shuffle_workflow_execute.md)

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

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `signal`

Send a message to Signal recipients or a group through signal-cli-rest-api.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/signal.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/signal.md)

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

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `slack`

Simplistic module to send messages to a Slack channel.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/slack.py)]

- **features**:
>

- **config**:
>{'params': {'slack_bot_token': {'type': 'string', 'description': 'The Slack bot token generated when you created the bot account'}, 'channel_id': {'type': 'string', 'description': 'The channel ID you want to post messages to'}, 'message_template': {'type': 'large_string', 'description': 'The template to be used to generate the message to be posted', 'value': 'The **template** will be rendered using *Jinja2*!', 'jinja_supported': True}}, 'blocking': False, 'support_filters': True, 'expect_misp_core_format': False}

-----

#### [Splunk ES Notable Status](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/splunk_es_notable_status.py)

**Topics** [Alerts and incidents](topics.md#alerts-and-incidents), [Automation and workflows](topics.md#automation-and-workflows) · **Module** `splunk_es_notable_status`

Set the Incident Review status of explicitly identified Splunk ES notable events.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/splunk_es_notable_status.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/splunk_es_notable_status.md)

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

**Topics** [Messaging and notifications](topics.md#messaging-and-notifications) · **Module** `telegram`

Send a plain-text event notification to a configured Telegram chat.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/telegram.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/telegram.md)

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

**Topics** [Examples and testing](topics.md#examples-and-testing) · **Module** `testaction`

This module is merely a test, always returning true. Triggers on event publishing.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/testaction.py)]

- **features**:
>

- **config**:
>{'params': {'foo': {'type': 'string', 'description': 'blablabla', 'value': 'xyz'}, 'Data extraction path': {'type': 'hash_path', 'description': 'Only post content extracted from this path', 'value': 'Attribute.{n}.AttributeTag.{n}.Tag.name'}}, 'blocking': False, 'support_filters': False, 'expect_misp_core_format': False}

-----

#### [Tines Case Create](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/tines_case_create.py)

**Topics** [Automation and workflows](topics.md#automation-and-workflows), [Case management](topics.md#case-management) · **Module** `tines_case_create`

Create a Tines Cases v2 case with a MISP event reference and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/tines_case_create.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/tines_case_create.md)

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

**Topics** [Automation and workflows](topics.md#automation-and-workflows), [Case management](topics.md#case-management) · **Module** `torq_case_create`

Create a Torq case with a MISP event reference, provenance tags and selected-data counts.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/torq_case_create.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/torq_case_create.md)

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

**Topics** [Domains and WHOIS](topics.md#domains-and-whois) · **Module** `watcher_domain`

Manage event-owned entries in Watcher Legitimate Domains and Website Monitoring.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/watcher_domain.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/watcher_domain.md)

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

**Topics** [Indicator sharing](topics.md#indicator-sharing) · **Module** `wazuh_cdb_publish`

Upload MISP event and object indicators to an explicitly named Wazuh CDB source list.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/wazuh_cdb_publish.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/wazuh_cdb_publish.md)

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

**Topics** [Alerts and incidents](topics.md#alerts-and-incidents), [Takedowns](topics.md#takedowns) · **Module** `zerofox_alert_action`

Close a ZeroFox alert or request a takedown for an existing alert.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/zerofox_alert_action.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/zerofox_alert_action.md)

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

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [Firewalls and access control](topics.md#firewalls-and-access-control) · **Module** `zscaler_zia_block`

Stage one incremental ZIA ATP denylist or custom block-category change using OneAPI.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/action_mod/zscaler_zia_block.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/action_mod/zscaler_zia_block.md)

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
