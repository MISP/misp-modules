# CrowdStrike Falcon Intelligence Reports

**Topics** [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Enable `crowdstrike_report` and configure `api_id` with the OAuth2 client ID and `apikey` with the client secret. Grant **Reports (Falcon Intelligence) Read**.

Run the expansion on a `text`, `threat-actor`, `malware-type` or `campaign-name` attribute. [QueryIntelReportEntities](https://developer.crowdstrike.com/api-reference/collections/intel/#queryintelreportentities) searches across fields. The module sends the attribute value to Falcon and returns up to ten matches without downloading attachments.

Each `report` references the source and includes the available title, summary, link and type. A `mentions` reference connects each report to the `intrusion-set` and `malware` objects named in that report. A mention alone does not establish attribution.

Report creation and modification dates appear in the report comment. Native `first_seen` and `last_seen` come only from the corresponding source record. Linked objects retain their own dates. Derived attributes have `to_ids=false`. Review your intelligence sharing terms before distributing summaries.
