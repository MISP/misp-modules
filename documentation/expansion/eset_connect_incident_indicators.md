# ESET Connect Incident Indicators

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management), [Endpoint security](../mkdocs/topics.md#endpoint-security)

List indicators associated with an ESET incident by incident UUID. Run `eset_connect_incident_indicators` on `uuid` attributes.

Requests the full indicator view and links event reports to file, URL, network and threat intelligence evidence. Returns edr-report, file, url and ip-port objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca, jpn). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

Maps each `threat.indicator` and `threat.enrichments[].indicator` window independently using `first_seen` and `last_seen`. The event and its direct observables use `@timestamp` as a point observation when explicit bounds are absent. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The module sends the attribute value to the regional ESET incident-management API. List requests follow up to ten pages of 100 records. If more pages remain, the lookup returns an error. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_indicators_get.html)
