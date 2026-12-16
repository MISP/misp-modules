# ESET Connect Incident

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve an ESET incident by UUID. Run `eset_connect_incident` on `uuid` attributes.

Maps the incident name, severity, status and description and preserves ATT&CK technique IDs, affected asset IDs and indicator UUIDs in the incident context. Returns incident objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca, jpn). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

Maps explicit observation bounds to the incident and its attributes. Incident creation and update timestamps describe case management and are excluded from sightings.

The module sends the attribute value to the regional ESET incident-management API. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_get.html)
