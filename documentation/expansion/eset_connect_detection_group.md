# ESET Connect Detection Group

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve an ESET detection group by UUID. Run `eset_connect_detection_group` on `uuid` attributes.

Links the detection report to the scanned file and URL when available. Includes group size, resolved count and occurrence UUIDs. Returns edr-report, file and url objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca, jpn). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

Uses the reported `occurTime` as a single observation for both bounds unless explicit sightings are supplied. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The module sends the attribute value to the regional ESET incident-management API. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/incident_management_v2_detection-groups_detectionGroupUuid_get.html)
