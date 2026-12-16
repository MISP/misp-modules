# ESET Connect Installed Applications

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

List applications reported by ESET for a device UUID. Run `eset_connect_applications` on `uuid` attributes.

Returns one software object per reported application with its publisher and version. Coverage depends on what the device reports. Returns software objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca, jpn). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

The inventory has no documented sighting dates. Explicit observation bounds are preserved when supplied.

The module sends the attribute value to the regional ESET device-management API. List requests follow up to ten pages of 100 records. If more pages remain, the lookup returns an error. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/device_management_v1_devices_deviceUuid_applications_get.html)
