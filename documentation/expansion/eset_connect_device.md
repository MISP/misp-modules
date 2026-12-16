# ESET Connect Device

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a managed device by device UUID, system hostname or primary local IP address. Run `eset_connect_device` on `uuid`, `hostname`, `ip-src`, `ip-dst` attributes.

Uses exact hostname or local address filters and includes the operating system, public address and device status when available. Returns device objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca, jpn). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

Maps the last device synchronization (`lastSyncTime`) to `last_seen`. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The module sends the attribute value to the regional ESET device-management API. List requests follow up to ten pages of 100 records. If more pages remain, the lookup returns an error. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/device_management_v1_devices_get.html)
