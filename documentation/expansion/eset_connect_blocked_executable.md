# ESET Connect Blocked Executable

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a blocked executable by UUID. Run `eset_connect_blocked_executable` on `uuid` attributes.

Reads the block record, hashes and application name. It never changes a blocking scope. Returns file objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca, jpn). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

The file uses the global ESET LiveGrid `firstOccurTime` as `first_seen` when available. This is a global sighting. The API does not provide the time of the blocking decision. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The module sends the attribute value to the regional ESET application-control API. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/application_control_v1_blocked-executables_executableUuid_get.html)
