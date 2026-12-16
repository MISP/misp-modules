# ESET Connect Executable

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up an ESET Inspect executable by UUID. Run `eset_connect_executable` on `uuid` attributes.

Returns the filename, hashes, size and blocking state and links the file to its application, version and developer. Returns file and software objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca, jpn). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

Uses `firstOccurTime` and `lastExecuteTime` for the monitored network. A separate LiveGrid annotation records the global first sighting and reputation when available. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The module sends the attribute value to the regional ESET application-management API. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/application_management_v1_executables_executableUuid_get.html)
