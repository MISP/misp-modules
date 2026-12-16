# ESET Connect Quarantined Object

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up quarantined items by object UUID or exact email Message-ID. Run `eset_connect_quarantine` on `uuid`, `email-message-id` attributes.

Reads email metadata and file or attachment hashes. It excludes message bodies and headers and never downloads or releases content. Returns email and file objects.

## Configuration

Set `region` to the location of your ESET server (eu, de, us, ca). Configure `username` and `password` for a dedicated ESET API user with read access to these records. Alternatively, supply a short-lived `access_token` without the Bearer prefix. A configured token takes precedence and must be replaced when it expires.

## Results

Uses `quarantineTime` as a point observation unless the record supplies explicit bounds. The module writes observation times to the objects and their attributes. Missing bounds stay unset.

The module sends the attribute value to the regional ESET quarantine-management API. List requests follow up to ten pages of 100 records. If more pages remain, the lookup returns an error. Empty searches return a linked annotation. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[ESET Connect](https://help.eset.com/protect_cloud/en-US/eset_connect.html) · [API reference](https://help.eset.com/eset_connect/en-US/quarantine_management_v1_quarantined-objects_objectUuid_get.html)
