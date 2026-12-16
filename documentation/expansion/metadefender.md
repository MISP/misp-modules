# OPSWAT MetaDefender

**Topics** [File and media analysis](../mkdocs/topics.md#file-and-media-analysis), [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation)

Use the [Cloud API](https://www.opswat.com/docs/mdcloud/metadefender-cloud-api-v4/ref)
or [Core API](https://www.opswat.com/docs/mdcore/operating) to retrieve scan
reports by MD5, SHA-1, SHA-256 or a data ID supplied in a `text` attribute.
IP, domain and URL reputation lookups are available in Cloud mode.

Set `apikey` to the key for the selected `backend`. The default is `cloud`.
For `core`, set `MISP_METADEFENDER_CORE_URL` to the HTTPS API root on the
module server. Report and file objects are linked to the source attribute.
Native observation bounds on a report come from the provider's recorded scan
start time when available.

Set `submit=true` to send an attachment up to 20 MiB for scanning. The module
returns a data ID receipt for a later report lookup. In Cloud mode
`cloud_sample_sharing` defaults to `false` and sends `samplesharing: 0`.
Private scanning requires a key with that entitlement. The provider's
account settings control retention and report visibility.

Run `pytest tests/test_metadefender.py` for mocked Cloud and Core API tests.
