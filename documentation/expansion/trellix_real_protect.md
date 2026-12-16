# Trellix Real Protect Samples

**Topics** [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation)

Find samples associated with a file MD5 in Real Protect. Run `trellix_real_protect` on `md5` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. Grant the client `rp.gen.r`.

Returns distinct related hashes from up to four pages of 25 samples. Excludes the input hash and uses the API default lookback. Returns file objects.

Each sample supplies its own `lastseen` ISO timestamp. The query lookback does not establish a first observation. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/realprotect/yaml/samples.yaml)
