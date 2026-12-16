# Carbon Black EDR Binary

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security), [File and media analysis](../mkdocs/topics.md#file-and-media-analysis)

Retrieve on-premises Carbon Black EDR binary metadata by MD5. Run `carbonblack_edr_binary` on `md5` attributes.

## Configuration

Set `MISP_CARBONBLACK_EDR_URL` in the misp-modules service environment to the on-premises HTTPS origin, for example `https://edr.example.org`. For a private CA, configure `REQUESTS_CA_BUNDLE` with a trusted CA bundle. Set `api_token` in MISP to an EDR API token with read access to `GET /api/v1/binary/{md5}/summary`.

## Results

Checks the returned MD5 and extracts the first observed basename and original size into a file object. Only the summary endpoint is read. No executable is downloaded.

Use a 32-character MD5. The module falls back to the original filename when no observed path is present. The server ingestion timestamp is recorded as first seen.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/) · [Authentication](https://developer.carbonblack.com/reference/enterprise-response/authentication/)
