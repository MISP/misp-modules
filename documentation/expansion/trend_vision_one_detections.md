# TrendAI Vision One Detections

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security), [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation)

Find Vision One detections by host name, file hash or detection UUID. Run `trend_vision_one_detections` on `hostname`, `sha1`, `sha256`, `uuid` attributes.

Links each detection report to the detected file and signature when present. SHA-1 and SHA-256 searches target the primary file hash fields. Each result must match the input exactly.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/search/detections`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

Hostname searches match either `endpointHostName` or `hostName` exactly, ignoring case. The report prefers `endpointHostName` because `hostName` can also identify the host in a URL.

Use the event UUID for a UUID lookup. The server applies its default search time range. Explicit firstSeen and lastSeen fields, including millisecond strings, take precedence over the detection event time.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests are limited to ten pages and 1,000 records. Exceeding either limit returns an error. Empty searches return a linked annotation. An annotation flags incomplete searches when the final progress rate is below 100 percent.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/v1-events-to-elasticsearch) · [Log schema](https://github.com/trendmicro/tm-v1-schema/blob/main/doc/Detections.yaml)
