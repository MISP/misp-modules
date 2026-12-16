# TrendAI Vision One Email Activity

**Topics** [Email and phishing](../mkdocs/topics.md#email-and-phishing), [URLs and web archives](../mkdocs/topics.md#urls-and-web-archives)

Find Vision One email activity by sender, recipient, Message-ID or destination URL. Run `trend_vision_one_email` on `email-src`, `email-dst`, `email-message-id`, `url` attributes.

Checks the exact value in each matching message. Real links become URL objects linked to the email. Results omit message bodies, raw headers and mailbox identifiers.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/search/emailActivities`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

URL searches use mailUrlsRealLink and transmit the complete URL to Vision One. The server applies its default activity time range. The event timestamp supplies a point observation when explicit bounds are absent. Review message subjects and addresses before sharing.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests are limited to ten pages and 1,000 records. Exceeding either limit returns an error. Empty searches return a linked annotation. An annotation flags incomplete searches when the final progress rate is below 100 percent.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response) · [Log schema](https://github.com/trendmicro/tm-v1-schema/blob/main/doc/Email%20Activity%20Data.yaml) · [API examples](https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/search)
