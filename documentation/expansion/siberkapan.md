# SiberKapan

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation)

Look up an IP address, a domain, a hostname or a URL in [SiberKapan](https://siberkapan.org), a threat intelligence platform based in Turkey. IP indicators come only from SiberKapan's own sensors (honeypots, Fail2ban, nginx and web sensors). Domain indicators come from SiberKapan's own phishing detection (Certificate Transparency monitoring, mostly brands operating in Turkey) and from the public USOM list of the Turkish national CERT. SiberKapan is also available as a MISP default feed.

The module works as both a hover and an expansion module. It queries the public SiberKapan API, so no API key and no extra Python requirements are needed.

Supported attribute types are `ip-src`, `ip-dst`, `ip-src|port`, `ip-dst|port`, `domain`, `hostname`, `domain|ip` and `url`. For the `|port` types only the IP part is used, and for `domain|ip` only the domain part is used. For a URL, the module extracts the hostname locally and sends only the hostname, never the path, query string or credentials of the URL.

## Output

### IP addresses

The module returns text values describing the SiberKapan record for the IP address.

- Threat score (0-100).
- Background noise score (0-100) and class, computed over the last 90 days.
  - `mass scanning` means the IP hits many sensors and ports indiscriminately.
  - `focused` means the activity is concentrated on a single SiberKapan sensor. This does not by itself prove a targeted attack.
  - `opportunistic` covers everything in between.
- Breadth of activity, as the number of sensors, ports and active days.
- Observed attack types and the sensor types that reported the IP.
- First and last seen dates, ASN and country.
- A link to the IP detail page on siberkapan.org.

### Domains, hostnames and URLs

The module returns one text value per matching SiberKapan domain record.

- The listed indicator and whether it matches the queried host exactly or is a parent domain of it. For example `login.example.test` matches a record for `example.test` as a parent domain match.
- The category, such as phishing, financial phishing or malware distribution, and the criticality level.
- The origin of the record, either SiberKapan's own detection or USOM (Turkish national CERT).
- Whether the domain resolved in SiberKapan's last DNS check, and first and last seen dates.
- A link to the SiberKapan phishing feed page.

When the attribute has a UUID, the observation window of the annotation spans the earliest first seen and the latest last seen date of all matches.

## Errors and limits

- If the IP or domain is not listed in SiberKapan, the module returns a single text value saying so. Not being listed does not mean it is safe.
- Values that SiberKapan cannot parse as a domain, hostname or URL are returned as a module error.
- Network errors and unexpected HTTP status codes are returned as module errors so they appear in the MISP interface.
- Requests time out after 10 seconds.
- The module sends the queried IP address, domain or hostname (for a URL, only its hostname) to siberkapan.org, so `data-source` is set to `external`.

## Verification

`tests/test_siberkapan.py` exercises the handler with mocked HTTP responses for a listed IP, an unlisted IP, the `ip-dst|port` input format, a listed hostname with exact and parent domain matches, an unlisted domain, the `url` and `domain|ip` input formats (only the hostname of a URL is sent), a URL without a hostname, an unparsable domain, a missing value and a network error. No real network calls are made.
