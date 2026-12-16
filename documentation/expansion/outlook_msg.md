# Outlook MSG Attachment Analysis

**Topics** [Digital forensics](../mkdocs/topics.md#digital-forensics), [Email and phishing](../mkdocs/topics.md#email-and-phishing)

Expand an existing Outlook MSG attachment in MISP. The expansion uses the
same parser as Email Import to extract headers, body and attachments.
The original MSG stays available in the linked email object. Enable
`extract_urls` for body URLs, `remove_subject_markers` for common
reply and forward prefixes, and `extract_forwarded_emails` for partial
inline forwards. All three are disabled by default.

The analysis runs locally and accepts up to 20 MiB. The email object carries
the source attachment's first and last observation times where supplied.
The parser preserves the message's reported send date as email metadata.
