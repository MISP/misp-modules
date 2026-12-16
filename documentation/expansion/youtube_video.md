# YouTube Video Metadata

**Topics** [File and media analysis](../mkdocs/topics.md#file-and-media-analysis), [Identity and OSINT](../mkdocs/topics.md#identity-and-osint)

Look up a supplied YouTube video link using the YouTube Data API.

Run the `youtube_video` expansion on `url`, `link` attributes. Configure `apikey` before use. Extracts one video ID from a watch or youtu.be URL. No tracking parameters, video files or viewer information are requested. Publication is recorded as creation-date, separate from observations. Follow the YouTube API retention and refresh rules when storing results.

Returns an annotation containing the video title and available publication time. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://developers.google.com/youtube/v3/docs/videos/list)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
