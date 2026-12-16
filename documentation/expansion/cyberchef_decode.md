# CyberChef Decode

**Topics** [Data conversion and reporting](../mkdocs/topics.md#data-conversion-and-reporting)

Expand a text attribute with the three decoding operations available in
the Cortex CyberChef analyzer. The conversion runs locally in the module
server and returns an existing `annotation` object linked to the source.

Set `encoding` to `base64` (default), `hex`, or `charcode`. Standard Base64
allows whitespace and requires valid padding. Hex accepts whitespace
between bytes. `charcode` accepts decimal UTF-16 code units separated by
spaces or commas, including valid surrogate pairs. The input limit is
65,536 characters.

Printable UTF-8 text is stored in the annotation. Binary output is retained
as an attachment without enabling correlation or IDS export. The annotation
inherits any native observation dates from the source attribute.

Run `pytest tests/test_cyberchef_decode.py` to test text, binary and invalid inputs.
