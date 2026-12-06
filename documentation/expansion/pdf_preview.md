# PDF Page Preview

Install Poppler's `pdftoppm` on the module server and expand an existing PDF
attachment. The module renders locally and returns linked `image` objects
with JPEG attachments. These inherit any observation dates carried by the
source attribute.

Rendering defaults to the first five pages. Use `max_pages` to choose
1–10 pages and `max_dimension` to choose the longest edge in pixels.
The default edge is 1200 pixels and the supported range is 320–2000.
The input limit is 20 MiB, the total preview limit is 16 MiB, and rendering
has a 30-second timeout.
