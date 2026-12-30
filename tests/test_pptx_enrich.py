import io
import json
from base64 import b64encode

import pytest

pptx = pytest.importorskip("pptx")

from misp_modules.modules.expansion import pptx_enrich

BOX = (0, 0, 914400, 914400)


def _run(fill):
    presentation = pptx.Presentation()
    slide = presentation.slides.add_slide(presentation.slide_layouts[6])
    fill(slide.shapes)
    output = io.BytesIO()
    presentation.save(output)
    query = {"attachment": "test.pptx", "data": b64encode(output.getvalue()).decode()}
    return pptx_enrich.handler(json.dumps(query))["results"][0]["values"]


def test_text_box():
    assert _run(lambda shapes: setattr(shapes.add_textbox(*BOX).text_frame, "text", "pptx test")) == "\npptx test"


def test_table_cells():
    def fill(shapes):
        table = shapes.add_table(1, 2, *BOX).table
        table.cell(0, 0).text = "192.0.2.1"
        table.cell(0, 1).text = "malware.example.com"

    assert _run(fill) == "\n192.0.2.1\nmalware.example.com"


def test_grouped_shapes():
    def fill(shapes):
        shapes.add_group_shape().shapes.add_textbox(*BOX).text_frame.text = "grouped.example.com"

    assert _run(fill) == "\ngrouped.example.com"
