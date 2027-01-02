import base64
import json
from unittest.mock import patch

import pytest

from misp_modules.modules.export_mod import pdfexport


def export(*names):
    events = [{"Event": {"info": name, "date": "2027-01-01"}} for name in names]
    with patch.object(pdfexport.reportlab_generator, "convert_event_in_pdf_buffer") as convert:
        convert.side_effect = lambda event, config: event.info.encode()
        return pdfexport.handler(json.dumps({"module": "pdfexport", "data": events}))


def test_one_event():
    result = export("first")
    assert base64.b64decode(result["data"]) == b"first"


@pytest.mark.parametrize("names", [("first", "second"), ("first", "second", "third")])
def test_several_events_are_refused(names):
    result = export(*names)
    assert list(result) == ["error"]
    assert str(len(names)) in result["error"]


def test_no_event_is_refused():
    assert list(export()) == ["error"]
