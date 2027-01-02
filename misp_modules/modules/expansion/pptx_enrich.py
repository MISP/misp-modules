import binascii
import io
import json

import numpy as np
from pptx import Presentation

misperrors = {"error": "Error"}
mispattributes = {
    "topics": ["File and media analysis"],
    "input": ["attachment"],
    "output": ["freetext", "text"],
    "objects": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "0.1",
    "author": "Sascha Rommelfangen",
    "description": "Module to extract freetext from a .pptx document.",
    "module-type": ["expansion"],
    "name": "PPTX Enrich",
    "logo": "pptx.png",
    "requirements": ["pptx: Python library to read PowerPoint files."],
    "features": (
        "The module reads the text contained in a .pptx document. The result is passed to the freetext import parser so"
        " IoCs can be extracted out of it."
    ),
    "references": [],
    "input": "Attachment attribute containing a .pptx document.",
    "output": "Text and freetext parsed from the document.",
}

moduleconfig = []


def _shape_texts(shapes):
    for shape in shapes:
        if hasattr(shape, "shapes"):
            yield from _shape_texts(shape.shapes)
        elif shape.has_table:
            for cell in shape.table.iter_cells():
                yield cell.text
        elif hasattr(shape, "text"):
            yield shape.text


def handler(q=False):
    if q is False:
        return False
    q = json.loads(q)
    filename = q["attachment"]
    try:
        pptx_array = np.frombuffer(binascii.a2b_base64(q["data"]), np.uint8)
    except Exception as e:
        print(e)
        err = "Couldn't fetch attachment (JSON 'data' is empty). Are you using the 'Query enrichment' action?"
        misperrors["error"] = err
        print(err)
        return misperrors

    ppt_content = ""
    ppt_file = io.BytesIO(pptx_array)
    try:
        ppt = Presentation(ppt_file)
        for slide in ppt.slides:
            for text in _shape_texts(slide.shapes):
                print(text)
                ppt_content = ppt_content + "\n" + text
        return {
            "results": [
                {
                    "types": ["freetext"],
                    "values": ppt_content,
                    "comment": ".pptx-to-text from file " + filename,
                },
                {
                    "types": ["text"],
                    "values": ppt_content,
                    "comment": ".pptx-to-text from file " + filename,
                },
            ]
        }
    except Exception as e:
        print(e)
        err = "Couldn't analyze file as .pptx. Error was: " + str(e)
        misperrors["error"] = err
        return misperrors


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
