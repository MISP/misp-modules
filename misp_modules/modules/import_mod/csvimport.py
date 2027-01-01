import base64
import binascii
import csv
import io

from pymisp import MISPEvent, MISPObject, NewAttributeError

moduleinfo = {
    "version": "0.3",
    "author": "Christian Studer",
    "module-type": ["import"],
    "name": "CSV Import",
    "description": "Import MISP attributes from base64-encoded UTF-8 CSV contents.",
    "requirements": ["PyMISP"],
    "features": (
        "In order to parse data from a csv file, a header is required to let the module know which column is matching"
        " with known attribute fields / MISP types.\n\nThis header either comes from the csv file itself or is part of"
        " the configuration of the module and should be filled out in MISP plugin settings, each field separated by"
        " COMMAS. Fields that do not match with any type known in MISP or are not MISP attribute fields should be"
        " ignored in import, using a space or simply nothing between two separators (example: 'ip-src, , comment,"
        " ').\n\nIf the csv file already contains a header that does not start by a '#', you should tick the checkbox"
        " 'has_header' to avoid importing it and have potential issues. You can also redefine the header even if it is"
        " already contained in the file, by following the rules for headers explained earlier. One reason why you would"
        " redefine a header is for instance when you want to skip some fields, or some fields are not valid types."
        "\n\nFor REST API requests, put the base64-encoded UTF-8 CSV contents in data; file is not a server-side"
        " path to read. See the [REST API"
        " guide](https://github.com/MISP/misp-modules/blob/main/documentation/import_mod/csvimport.md)."
    ),
    "references": [
        "https://tools.ietf.org/html/rfc4180",
        "https://tools.ietf.org/html/rfc7111",
    ],
    "input": "Base64-encoded UTF-8 CSV contents in the JSON data field.",
    "output": "MISP Event attributes",
    "logo": "",
}
moduleconfig = []
userConfig = {
    "header": {
        "type": "String",
        "message": (
            "Define the header of the csv file, with types (included in MISP attribute types or attribute fields)"
            " separated by commas.\nFor fields that do not match these types or that you want to skip, please use space"
            " or simply nothing between commas.\nFor instance: ip-src,domain, ,timestamp"
        ),
    },
    "has_header": {
        "type": "Boolean",
        "message": (
            "Tick this box ONLY if there is a header line, NOT COMMENTED, and all the fields of this header are"
            " respecting the recommendations above."
        ),
    },
    "special_delimiter": {
        "type": "String",
        "message": (
            'IF THE DELIMITERS ARE NOT COMMAS, please specify which ones are used (for instance: ";", "|", "/", "\t"'
            " for tabs, etc)."
        ),
    },
}
mispattributes = {
    "topics": ["Data conversion and reporting"],
    "userConfig": userConfig,
    "inputSource": ["file"],
    "format": "misp_standard",
}

misp_standard_csv_header = [
    "uuid",
    "event_id",
    "category",
    "type",
    "value",
    "comment",
    "to_ids",
    "date",
    "object_relation",
    "attribute_tag",
    "object_uuid",
    "object_name",
    "object_meta_category",
]
misp_context_additional_fields = [
    "event_info",
    "event_member_org",
    "event_source_org",
    "event_distribution",
    "event_threat_level_id",
    "event_analysis",
    "event_date",
    "event_tag",
    "event_timestamp",
]
misp_extended_csv_header = misp_standard_csv_header + misp_context_additional_fields


class CsvParser:
    def __init__(self, header, has_header, delimiter, data, from_misp, MISPtypes, categories):
        self.misp_event = MISPEvent()
        self.header = header
        self.has_header = has_header
        self.delimiter = delimiter
        self.data = data
        self.from_misp = from_misp
        self.MISPtypes = MISPtypes
        self.categories = categories
        self.fields_number = len(self.header)
        self.__score_mapping = {
            0: self.__create_standard_attribute,
            1: self.__create_attribute_with_ids,
            2: self.__create_attribute_with_tags,
            3: self.__create_attribute_with_ids_and_tags,
            4: self.__create_attribute_check_category,
            5: self.__create_attribute_check_category_and_ids,
            6: self.__create_attribute_check_category_and_tags,
            7: self.__create_attribute_check_category_with_ids_and_tags,
        }

    def parse_csv(self):
        if self.from_misp:
            if self.header == misp_standard_csv_header:
                self.__parse_misp_csv()
            else:
                attribute_fields = misp_standard_csv_header[:1] + misp_standard_csv_header[2:10]
                object_fields = ["object_id"] + misp_standard_csv_header[10:]
                attribute_indexes = []
                object_indexes = []
                for i in range(len(self.header)):
                    if self.header[i] in attribute_fields:
                        attribute_indexes.append(i)
                    elif self.header[i] in object_fields:
                        object_indexes.append(i)
                if object_indexes:
                    if (
                        not any(field in self.header for field in ("object_uuid", "object_id"))
                        or "object_name" not in self.header
                    ):
                        for line in self.data:
                            for index in object_indexes:
                                if line[index].strip():
                                    return {
                                        "error": (
                                            "It is not possible to import MISP objects from your csv file if you do not"
                                            " specify any object identifier and object name to separate each object"
                                            " from each other."
                                        )
                                    }
                    if "object_relation" not in self.header:
                        return {
                            "error": (
                                "In order to import MISP objects, an object relation for each attribute contained in an"
                                " object is required."
                            )
                        }
                self.__build_misp_event(attribute_indexes, object_indexes)
        else:
            attribute_fields = misp_standard_csv_header[:1] + misp_standard_csv_header[2:9]
            attribute_indexes = []
            types_indexes = []
            for i in range(len(self.header)):
                if self.header[i] in attribute_fields:
                    attribute_indexes.append(i)
                elif self.header[i] in self.MISPtypes:
                    types_indexes.append(i)
            self.__parse_external_csv(attribute_indexes, types_indexes)
        self.__finalize_results()
        return {"success": 1}

    ################################################################################
    #                      Parsing csv data with MISP fields,                      #
    #                             but a custom header                              #
    ################################################################################

    def __build_misp_event(self, attribute_indexes, object_indexes):
        score = self.__get_score()
        if object_indexes:
            objects = {}
            id_name = "object_id" if "object_id" in self.header else "object_uuid"
            object_id_index = self.header.index(id_name)
            name_index = self.header.index("object_name")
            for line in self.data:
                attribute = self.__score_mapping[score](line, attribute_indexes)
                object_id = line[object_id_index]
                if object_id and "object_relation" in attribute:
                    self.__add_object_attribute(objects, object_id, line[name_index], attribute)
                else:
                    self.__add_event_attribute(attribute)
            for object_id, misp_object in objects.items():
                if id_name == "object_uuid":
                    misp_object.uuid = object_id
                self.misp_event.add_object(**misp_object)
        else:
            for line in self.data:
                attribute = self.__score_mapping[score](line, attribute_indexes)
                self.__add_event_attribute(attribute)

    ################################################################################
    #               Parsing csv data containing fields that are not                #
    #                  MISP attributes or objects standard fields                  #
    #                    (but should be MISP attribute types!!)                    #
    ################################################################################

    def __parse_external_csv(self, attribute_indexes, types_indexes):
        score = self.__get_score()
        if attribute_indexes:
            for line in self.data:
                base_attribute = self.__score_mapping[score](line, attribute_indexes)
                for index in types_indexes:
                    if not line[index]:
                        continue
                    attribute = {"type": self.header[index], "value": line[index]}
                    attribute.update(base_attribute)
                    self.misp_event.add_attribute(**attribute)
        else:
            for line in self.data:
                for index in types_indexes:
                    if not line[index]:
                        continue
                    self.misp_event.add_attribute(**{"type": self.header[index], "value": line[index]})

    ################################################################################
    #                       Parsing standard MISP csv format                       #
    ################################################################################

    def __parse_misp_csv(self):
        objects = {}
        attribute_fields = self.header[:1] + self.header[2:8]
        for line in self.data:
            (
                a_uuid,
                _,
                category,
                _type,
                value,
                comment,
                ids,
                timestamp,
                relation,
                tag,
                o_uuid,
                name,
                _,
            ) = line[: self.fields_number]
            attribute = {
                t: v.strip('"')
                for t, v in zip(
                    attribute_fields,
                    (a_uuid, category, _type, value, comment, ids, timestamp),
                )
                if v.strip('"')
            }
            attribute["to_ids"] = attribute.get("to_ids") == "1"
            if tag:
                attribute["Tag"] = [{"name": t.strip()} for t in tag.split(",")]
            if relation and (o_uuid or name):
                attribute["object_relation"] = relation
                self.__add_object_attribute(objects, o_uuid, name, attribute)
            else:
                self.__add_event_attribute(attribute)
        for uuid, misp_object in objects.items():
            misp_object.uuid = uuid
            self.misp_event.add_object(**misp_object)

    ################################################################################
    #                              Utility functions                               #
    ################################################################################

    def __add_event_attribute(self, attribute):
        if "type" in attribute and "value" in attribute:
            self.misp_event.add_attribute(**attribute)

    @staticmethod
    def __add_object_attribute(objects, object_id, name, attribute):
        if "value" not in attribute:
            return
        misp_object = objects[object_id] if object_id in objects else MISPObject(name)
        try:
            misp_object.add_attribute(**attribute)
        except NewAttributeError:
            # Without a type, PyMISP uses the one from the object template, and raises if there is none
            if "type" in attribute:
                raise
            return
        objects[object_id] = misp_object

    def __create_attribute_check_category(self, line, indexes):
        attribute = self.__create_standard_attribute(line, indexes)
        self.__check_category(attribute)
        return attribute

    def __create_attribute_check_category_and_ids(self, line, indexes):
        attribute = self.__create_attribute_with_ids(line, indexes)
        self.__check_category(attribute)
        return attribute

    def __create_attribute_check_category_and_tags(self, line, indexes):
        attribute = self.__create_attribute_with_tags(line, indexes)
        self.__check_category(attribute)
        return attribute

    def __create_attribute_check_category_with_ids_and_tags(self, line, indexes):
        attribute = self.__create_attribute_with_ids_and_tags(line, indexes)
        self.__check_category(attribute)
        return attribute

    def __create_attribute_with_ids(self, line, indexes):
        attribute = self.__create_standard_attribute(line, indexes)
        self.__deal_with_ids(attribute)
        return attribute

    def __create_attribute_with_ids_and_tags(self, line, indexes):
        attribute = self.__create_standard_attribute(line, indexes)
        self.__deal_with_ids(attribute)
        self.__deal_with_tags(attribute)
        return attribute

    def __create_attribute_with_tags(self, line, indexes):
        attribute = self.__create_standard_attribute(line, indexes)
        self.__deal_with_tags(attribute)
        return attribute

    def __create_standard_attribute(self, line, indexes):
        return {self.header[index]: line[index] for index in indexes if line[index]}

    def __check_category(self, attribute):
        if "category" not in attribute:
            return
        category = attribute["category"]
        if category in self.categories:
            return
        if category.capitalize() in self.categories:
            attribute["category"] = category.capitalize()
            return
        del attribute["category"]

    @staticmethod
    def __deal_with_ids(attribute):
        if "to_ids" in attribute:
            attribute["to_ids"] = attribute["to_ids"] == "1"

    @staticmethod
    def __deal_with_tags(attribute):
        if "attribute_tag" in attribute:
            attribute["Tag"] = [{"name": tag.strip()} for tag in attribute.pop("attribute_tag").split(",")]

    def __get_score(self):
        score = 1 if "to_ids" in self.header else 0
        if "attribute_tag" in self.header:
            score += 2
        if "category" in self.header:
            score += 4
        return score

    def __finalize_results(self):
        event = self.misp_event.to_dict()
        self.results = {key: event[key] for key in ("Attribute", "Object") if (key in event and event[key])}


def __any_mandatory_misp_field(header):
    return any(field in header for field in ("type", "value"))


def __special_parsing(data, delimiter):
    if len(delimiter) == 1:
        lines = csv.reader(io.StringIO(data), delimiter=delimiter)
    else:
        # csv only supports single-character delimiters
        lines = (line.split(delimiter) for line in data.splitlines() if line.strip())
    return list(tuple(part.strip() for part in line) for line in lines if line and not line[0].startswith("#"))


def __standard_parsing(data):
    return list(
        tuple(part.strip() for part in line)
        for line in csv.reader(io.TextIOWrapper(io.BytesIO(data.encode()), encoding="utf-8"))
        if line and not line[0].startswith("#")
    )


def dict_handler(request: dict):
    if not isinstance(request, dict):
        return {"error": "The CSV import request must be a JSON object."}
    encoded = request.get("data")
    if not isinstance(encoded, str) or not encoded.strip():
        return {
            "error": (
                "Missing CSV data: set 'data' to the base64-encoded UTF-8 CSV contents."
                " The 'file' field is not a server-side file path to read."
            )
        }
    try:
        # Accept line-wrapped base64 while rejecting non-base64 characters.
        content = base64.b64decode("".join(encoded.split()), validate=True)
    except (binascii.Error, ValueError):
        return {"error": "CSV data is not valid base64; encode the UTF-8 file contents into 'data'."}
    try:
        data = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return {"error": "Input is not valid UTF-8"}
    if not data.strip():
        return {"error": "CSV input contains no data rows."}
    config = request.get("config")
    if config is None:
        config = {}
    if not isinstance(config, dict):
        return {"error": "CSV import config must be a JSON object."}
    has_header = config.get("has_header")
    if has_header not in (None, "", "0", "1", 0, 1, False, True):
        return {"error": "has_header must be a boolean, 0 or 1."}
    has_header = has_header in ("1", 1, True)
    header = config.get("header")
    if header is None:
        header = ""
    if not isinstance(header, str):
        return {"error": "The CSV header configuration must be a comma-separated string."}
    header = header.split(",") if header.strip() else []
    delimiter = config.get("special_delimiter")
    if delimiter is None or delimiter == "":
        delimiter = ","
    if not isinstance(delimiter, str) or "\n" in delimiter or "\r" in delimiter:
        return {"error": "special_delimiter must be a string without line breaks."}
    try:
        data = __standard_parsing(data) if delimiter == "," else __special_parsing(data, delimiter)
    except csv.Error:
        return {"error": "Input could not be parsed as CSV with the configured delimiter."}
    if not data:
        return {"error": "CSV input contains no data rows."}
    if not header:
        if has_header:
            header = data.pop(0)
        else:
            return {
                "error": (
                    "Configuration error. Provide a header or use the one within the csv file and tick the checkbox"
                    " 'Has_header'."
                )
            }
    else:
        header = [h.strip() for h in header]
        if has_header:
            del data[0]
    if not data:
        return {"error": "CSV input contains no data rows."}
    if header == misp_standard_csv_header or header == misp_extended_csv_header:
        header = misp_standard_csv_header

    description = MISPEvent().describe_types
    misp_types = description["types"]
    for h in header:
        if not any(
            (
                h in misp_types,
                h in misp_extended_csv_header,
                h in ("", " ", "_", "object_id"),
            )
        ):
            return {
                "error": (
                    "Wrong header field: {}. Please use a header value that can be recognized by MISP (or alternatively"
                    " skip it using a whitespace).".format(h)
                )
            }
    from_misp = all(h in misp_extended_csv_header or h in ("", " ", "_", "object_id") for h in header)
    if from_misp:
        # The type can only be left out for objects, when their template provides it
        if "value" not in header or not ("type" in header or "object_name" in header):
            return {
                "error": "Please make sure the data you try to import can be identified with a type/value combinaison."
            }
    else:
        if __any_mandatory_misp_field(header):
            wrong_types = tuple(wrong_type for wrong_type in ("type", "value") if wrong_type in header)
            return {
                "error": (
                    "Error with the following header: {}. It contains the following field(s): {}, which is(are) already"
                    " provided by the usage of at least on MISP attribute type in the header.".format(
                        header, "and".join(wrong_types)
                    )
                )
            }
    # Spreadsheets often leave out trailing empty cells
    data = [line + ("",) * (len(header) - len(line)) for line in data]
    csv_parser = CsvParser(
        header,
        has_header,
        delimiter,
        data,
        from_misp,
        misp_types,
        description["categories"],
    )
    # build the attributes
    result = csv_parser.parse_csv()
    if "error" in result:
        return result
    return {"results": csv_parser.results}


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
