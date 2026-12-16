## How to add your own MISP modules?

Create your module in [misp_modules/modules/expansion/](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/), [misp_modules/modules/export_mod/](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/export_mod/), or [misp_modules/modules/import_mod/](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/import_mod/). The module should have at minimum three functions:

* **introspection** function that returns a dict of the supported attributes (input and output) by your expansion module.
* **handler** function which accepts a JSON document to expand the values and return a dictionary of the expanded values.
* **version** function that returns a dict with the version and the associated meta-data including potential configurations required of the module.

Don't forget to return an error key and value if an error is raised to propagate it to the MISP user-interface.

The current loader discovers `.py` files in these directories automatically; you
do not need to edit `__all__` in `__init__.py`. Files whose names start with `_`
are ignored. The filename without `.py` is the module's API identifier, which is
also used in MISP settings; `moduleinfo['name']` is its display name.

After writing a module, [classify it by topic](#documentation) and follow [Install and enable your module](#install-and-enable-your-module)
below to make it available in MISP.

~~~python
...
    # Checking for required value
    if not request.get('ip-src'):
        # Return an error message
        return {'error': "A source IP is required"}
...
~~~


### Install and enable your module

Adding a file to a source checkout does not necessarily add it to the running
service. Discovery by misp-modules and enabling a module in MISP are separate
steps. The following example uses an export module named `my_export.py`.

#### 1. Place the module where the service can load it

For a module contributed to this repository, place it in
`misp_modules/modules/export_mod/`. Use the Python environment that runs the
service when installing dependencies and the modified package. For example,
`python -m pip install .` from the checkout installs a copy of the package;
repeat it after editing the source, or use `python -m pip install -e .` for an
editable development installation. With Poetry, use `poetry install` and
`poetry run misp-modules`. From outside the source checkout, run this with the
service's Python interpreter to check the installed package path:

~~~bash
python -c 'import misp_modules; print(misp_modules.__file__)'
~~~

For a local module kept outside the installed package, use a custom root with a
subdirectory identifying its type:

~~~text
/opt/misp-custom-modules/
└── export_mod/
    └── my_export.py
~~~

Start misp-modules with the **root**, not the `export_mod` directory:

~~~bash
misp-modules -l 127.0.0.1 --custom /opt/misp-custom-modules
~~~

The other supported directory names are `expansion`, `import_mod` and
`action_mod`. Ensure the service account can read the files and traverse their
directories. Choose a unique filename: a custom module with the same API
identifier as an installed module replaces it.

For systemd, persist `--custom` in the service's `ExecStart` (for example with
`sudo systemctl edit misp-modules`). Retain the existing executable, Python
environment and other options. An override needs an empty `ExecStart=` line
before the replacement command; see the [systemd override example](module-config.md#running-with-systemd).
Then run `sudo systemctl daemon-reload` and `sudo systemctl restart misp-modules`.
For a container, mount the custom root and pass its path inside the container.

#### 2. Check the module interface and restart

Start from an existing module of the same type, such as
[testexport.py](https://github.com/MISP/misp-modules/blob/main/misp_modules/modules/export_mod/testexport.py).
For an export module:

* `version()` must return metadata including `'module-type': ['export']`.
  The directory is named `export_mod`, but the metadata type is `export`.
* `introspection()` must return the export setup, including `inputSource`
  (for example `['event']`), `outputFileExtension` and `responseType`, as in
  `testexport.py`.
* `handler()` receives a JSON string. For event exports, process the events in
  `json.loads(q)['data']` and return `{'data': ...}` with the exported file
  content encoded as a base64 string.

Install any required Python libraries into the service's environment and any
required system libraries on its host. Listing a dependency in module metadata
does not install it.

Restart the running misp-modules service after adding or changing a module;
modules are loaded at startup. For a foreground process, stop and start it with
the same options. For systemd, use `sudo systemctl restart misp-modules`.
Check startup logs for `my_export` and any import errors. The supplied systemd
unit writes to `/var/log/misp-modules_message.log` and
`/var/log/misp-modules_error.log`; other units may use the journal
(`sudo journalctl -u misp-modules -n 100 --no-pager`). A missing dependency
causes the loader to skip that module; syntax errors can stop startup.

#### 3. Verify discovery before opening MISP

Query the running service, replacing the example URL and port with yours:

~~~bash
curl --fail --silent --show-error http://127.0.0.1:6666/modules | jq '.[] | select(.name == "my_export")'
~~~

The result must include `"name": "my_export"`, `"type": "export_mod"`, the
export setup under `mispattributes`, and `"module-type": ["export"]` under
`meta`. If there is no result, check the imported package path, the `--custom`
root, file permissions, startup errors and whether you restarted the correct
process. If `/modules` fails, check the service logs and that every loaded
module's `introspection()` and `version()` functions return valid metadata.

You can also exercise the handler directly, using a request appropriate to your
module. For an event export, save this as `body.json`:

~~~json
{
  "module": "my_export",
  "data": [{"Event": {"info": "Custom export test"}, "Attribute": []}],
  "config": {}
}
~~~

~~~bash
curl --fail --silent --show-error http://127.0.0.1:6666/query -H 'Content-Type: application/json' --data @body.json | jq .
~~~

A successful export returns a `data` field containing the base64-encoded file.
The [Testing your modules](#testing-your-modules) section covers expansion queries.

#### 4. Enable the module in MISP

Log in as a MISP site administrator and open **Administration → Server Settings
& Maintenance → Plugin settings**. For this export example:

1. Set `Plugin.Export_services_enable` to `true`.
2. Set `Plugin.Export_services_url` (for example `http://127.0.0.1`) and
   `Plugin.Export_services_port` (for example `6666`) to the service you checked.
   Run the `/modules` check from the MISP host or container as well: `127.0.0.1`
   refers to that host or container, which may differ from the module server.
3. Reload the settings page after enabling the service. MISP discovers module
   settings from `/modules`; check for `Plugin.Export_my_export_enabled` and set
   it to `true`. Fill in any module-specific settings returned in `meta.config`.
4. Check `Plugin.Export_my_export_restrict` if other organisations cannot use
   the module. Once enabled, try it from an event's **Download as…** export menu.

For expansion/hover modules use the `Plugin.Enrichment_*` settings, and for
import modules use `Plugin.Import_*`. Enabling only the enrichment service does
not enable the export service. If the module appears in `/modules` but has no
MISP setting, check the relevant service settings, connectivity from MISP and
`meta['module-type']`. If it is enabled but unavailable to a user, check its
organisation restriction and supported input.

### introspection

`GET /modules` returns the dictionary from `introspection()` under `mispattributes`.
Clients can use it to choose an expansion before sending a query. Declare the union
of possible results across inputs, configurations and provider responses. A single
response may contain any subset of these results, including none.

* `topics` lists the [catalog topics](topics.md) that describe the module’s tasks.
  Return a list of strings even if only one topic applies. Older and custom
  modules may omit this field.
* `input` lists the attribute types or object templates accepted by the module.
* `objects` lists the exact template names of returned MISP objects, including
  objects built by shared parsers. Use `[]` for attribute-only modules.
* `output` lists standalone attribute types in both formats. Exclude object fields
  and the source attribute echoed for references or tags. Use `[]` for object-only
  modules. Simplified responses can also specify `freetext` for the MISP importer.
* `analyst_data` is `True` when the module can return MISP analyst Notes, Opinions
  or Relationships. An `annotation` object or an object reference alone leaves it `False`.

For open-ended results, such as imported events, list known outputs and set
`objects_dynamic` or `output_dynamic` to `True` for each list that may contain
additional values. Clients should treat a missing key in a legacy or custom
module as unknown and can fall back to their own mapping.

Run `poetry run pytest tests/test_expansion_metadata.py` when adding or changing
an expansion. CI compares the declared lists with literal `MISPObject` names,
standalone event attributes and simplified result rows. If the module delegates
to a shared parser, include its output sources in `SHARED_PARSERS` in that test.
Cover dynamically chosen names in the module's response tests.

~~~python
mispattributes = {
    "topics": ["Malware and file reputation", "URLs and web archives"],
    "input": ["link", "url"],
    "output": ["attachment", "malware-sample"],
    "objects": [],
    "analyst_data": False,
}

def introspection():
    return mispattributes
~~~

### version

The function that returns a dict with the version and the associated meta-data including potential configurations required of the module.

Expansion modules can declare `"data-source": "internal"` or `"data-source": "external"`
in this metadata. This supports the optional global
[PAP:RED policy](pap-red.md). Omitted declarations are treated as external when
the policy is enabled. Only declare `internal` for passive processing that cannot
expose intelligence outside the trusted environment. Hover requests marked
PAP:RED are blocked for either source when the policy is enabled.


### Additional Configuration Values

If your module requires additional configuration from the site administrator, return it in `moduleinfo["config"]` from `version()`. For enrichment, import and export modules, prefer a dictionary mapping each setting name to a description:

~~~python
moduleconfig = {
    "apikey": "API key issued by the service provider. Required.",
    "event_limit": "Maximum events to fetch per query: an integer from 1 to 100 (default: 10).",
}

def version():
    return dict(moduleinfo, config=moduleconfig)
~~~

The `/modules` endpoint exposes these descriptions in the module's metadata:

~~~json
{
    "name": "example",
    "type": "expansion",
    "mispattributes": {"input": ["domain"], "output": ["text"]},
    "meta": {
        "description": "Example expansion service",
        "config": {
            "apikey": "API key issued by the service provider. Required.",
            "event_limit": "Maximum events to fetch per query: an integer from 1 to 100 (default: 10)."
        },
        "module-type": ["expansion"]
    }
}
~~~

MISP versions supporting configuration descriptions use the dictionary keys as setting names and display the values as help text in plugin settings. The legacy list of names, such as `moduleconfig = ["apikey", "event_limit"]`, remains supported, but provides no field descriptions. Action modules use a separate `params` schema; keep that format for action parameters.

Describe the expected format, whether a value is required, accepted values or ranges, units and the default (including what an empty value means). For credentials, explain where to obtain them; never include real keys or other secrets in metadata. See `misp_modules/modules/expansion/dns_query.py` for an example.

Descriptions are metadata, not validation or automatic defaults. The handler must still validate incoming values and apply its defaults. When converting a list to a dictionary, preserve the setting names so existing saved configuration continues to work, and check any code that treats `moduleconfig` as a list. Use a MISP version that supports dictionary configuration metadata before migrating a deployment.

The administrator's actual values arrive separately in the request's `config` object. For example, an API request may contain:

~~~json
{
    "module": "example",
    "domain": "example.org",
    "config": {"apikey": "example-placeholder", "event_limit": "25"}
}
~~~

Read those values from the parsed request, not from the metadata descriptions:

~~~python
def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    config = request.get("config", {})
    api_key = config.get("apikey")
    # Validate the values and apply defaults before calling the service.
~~~


### handler

The function which accepts a JSON document to expand the values and return a dictionary of the expanded values.

~~~python
def handler(q=False):
    "Fully functional rot-13 encoder"
    if q is False:
        return False
    request = json.loads(q)
    src = request.get('ip-src')
    if src is None:
        # Return an error message
        return {'error': "A source IP is required"}
    else:
        return {'results':
                codecs.encode(src, "rot-13")}
~~~

#### Tagging and untagging attributes

A result of an expansion module can also carry tags. Next to `values` and `types`, a result entry
accepts:

* `tags` - tags to attach to the attribute the entry resolves to,
* `remove_tags` - tags to take off the attribute the event already holds for that value.

Both accept a list or a single tag name.

~~~python
return {
    "results": [
        {
            "types": ["ip-dst"],
            "values": ["198.51.100.10"],
            "tags": ["misp-module:verdict=\"benign\""],
            "remove_tags": ["false-positive"],
        }
    ]
}
~~~

`remove_tags` is how a module retracts a verdict - its own from an earlier run, or one another
module left behind. The tags are matched against the attribute in the enriched event with the same
type and value as the entry, which is usually the attribute the enrichment was triggered on, echoed
back by the module:

~~~python
def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    ip = request.get("ip-dst")
    if ip is None:
        return {"error": "An ip-dst attribute is required"}
    if not is_false_positive(ip):
        return {"results": [{"types": ["ip-dst"], "values": [ip], "remove_tags": ["false-positive"]}]}
    return {"results": []}
~~~

Worth knowing about the way MISP applies this:

* When the event already holds the attribute, the entry is a tag change only - MISP does not try to
  create the attribute a second time, and the `tags` of the same entry are attached to the attribute
  it found. One entry can therefore swap one verdict for another. When the event does not hold the
  attribute, the entry creates it as usual and there is nothing to remove.
* Only tags that exist and are actually attached to the attribute are taken off; a removal never
  creates a tag, and naming a tag that is not there is not an error.
* Galaxy clusters are tags too, so `misp-galaxy:...` values can be removed the same way.
* In the *Enrichment Results* screen nothing is removed behind the analyst's back: the tags show up
  in a *Tags to remove* field, where they can be edited or cleared before the results are submitted.
  The *Enrich event* and *Enrich attribute* background jobs have no such screen and apply the tag
  changes directly, as they do for the attributes a module returns.
* The user the enrichment runs as needs tagging permission. When they cannot edit the event, the
  results come in as proposals and tag changes are skipped.

Attribute tags travel differently in the `misp_standard` format, where the returned objects and
attributes carry their own `Tag` lists; `remove_tags` belongs to the simple format shown above.

#### export module

For an export module, the `request["data"]` object corresponds to a list of events (dictionaries) to handle.

Iterating over events attributes is performed using their `Attribute` key.

~~~python
...
for event in request["data"]:
        for attribute in event["Attribute"]:
          # do stuff w/ attribute['type'], attribute['value'], ...
...
~~~

#### object enrichment

An expansion module can also be triggered on a whole MISP object instead of a single attribute. Instead of receiving one value, the module receives the object with all of its attributes, and it returns MISP objects and/or attributes that MISP proposes to add to the event.

To make a module available for object enrichment:

* list the **object template names** your module accepts in `mispattributes['input']` (object names and attribute types share the same namespace),
* set `format` to `misp_standard` and declare the possible outputs as described in [introspection](#introspection),
* read the object from the `object` key of the request in your handler.

~~~python
mispattributes = {
    "topics": ["Domains and WHOIS", "Examples and testing"],
    "input": ["domain-ip"],          # object template name, not an attribute type
    "output": ["comment"],
    "objects": ["whois"],
    "analyst_data": False,
    "format": "misp_standard",
}
~~~

Once the module is enabled, MISP shows the *Add enrichment* icon on every `domain-ip` object of an event, and the module is listed in the enrichment choice popup.

##### The request

MISP posts the full object, with its attributes inlined under the `Attribute` key:

~~~json
{
  "module": "test_domain_ip_expansion",
  "event_id": "42",
  "object": {
    "id": "1337",
    "name": "domain-ip",
    "meta-category": "network",
    "template_uuid": "43b3b146-77eb-4931-b4cc-b66c60f28734",
    "uuid": "5a2b1c3d-0000-4000-8000-000000000000",
    "Attribute": [
      {
        "type": "domain",
        "object_relation": "domain",
        "value": "example.com",
        "uuid": "b2d1a2e0-0000-4000-8000-000000000001"
      },
      {
        "type": "ip-dst",
        "object_relation": "ip",
        "value": "198.51.100.10",
        "uuid": "b2d1a2e0-0000-4000-8000-000000000002"
      }
    ]
  },
  "config": {
    "apikey": "..."
  }
}
~~~

Attributes of an attachment type (`attachment`, `malware-sample`) also carry their content base64 encoded in a `data` key, so a module can process files attached to the object without touching the MISP filesystem.

Since object names and attribute types share one namespace, a module whose `input` list contains both will be offered in both contexts. In that case branch on which key is present:

~~~python
request = json.loads(q)
if "object" in request:
    return handle_object(request["object"])
return handle_attribute(request["attribute"])
~~~

##### The response

Build the result with [PyMISP](https://github.com/MISP/PyMISP) and return the `Object` and `Attribute` lists of the event under the `results` key:

~~~python
{
  "results": {
    "Object": [...],     # MISP objects to add to the event
    "Attribute": [...]   # standalone attributes to add to the event
  }
}
~~~

`EventReport`, `Tag` and `Galaxy` are accepted in `results` as well, and an optional top-level `comment` key overrides the default import comment shown to the analyst.

Nothing is written to the event directly: MISP renders the returned objects and attributes in the *Enrichment Results* screen, where the analyst picks what to keep.

##### Full example

The module below enriches a `domain-ip` object with a `whois` object and a standalone `comment` attribute. It has no external dependency, which makes it convenient to exercise the whole object enrichment flow end to end:

~~~python
# -*- coding: utf-8 -*-
"""Test expansion module: enriches a `domain-ip` MISP object."""

import json

from pymisp import MISPEvent, MISPObject

misperrors = {"error": "Error"}

mispattributes = {
    "topics": ["Domains and WHOIS", "Examples and testing"],
    "input": ["domain-ip"],
    "output": ["comment"],
    "objects": ["whois"],
    "analyst_data": False,
    "format": "misp_standard",
}

moduleinfo = {
    "version": "0.1",
    "author": "Luciano Righetti",
    "description": "Test module that enriches a domain-ip object with static data.",
    "module-type": ["expansion"],
    "name": "Test Domain-IP Expansion",
    "logo": "",
    "requirements": [],
    "features": "Takes a domain-ip object and returns a fake whois object plus a comment attribute.",
    "references": [],
    "input": "A domain-ip object.",
    "output": "A whois object and a comment attribute.",
}


def process_domain_ip(misp_object):
    domain = None
    ip = None
    for attribute in misp_object.get("Attribute", []):
        if attribute.get("object_relation") == "domain":
            domain = attribute.get("value")
        elif attribute.get("object_relation") == "ip":
            ip = attribute.get("value")

    if domain is None and ip is None:
        return {"error": "No domain or ip attribute found in the domain-ip object."}

    event = MISPEvent()

    whois = MISPObject("whois")
    whois.add_attribute("domain", type="domain", value=domain or "example.com")
    whois.add_attribute("registrar", type="whois-registrar", value="Test Registrar Inc.")
    whois.add_attribute("creation-date", type="datetime", value="2020-01-01T00:00:00+00:00")
    if ip is not None:
        whois.add_attribute("ip-address", type="ip-src", value=ip)
    whois.comment = "Enriched by test_domain_ip_expansion"
    event.add_object(whois)

    event.add_attribute(
        type="comment",
        value="test_domain_ip_expansion enrichment of {}".format(domain or ip),
        comment="Standalone attribute returned by the test module",
    )

    event = json.loads(event.to_json())

    return {
        "results": {
            "Object": event.get("Object", []),
            "Attribute": event.get("Attribute", []),
        }
    }


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    misp_object = request.get("object")

    if not misp_object:
        return {"error": "No object provided."}

    if "Attribute" not in misp_object:
        return {"error": "Empty Attribute list."}

    if misp_object.get("name") != "domain-ip":
        return {"error": "Wrong object type, expected a domain-ip object."}

    return process_domain_ip(misp_object)


def introspection():
    return mispattributes


def version():
    return moduleinfo
~~~

Note the guard clauses in the handler: an object enrichment module should always verify that an object was provided, that it carries attributes, and that its template is one it understands, returning an `error` otherwise so the message reaches the MISP user-interface.

##### Testing it

Save the request shown above as `body.json` and post it to the module server, exactly as for an attribute based module:

~~~bash
curl -s http://127.0.0.1:6666/query -H "Content-Type: application/json" --data @body.json -X POST | jq .
~~~

~~~json
{
  "results": {
    "Object": [
      {
        "name": "whois",
        "meta-category": "network",
        "comment": "Enriched by test_domain_ip_expansion",
        "Attribute": [
          { "type": "domain", "object_relation": "domain", "value": "example.com" },
          { "type": "whois-registrar", "object_relation": "registrar", "value": "Test Registrar Inc." },
          { "type": "datetime", "object_relation": "creation-date", "value": "2020-01-01T00:00:00+00:00" },
          { "type": "ip-src", "object_relation": "ip-address", "value": "198.51.100.10" }
        ]
      }
    ],
    "Attribute": [
      {
        "type": "comment",
        "value": "test_domain_ip_expansion enrichment of example.com",
        "comment": "Standalone attribute returned by the test module"
      }
    ]
  }
}
~~~

[sigmf_expand](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/expansion/sigmf_expand.py) is an object enrichment module shipped with misp-modules that follows the same structure.

### Returning Binary Data

If you want to return a file or other data you need to add a data attribute.

~~~python
{"results": {"values": "filename.txt",
             "types": "attachment",
             "data"  : base64.b64encode(<ByteIO>)  # base64 encode your data first
             "comment": "This is an attachment"}}
~~~

If the binary file is malware you can use 'malware-sample' as the type. If you do this the malware sample will be automatically zipped and password protected ('infected') after being uploaded.


~~~python
{"results": {"values": "filename.txt",
             "types": "malware-sample",
             "data"  : base64.b64encode(<ByteIO>)  # base64 encode your data first
             "comment": "This is an attachment"}}
~~~

[To learn more about how data attributes are processed you can read the processing code here.](https://github.com/MISP/PyMISP/blob/4f230c9299ad9d2d1c851148c629b61a94f3f117/pymisp/mispevent.py#L185-L200)


### Module type

A MISP module can be of four types:

- **expansion** - service related to an attribute that can be used to extend and update an existing event.
- **hover** - service related to an attribute to provide additional information to the users without updating the event.
- **import** - service related to importing and parsing an external object that can be used to extend an existing event.
- **export** - service related to exporting an object, event, or data.

module-type is an array where the list of supported types can be added.

## Testing your modules?

MISP uses the **modules** function to discover the available MISP modules and their supported MISP attributes:

~~~
% curl -s http://127.0.0.1:6666/modules | jq .
[
  {
    "name": "passivetotal",
    "type": "expansion",
    "mispattributes": {
      "input": [
        "hostname",
        "domain",
        "ip-src",
        "ip-dst"
      ],
      "output": [
        "ip-src",
        "ip-dst",
        "hostname",
        "domain"
      ]
    },
    "meta": {
      "description": "PassiveTotal expansion service to expand values with multiple Passive DNS sources",
      "config": [
        "username",
        "password"
      ],
      "author": "Alexandre Dulaunoy",
      "version": "0.1"
    }
  },
  {
    "name": "sourcecache",
    "type": "expansion",
    "mispattributes": {
      "input": [
        "link"
      ],
      "output": [
        "link"
      ]
    },
    "meta": {
      "description": "Module to cache web pages of analysis reports, OSINT sources. The module returns a link of the cached page.",
      "author": "Alexandre Dulaunoy",
      "version": "0.1"
    }
  },
  {
    "name": "dns",
    "type": "expansion",
    "mispattributes": {
      "input": [
        "hostname",
        "domain"
      ],
      "output": [
        "ip-src",
        "ip-dst"
      ]
    },
    "meta": {
      "description": "Simple DNS expansion service to resolve IP address from MISP attributes",
      "author": "Alexandre Dulaunoy",
      "version": "0.1"
    }
  }
]

~~~

The MISP module service returns the available modules in a JSON array containing each module name along with their supported input attributes.

Based on this information, a query can be built in a JSON format and saved as body.json:

~~~json
{
  "hostname": "www.foo.be",
  "module": "dns"
}
~~~

Then you can POST this JSON format query towards the MISP object server:

~~~bash
curl -s http://127.0.0.1:6666/query -H "Content-Type: application/json" --data @body.json -X POST
~~~

The module should output the following JSON:

~~~json
{
  "results": [
    {
      "types": [
        "ip-src",
        "ip-dst"
      ],
      "values": [
        "188.65.217.78"
      ]
    }
  ]
}
~~~

It is also possible to restrict the category options of the resolved attributes by passing a list of categories along (optional):

~~~json
{
  "results": [
    {
      "types": [
        "ip-src",
        "ip-dst"
      ],
      "values": [
        "188.65.217.78"
      ],
      "categories": [
        "Network activity",
        "Payload delivery"
      ]
    }
  ]
}
~~~

For both the type and the category lists, the first item in the list will be the default setting on the interface.

### Enable your module in the web interface

For a module to be activated in the MISP web interface it must be enabled in the "Plugin Settings.

Go to "Administration > Server Settings" in the top menu
- Go to "Plugin Settings" in the top "tab menu bar"
- Click on the name of the type of module you have created to expand the list of plugins to show your module.
- Find the name of your plugin's "enabled" value in the Setting Column.
"Plugin.[MODULE NAME]_enabled"
- Double click on its "Value" column

~~~
Priority        Setting                         Value   Description                             Error Message
Recommended     Plugin.Import_ocr_enabled       false   Enable or disable the ocr module.       Value not set.
~~~

- Use the drop-down to set the enabled value to 'true'

~~~
Priority        Setting                         Value   Description                             Error Message
Recommended     Plugin.Import_ocr_enabled       true   Enable or disable the ocr module.       Value not set.
~~~

### Set any other required settings for your module

In this same menu set any other plugin settings that are required for testing.

## Install misp-module on an offline instance.
First, you need to grab all necessary packages for example like this :

Use pip wheel to create an archive
~~~
mkdir misp-modules-offline
pip3 wheel -r REQUIREMENTS shodan --wheel-dir=./misp-modules-offline
tar -cjvf misp-module-bundeled.tar.bz2 ./misp-modules-offline/*
~~~
On offline machine :
~~~
mkdir misp-modules-bundle
tar xvf misp-module-bundeled.tar.bz2 -C misp-modules-bundle
cd misp-modules-bundle
ls -1|while read line; do sudo pip3 install --force-reinstall --ignore-installed --upgrade --no-index --no-deps ${line};done
~~~
Next you can follow standard install procedure.

## How to contribute your own module?

Fork the project, add your module, test it and make a pull-request. Modules can be also private as you can add a module in your own MISP installation.


## Tips for developers creating modules

Download a pre-built virtual image from the [MISP training materials](https://www.circl.lu/services/misp-training-materials/).

- Create a Host-Only adapter in VirtualBox
- Set your Misp OVA to that Host-Only adapter
- Start the virtual machine
- Get the IP address of the virtual machine
- SSH into the machine (Login info on training page)
- Go into the misp-modules directory

~~~bash
cd /usr/local/src/misp-modules
~~~

Set the git repo to your fork and checkout your development branch. If you SSH'ed in as the misp user you will have to use sudo.

~~~bash
sudo git remote set-url origin https://github.com/YourRepo/misp-modules.git
sudo git pull
sudo git checkout MyModBranch
~~~

Remove the contents of the build directory and re-install misp-modules.

~~~bash
sudo rm -fr build/*
sudo -u www-data /var/www/MISP/venv/bin/pip install --upgrade .
~~~

SSH in with a different terminal and run `misp-modules` with debugging enabled.

~~~bash
# In case misp-modules is not a service do:
# sudo killall misp-modules
sudo systemctl disable --now misp-modules
sudo -u www-data /var/www/MISP/venv/bin/misp-modules -d
~~~


In your original terminal you can now run your tests manually and see any errors that arrive

~~~bash
cd tests/
curl -s http://127.0.0.1:6666/query -H "Content-Type: application/json" --data @MY_TEST_FILE.json -X POST
cd ../
~~~

## Documentation

Each built-in module has a type (expansion, import, export, action or gathering)
and one or more [topics](topics.md). Choose topics that describe what users can
do with the module. For example, `url_dns` resolves the host in a URL and returns
ASN information, so it appears under **DNS and passive DNS**, **Routing and ASN**
and **URLs and web archives**.

1. Add a `topics` list to the dictionary returned by [introspection()](#introspection).
   Reuse existing topic names and list each one once, in alphabetical order.
2. If you write a separate guide in `documentation/<directory>/`, link the same
   topics below its title, for example
   `**Topics** [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns)`.
   For a JSON guide, use a top-level `"topics": ["DNS and passive DNS"]` array.
3. Run `make generate_docs` from the repository root and commit the updated
   references, indexes and [topics.json](https://github.com/MISP/misp-modules/blob/main/documentation/topics.json).
   The generator loads all modules and checks for missing or duplicate topics.
   Install the system dependencies in the [installation guide](install.md) first.

The generator reads these fields from the metadata returned by `version()`.

- **description** - quick description of the general purpose of the module, as the one given by the moduleinfo
- **requirements** - special libraries needed to make the module work
- **features** - description of the way to use the module, with the required MISP features to make the module give the intended result
- **references** - link(s) giving additional information about the format concerned in the module
- **input** - description of the format of data used in input
- **output** - description of the format given as the result of the module execution

## Licenses
For further Information see also the [license file](license/).
