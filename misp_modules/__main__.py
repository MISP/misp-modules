#!/usr/bin/env python
#
# Core MISP expansion modules loader and web service
#
# Copyright (C) 2016 Alexandre Dulaunoy
# Copyright (C) 2016 CIRCL - Computer Incident Response Center Luxembourg
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
import importlib
import logging
import os.path
import pathlib
import signal
import sys
import time

logging.captureWarnings(True)

import argparse
import datetime
import importlib.resources
import importlib.util
import types
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout

import orjson
import pymisp
import tornado.process
import tornado.web
from tornado import concurrent as tornado_concurrent
from tornado import ioloop

import misp_modules
from misp_modules import openapi as openapi_builder
from misp_modules.cache import CacheConfigError, ModuleCache
from misp_modules.http_debug import configure_http_debug, module_context
from misp_modules.lib.gathering import get_jobs
from misp_modules.module_config import ModuleConfig, ModuleConfigError
from misp_modules.pap import pap_red_error
from misp_modules.statistics import ModuleStatistics

# See https://github.com/MISP/misp-modules/issues/662
MAX_BUFFER_SIZE = 1073741824

# Global variables
MODULES_HANDLERS = {}
OPENAPI_DOCUMENT = {}
MODULE_STATISTICS = ModuleStatistics()
MODULE_CONFIG = ModuleConfig()
RESTRICT_PAP_RED = False
MODULE_CACHE = ModuleCache()
LOGGER = logging.getLogger("misp-modules")

SWAGGER_UI_TEMPLATE = (
    "<!DOCTYPE html>\n"
    "<html lang='en'>\n"
    "<head>\n"
    "  <meta charset='utf-8' />\n"
    "  <title>MISP Modules API Explorer</title>\n"
    "  <link rel='stylesheet' href='https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css' />\n"
    "</head>\n"
    "<body>\n"
    "  <div id='swagger-ui'></div>\n"
    "  <script src='https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.min.js'></script>\n"
    "  <script src='https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-standalone-preset.js'></script>\n"
    "  <script>\n"
    "    window.addEventListener('load', function() {\n"
    "      const ui = SwaggerUIBundle({\n"
    "        url: '__SPEC_URL__',\n"
    "        dom_id: '#swagger-ui',\n"
    "        presets: [\n"
    "          SwaggerUIBundle.presets.apis,\n"
    "          SwaggerUIStandalonePreset\n"
    "        ],\n"
    "        layout: 'StandaloneLayout'\n"
    "      });\n"
    "      window.ui = ui;\n"
    "    });\n"
    "  </script>\n"
    "</body>\n"
    "</html>\n"
)

# Module that, if present, guarantees that the extra 'all' has been installed
DEGRADED_SENTINEL_MODULE = "yara"
DEGRADED_MESSAGE = [
    r"",
    r"__        ___    ____  _   _ ___ _   _  ____ _ _ _ ",
    r"\ \      / / \  |  _ \| \ | |_ _| \ | |/ ___| | | |",
    r" \ \ /\ / / _ \ | |_) |  \| || ||  \| | |  _| | | |",
    r"  \ V  V / ___ \|  _ <| |\  || || |\  | |_| |_|_|_|",
    r"   \_/\_/_/   \_\_| \_\_| \_|___|_| \_|\____(_|_|_)",
    r"",
    r"Since 'misp-modules' version 3, many dependencies are not installed by default. ",
    r"If you want to re-enable the old behavior, install the 'all' extra.",
    r"Use the command 'pip install misp-modules[all]'",
    r"",
]


def is_degraded_install() -> bool:
    """Whether the extra 'all' has been installed."""
    try:
        importlib.import_module(DEGRADED_SENTINEL_MODULE)
    except ImportError:
        return True
    else:
        return False


def warn_if_degraded() -> None:
    """Alert if the system is running in degraded mode."""
    if is_degraded_install():
        for line in DEGRADED_MESSAGE:
            LOGGER.warning(line)


def handle_signal(sig: int, frame: types.FrameType) -> None:
    """Handle the signal."""
    _ = sig, frame
    ioloop.IOLoop.instance().add_callback_from_signal(ioloop.IOLoop.instance().stop)


def init_logger(debug: bool = False, debug_extended: bool = False) -> None:
    """Initialize the logger."""
    formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)

    # Enable access logs
    access_log = logging.getLogger("tornado.access")
    access_log.propagate = False
    access_log.setLevel(logging.INFO)
    access_log.addHandler(handler)

    # Configure warning logs
    warning_log = logging.getLogger("py.warnings")
    warning_log.propagate = False
    warning_log.setLevel(logging.ERROR)
    warning_log.addHandler(handler)

    # Set application log
    LOGGER.propagate = False
    LOGGER.setLevel(logging.DEBUG if debug or debug_extended else logging.INFO)
    LOGGER.addHandler(handler)
    configure_http_debug(debug_extended)
    if debug_extended:
        LOGGER.warning("Extended HTTP debugging enabled: logs contain unredacted credentials and full HTTP bodies")


class VersionCheck(tornado.web.RequestHandler):
    """VersionCheck handler."""

    def get(self):
        LOGGER.debug("VersionCheck request")
        try:
            self.write({"version": misp_modules.get_version()})
        except ValueError:
            self.set_status(500)
            self.write({"error": "Version lookup failed"})


class HealthCheck(tornado.web.RequestHandler):
    """HealthCheck handler."""

    def get(self):
        LOGGER.debug("HealthCheck request")
        self.write(orjson.dumps({"status": True}))


class OpenAPISpec(tornado.web.RequestHandler):
    """OpenAPI specification handler."""

    def get(self):
        LOGGER.debug("OpenAPI spec request")
        if not OPENAPI_DOCUMENT:
            self.send_error(503)
            return
        self.set_header("Content-Type", "application/json")
        self.write(orjson.dumps(OPENAPI_DOCUMENT))


class SwaggerUI(tornado.web.RequestHandler):
    """Swagger UI explorer handler."""

    def get(self):
        LOGGER.debug("Swagger UI request")
        if not OPENAPI_DOCUMENT:
            self.send_error(503)
            return
        self.set_header("Content-Type", "text/html; charset=utf-8")
        self.write(SWAGGER_UI_TEMPLATE.replace("__SPEC_URL__", "/openapi.json"))


class ListModules(tornado.web.RequestHandler):
    """ListModules handler."""

    CACHE = None

    @classmethod
    def _build_handlers_data(cls) -> bytes:
        return orjson.dumps(
            [
                {
                    "name": module_name,
                    "type": MODULES_HANDLERS["type:" + module_name],
                    "mispattributes": MODULES_HANDLERS[module_name].introspection(),
                    "meta": MODULES_HANDLERS[module_name].version(),
                }
                for module_name in MODULES_HANDLERS
                if not module_name.startswith("type:")
            ]
        )

    def get(self):
        LOGGER.debug("ListModules request")
        if not self.CACHE:
            self.CACHE = self._build_handlers_data()
        self.write(self.CACHE)


class Statistics(tornado.web.RequestHandler):
    """Expose aggregate query statistics, including modules that have never been queried."""

    def get(self):
        module_types = {
            name: MODULES_HANDLERS.get(f"type:{name}", "unknown")
            for name in MODULES_HANDLERS
            if not name.startswith("type:")
        }
        self.set_header("Content-Type", "application/json")
        self.set_header("Cache-Control", "no-store")
        snapshot = MODULE_STATISTICS.snapshot(module_types)
        cache_statistics = MODULE_CACHE.snapshot(module_types)
        if cache_statistics:
            snapshot["cache"] = {"modules": cache_statistics}
        self.write(orjson.dumps(snapshot))


class GatheringJob(tornado.web.RequestHandler):
    """Small job-status responses; the capability ID also authorizes deletion."""

    def get(self, identifier):
        self.set_header("Cache-Control", "no-store")
        try:
            self.write(get_jobs().status(identifier))
        except (FileNotFoundError, ValueError):
            self.send_error(404)

    def delete(self, identifier):
        try:
            get_jobs().delete(identifier)
            self.set_status(204)
        except (FileNotFoundError, ValueError):
            self.send_error(404)


class GatheringArchive(tornado.web.RequestHandler):
    """Stream a ZIP in bounded chunks with backpressure; never serialize it as JSON."""

    async def get(self, identifier):
        try:
            path = get_jobs().archive_path(identifier)
            source = path.open("rb")
        except FileNotFoundError:
            self.send_error(404)
            return
        except ValueError:
            self.send_error(409)
            return
        self.set_header("Content-Type", "application/zip")
        self.set_header("Content-Length", os.fstat(source.fileno()).st_size)
        self.set_header("Content-Disposition", 'attachment; filename="feed.zip"')
        self.set_header("Cache-Control", "no-store")
        with source:
            while chunk := source.read(64 * 1024):
                self.write(chunk)
                try:
                    await self.flush()
                except tornado.iostream.StreamClosedError:
                    return


class QueryModule(tornado.web.RequestHandler):
    """QueryModule handler."""

    DEFAULT_TIMEOUT = 300

    # Never go above 32
    executor = ThreadPoolExecutor(max_workers=min(32, tornado.process.cpu_count() * 5))

    @tornado_concurrent.run_on_executor
    def run_request(self, module_name, json_payload, dict_payload):
        if RESTRICT_PAP_RED and MODULES_HANDLERS.get(f"type:{module_name}") == "expansion":
            error = pap_red_error(MODULES_HANDLERS[module_name], dict_payload)
            if error:
                return orjson.dumps({"error": error}), "module_errors"
        # Log only the original request, before any server-local secrets are added.
        LOGGER.debug("QueryModule %s request %s", module_name, json_payload)
        resolved_payload = MODULE_CONFIG.resolve(module_name, dict_payload)
        if resolved_payload is not dict_payload:
            dict_payload = resolved_payload
            json_payload = orjson.dumps(dict_payload)

        def execute():
            with module_context(module_name):
                if hasattr(MODULES_HANDLERS[module_name], "dict_handler"):
                    response = MODULES_HANDLERS[module_name].dict_handler(request=dict_payload)
                else:
                    response = MODULES_HANDLERS[module_name].handler(q=json_payload)
            outcome = (
                "module_errors"
                if isinstance(response, dict) and (response.get("error") or response.get("errors"))
                else "successes"
            )
            return orjson.dumps(response, default=pymisp.pymisp_json_default), outcome

        if MODULE_CACHE.enabled_for(module_name) and MODULES_HANDLERS.get(f"type:{module_name}") == "expansion":
            return MODULE_CACHE.run(module_name, dict_payload, execute, deadline=getattr(self, "_cache_deadline", None))
        return execute()

    @tornado.gen.coroutine
    def post(self):
        json_payload = self.request.body
        dict_payload = orjson.loads(json_payload)
        timeout = datetime.timedelta(seconds=int(dict_payload.get("timeout", self.DEFAULT_TIMEOUT)))
        self._cache_deadline = time.monotonic() + timeout.total_seconds()
        module_name = dict_payload.get("module")
        tracked = (
            isinstance(module_name, str) and not module_name.startswith("type:") and module_name in MODULES_HANDLERS
        )
        if tracked:
            started = MODULE_STATISTICS.start(module_name, len(json_payload))
        outcome = "exceptions"
        response = b""
        try:
            future = self.run_request(dict_payload["module"], json_payload, dict_payload)
            response, outcome = yield tornado.gen.with_timeout(timeout, future)
            self.write(response)
        except tornado.gen.TimeoutError:
            LOGGER.warning("Timeout on {}".format(dict_payload["module"]))
            outcome = "timeouts"
            response = orjson.dumps({"error": "Timeout."})
            self.write(response)
        except Exception:
            outcome = "exceptions"
            response = orjson.dumps({"error": "Something went wrong, look in the server logs for details"})
            self.write(response)
            LOGGER.exception("Something went wrong when processing query request")
        finally:
            if tracked:
                MODULE_STATISTICS.finish(module_name, started, outcome, len(response))
            self.finish()


def _installed_version() -> str:
    """Return a printable version even when both sources are unavailable."""
    try:
        return misp_modules.get_version()
    except ValueError:
        return "unknown"


def _load_modules(custom: str | None) -> dict:
    """Discover the same built-in and custom modules for the server and CLI."""
    handlers = {}
    # Load libraries as root modules
    misp_modules.promote_lib_to_root()

    # Load modules
    for module_type, module in misp_modules.iterate_modules(
        importlib.resources.files(__package__).joinpath(misp_modules.MODULES_DIR)
    ):
        module_name = os.path.splitext(module.name)[0]
        absolute_module_name = ".".join([__package__, misp_modules.MODULES_DIR, module_type.name, module_name])
        try:
            imported_module = importlib.import_module(absolute_module_name)
        except ImportError as e:
            LOGGER.warning("MISP module %s (type=%s) failed: %s", module_name, module_type.name, e)
            continue
        handlers[module_name] = imported_module
        handlers[f"type:{module_name}"] = module_type.name
        LOGGER.info("MISP module %s (type=%s) imported", module_name, module_type.name)

    # Load custom modules
    if custom:
        LOGGER.info("Parsing custom modules from root directory: %s", custom)
        for module_type, module in misp_modules.iterate_modules(pathlib.Path(custom)):
            module_name = os.path.splitext(module.name)[0]
            try:
                imported_module = misp_modules.import_from_path(module_name, str(module_type.joinpath(module.name)))
            except ImportError as e:
                LOGGER.warning("CUSTOM MISP module %s (type=%s) failed: %s", module_name, module_type.name, e)
                continue
            handlers[module_name] = imported_module
            handlers[f"type:{module_name}"] = module_type.name
            LOGGER.info("CUSTOM MISP module %s (type=%s) imported", module_name, module_type.name)

    return handlers


def _module_version(name: str, module: types.ModuleType) -> str:
    try:
        version = module.version().get("version")
    except Exception:
        # A broken metadata hook should not hide the rest of the inventory.
        LOGGER.warning("Could not read the version of %s", name)
        return "unknown"
    if isinstance(version, (str, int, float)):
        return " ".join(str(version).split()) or "unknown"
    return "unknown"


def _list_modules(custom: str | None) -> None:
    # Keep messages from third-party imports and metadata hooks off stdout.
    with redirect_stdout(sys.stderr):
        handlers = _load_modules(custom)
        rows = [
            (name, _module_version(name, module))
            for name, module in sorted(handlers.items())
            if not name.startswith("type:")
        ]
    for name, version in rows:
        print(name, version, sep="\t")


def main():
    """Init function."""
    arg_parser = argparse.ArgumentParser(description="misp-modules", formatter_class=argparse.RawTextHelpFormatter)
    arg_parser.add_argument("-t", "--test", default=False, action="store_true", help="test mode")
    arg_parser.add_argument("-d", "--debug", default=False, action="store_true", help="enable debugging")
    arg_parser.add_argument(
        "--debug-extended",
        default=False,
        action="store_true",
        help="enable debugging and log full outbound requests HTTP exchanges (including credentials)",
    )
    arg_parser.add_argument("-p", "--port", type=int, default=6666, help="port (default 6666)")
    arg_parser.add_argument("-l", "--listen", default="localhost", help="address (default localhost)")
    arg_parser.add_argument("-c", "--custom", default=None, help="custom modules root")
    arg_parser.add_argument("--module-config", default=None, help="JSON file containing optional per-module defaults")
    arg_parser.add_argument(
        "--restrict-pap-red",
        default=False,
        action="store_true",
        help="block PAP:RED hover and external expansion when tags are supplied (disabled by default)",
    )
    arg_parser.add_argument(
        "--cache-config", default=None, help="JSON file enabling optional per-module result caching"
    )
    arg_parser.add_argument("-s", "--system", default=None, help="legacy option that now has no effect")
    arg_parser.add_argument("-v", "--version", action="version", version=f"misp-modules {_installed_version()}")
    arg_parser.add_argument(
        "--list-modules", action="store_true", help="list available modules and their versions and exit"
    )
    args = arg_parser.parse_args()

    if args.list_modules:
        LOGGER.setLevel(logging.WARNING)
        _list_modules(args.custom)
        return 0

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    global RESTRICT_PAP_RED  # noqa: PLW0603
    RESTRICT_PAP_RED = args.restrict_pap_red

    # Initialize
    init_logger(debug=args.debug, debug_extended=args.debug_extended)

    global MODULE_CONFIG  # noqa: PLW0603
    try:
        MODULE_CONFIG = ModuleConfig.from_file(args.module_config) if args.module_config is not None else ModuleConfig()
    except ModuleConfigError as exc:
        arg_parser.error(str(exc))

    global MODULE_CACHE  # noqa: PLW0603
    try:
        MODULE_CACHE = ModuleCache.from_file(args.cache_config) if args.cache_config is not None else ModuleCache()
    except CacheConfigError as exc:
        arg_parser.error(str(exc))

    # Alert if needed
    warn_if_degraded()

    MODULES_HANDLERS.update(_load_modules(args.custom))

    try:
        MODULE_CACHE.validate_modules(MODULES_HANDLERS)
    except CacheConfigError as exc:
        arg_parser.error(str(exc))

    global OPENAPI_DOCUMENT  # noqa: PLW0603
    try:
        OPENAPI_DOCUMENT = openapi_builder.build_document(
            MODULES_HANDLERS,
            listen=args.listen,
            port=args.port,
        )
    except Exception:
        LOGGER.exception("Failed to build OpenAPI document; continuing without it")
        OPENAPI_DOCUMENT = {}

    try:
        server = tornado.httpserver.HTTPServer(
            tornado.web.Application(
                [
                    (r"/modules", ListModules),
                    (r"/query", QueryModule),
                    (r"/gathering/jobs/([0-9a-f]{64})", GatheringJob),
                    (r"/gathering/jobs/([0-9a-f]{64})/feed\.zip", GatheringArchive),
                    (r"/statistics", Statistics),
                    (r"/healthcheck", HealthCheck),
                    (r"/version", VersionCheck),
                    (r"/openapi.json", OpenAPISpec),
                    (r"/openapi", SwaggerUI),
                ]
            ),
            max_buffer_size=MAX_BUFFER_SIZE,
        )
        server.listen(args.port, args.listen)
    except OSError as e:
        if e.errno == 48 or e.errno == 98:
            LOGGER.exception("Could not listen on %s:%d", args.listen, args.port)
            if pid := misp_modules.get_misp_modules_pid():
                LOGGER.exception("Dangling 'misp-modules' with pid %d found", pid)
        else:
            LOGGER.exception("Unspecified OSError")
        raise
    except Exception:
        LOGGER.exception("Unspecified Exception")
        raise

    # Alert if needed again
    warn_if_degraded()

    LOGGER.info("MISP modules server started on %s:%d", args.listen, args.port)
    if args.test:
        LOGGER.info("MISP modules started in test-mode, quitting immediately.")
        return 0

    try:
        cleanup = ioloop.PeriodicCallback(lambda: ioloop.IOLoop.current().run_in_executor(None, get_jobs().reap), 60000)
        cleanup.start()
        ioloop.IOLoop.instance().start()
    finally:
        ioloop.IOLoop.instance().stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
