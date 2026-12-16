# Sherlock Lookup

**Topics** [Identity and OSINT](../mkdocs/topics.md#identity-and-osint)

**Troubleshooting**

Restart the module server with `--debug` (or keep `--debug-extended`). The
`misp-modules.sherlock` logger records the exact command, CLI output and a
"still running" message every five seconds, exit status, elapsed time, and
report summary. Debug mode also passes `--verbose` to Sherlock and disables
Python stdout buffering. Each scan has a temporary-directory label to distinguish
concurrent requests. Output is polled every five seconds and when the process exits;
each logged chunk is limited to its last 8192 characters. Failed scans include the
last 2000 characters of CLI output in the module error response. Reports are removed
after the request, including on failure.

`--debug-extended` instruments HTTP calls inside the module server. Sherlock runs
in a separate process, so its HTTP exchanges are outside that tracing. For deeper
inspection, run Sherlock directly with `--verbose`; add `--dump-response` to inspect
site response bodies.

Start with a single site to distinguish CLI or permission problems from a slow
full scan. This request uses a five-second per-site timeout, a 40-second whole-scan
timeout, and a 60-second module-server request timeout:

```bash
curl --max-time 65 -sS http://127.0.0.1:6666/query \
  -H 'Content-Type: application/json' \
  --data-binary '{
    "module": "sherlock",
    "timeout": 60,
    "config": {
      "sherlock_path": "/home/adulau/.venv/bin/sherlock",
      "sites": "GitHub",
      "timeout": "5",
      "scan_timeout": "40"
    },
    "attribute": {
      "type": "text",
      "value": "chess",
      "uuid": "3850286d-e887-5ab4-beae-1c33095b60d0"
    }
  }'
```

The top-level `timeout` bounds the module-server request; `config.timeout` bounds
each site request. Keep `config.scan_timeout` below both the module-server request
timeout and MISP's enrichment HTTP timeout. An empty `sites` setting for `text`
searches all default Sherlock sites, which can exceed those limits. Sherlock also
makes startup requests for site definitions and update checks.

If it still fails, run the following as the same operating-system user that runs
misp-modules, so executable permissions, network settings and environment match:

```bash
/home/adulau/.venv/bin/sherlock --version
sherlock_debug_dir=$(mktemp -d)
PYTHONUNBUFFERED=1 /home/adulau/.venv/bin/sherlock \
  --verbose --csv --print-all --no-color --site GitHub --timeout 5 \
  --folderoutput "$sherlock_debug_dir" -- chess
cat "$sherlock_debug_dir/chess.csv"
```

This keeps the CLI report available for inspection. A nonzero exit, missing CSV,
or traceback should now be visible directly and in the module diagnostics.
