"""Run a configured Splunk saved search as an enrichment."""

import os
import time
from urllib.parse import quote

import requests

from .splunk_saved_search import JOB_ID, REFERENCE, SplunkError, _get, _lookup, _setting, mispattributes

DISPATCH_TIMEOUT = 30
POLL_INTERVAL = 1
moduleconfig = ["lookback_hours", "max_rows", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Splunk Saved Search Dispatch",
    "description": "Run an administrator-configured Splunk saved search on demand and match its completed results.",
    "module-type": ["expansion"],
    "requirements": ["pymisp", "requests", "Permission to run the configured Splunk saved search"],
    "features": "Runs the saved report as the authenticating user and returns linked observations for exact matches.",
    "references": [REFERENCE],
    "input": "A domain, hostname, IP address, URL or sample hash.",
    "output": "Linked annotations for matching Splunk result rows.",
}


def _dispatch(base, search, headers, auth, hours):
    response = requests.post(
        f"{base}/saved/searches/{search}/dispatch",
        headers=headers,
        auth=auth,
        params={"output_mode": "json"},
        data={
            "dispatchAs": "user",
            "force_dispatch": "0",
            "trigger_actions": "0",
            "dispatch.earliest_time": f"-{hours}h",
            "dispatch.latest_time": "now",
            "dispatch.max_time": str(DISPATCH_TIMEOUT),
        },
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code not in (200, 201):
        raise SplunkError(f"Splunk dispatch returned HTTP {response.status_code}. Check saved search permissions.")
    payload = response.json()
    sid = payload.get("sid") if isinstance(payload, dict) else None
    if not isinstance(sid, str) or not JOB_ID.fullmatch(sid):
        raise SplunkError("Splunk did not return a valid dispatched job ID.")
    return sid


def _wait_for_job(base, sid, headers, auth):
    deadline = time.monotonic() + DISPATCH_TIMEOUT
    endpoint = f"{base}/search/jobs/{quote(sid, safe='')}"
    while (remaining := deadline - time.monotonic()) > 0:
        timeout = (min(3, remaining / 2), min(7, remaining / 2))
        status = _get(endpoint, headers, auth, {}, timeout=timeout)
        entries = status.get("entry")
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise SplunkError("Splunk returned an invalid status response for the dispatched job.")
        entry = entries[0]
        content = entry.get("content")
        if entry.get("name") != sid or not isinstance(content, dict):
            raise SplunkError("Splunk did not identify the dispatched job in the status response.")
        state = content.get("dispatchState")
        if content.get("isFailed") in (True, "1") or state in (
            "FAILED",
            "CANCELED",
            "CANCELLED",
            "BAD_INPUT",
            "USER_CANCEL",
        ):
            raise SplunkError(f"Splunk job {sid} failed or was canceled.")
        if content.get("isFinalized") in (True, "1", "true"):
            raise SplunkError(f"Splunk job {sid} was finalized before completion.")
        if content.get("isDone") in (True, "1") or state == "DONE":
            return
        time.sleep(min(POLL_INTERVAL, max(0, deadline - time.monotonic())))
    raise SplunkError(f"Splunk job {sid} did not finish within {DISPATCH_TIMEOUT} seconds.")


def _dispatched_job(base, search, headers, auth, config):
    if os.environ.get("MISP_SPLUNK_SEARCH_ALLOW_DISPATCH") != "1":
        raise SplunkError("Enable MISP_SPLUNK_SEARCH_ALLOW_DISPATCH on the module server to run a saved search.")
    hours = _setting(config, "lookback_hours", 24, 168)
    sid = _dispatch(base, search, headers, auth, hours)
    _wait_for_job(base, sid, headers, auth)
    return sid


def handler(q=False):
    return _lookup(q, _dispatched_job)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
