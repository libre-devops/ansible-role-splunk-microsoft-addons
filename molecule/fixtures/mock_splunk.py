#!/usr/bin/env python3
"""A stand-in for Splunk's management port with the two Microsoft add-ons installed, for the
Molecule tests.

It serves only the calls the role makes, and answers the way Splunk Enterprise 10.4.6 did on
30 December 2026 with the Splunk Add-on for Microsoft Security 5.1.0 and the Splunk Add-on for
Microsoft Cloud Services 6.3.5. Everything is kept in memory:

  GET    /services/server/info                                   version and kvStoreStatus
  GET    /services/apps/local/{app}                              an add-on's version
  GET    /servicesNS/nobody/{app}/{handler}                      every object of a handler
  POST   /servicesNS/nobody/{app}/{handler}                      make one, from a form with its name
  POST   /servicesNS/nobody/{app}/{handler}/{name}               change one
  DELETE /servicesNS/nobody/{app}/{handler}/{name}               remove one
  GET    /servicesNS/nobody/{app}/storage/passwords/{id}         one credential, in clear
  POST   /servicesNS/nobody/{app}/storage/passwords[/{id}]       make or change one
  DELETE /servicesNS/nobody/{app}/storage/passwords/{id}         remove one

Like those add-ons, it gives a secret back as six asterisks, gives numbers back as text and
disabled as true or false, fills in the settings nobody gave, answers 400 to a setting it does
not know and to a new object with a required setting missing, and wraps its own errors in a
500: one name that is not there, a name that is taken, and an input changed without the
settings its handler insists on every time. It makes an account without trying its secret, as
they do.

Test helpers:
  GET    /mock/state      every object, with its secrets in clear, and the credentials kept
  GET    /mock/stats      request counters
  POST   /mock/set        {"kvstore": "failed"}, {"unavailable": N} for N answers of 503,
                          {"starting": N} for a key value store that says starting N times,
                          {"app": "...", "version": "..."}, {"app": "...", "disabled": true}
                          or {"app": "...", "installed": false}
  POST   /mock/shutdown   stop the server

Usage: mock_splunk.py [--port 18089]
"""

from __future__ import annotations

import argparse
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

# Made-up credentials the tests sign in with. Nothing real.
USERNAME = "admin"
PASSWORD = "molecule-admin-password"
TOKEN = "molecule-splunk-token"
BASIC = "Basic " + base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()

MASK = "******"
SECURITY = "Splunk_TA_MS_Security"
CLOUD = "Splunk_TA_microsoft-cloudservices"
ALL_EVENT_TYPES = "AlertInfo,AlertEvidence,DeviceInfo,DeviceNetworkInfo,DeviceProcessEvents"

# Each handler: the settings it knows, those a new object must bring, those it keeps encrypted,
# those every change must bring, and what it fills in.
HANDLERS = {
    SECURITY: {
        "Splunk_TA_MS_Security_account": {
            "known": (
                "username",
                "tenant_id",
                "auth_type",
                "password",
                "certificate_private_key",
                "certificate_password",
            ),
            "required": ("username", "tenant_id"),
            "secret": ("password", "certificate_private_key", "certificate_password"),
            "always": (),
            "filled": {},
        },
        "Splunk_TA_MS_Security_microsoft_365_defender_endpoint_incidents": {
            "known": (
                "azure_app_account",
                "tenant_id",
                "start_date",
                "environment",
                "request_timeout",
                "lookback",
                "max_query_window_days",
                "interval",
                "index",
            ),
            "required": ("azure_app_account", "environment", "index", "interval"),
            "secret": (),
            "always": ("azure_app_account",),
            "filled": {"lookback": "0", "request_timeout": "60", "sourcetype": "ms365:defender:incident"},
        },
        "Splunk_TA_MS_Security_microsoft_defender_event_hub": {
            "known": (
                "azure_app_account",
                "event_hub_namespace",
                "event_hub_name",
                "consumer_group",
                "streaming_event_types",
                "index",
            ),
            "required": (
                "azure_app_account",
                "event_hub_namespace",
                "event_hub_name",
                "consumer_group",
                "index",
            ),
            "secret": (),
            "always": ("azure_app_account",),
            "filled": {
                "interval": "0",
                "sourcetype": "ms:defender:eventhub",
                "streaming_event_types": ALL_EVENT_TYPES,
            },
        },
    },
    CLOUD: {
        "splunk_ta_mscs_azureaccount": {
            "known": (
                "client_id",
                "tenant_id",
                "auth_type",
                "client_secret",
                "certificate_private_key",
                "certificate_password",
                "account_class_type",
            ),
            "required": ("client_id", "tenant_id"),
            "secret": ("client_secret", "certificate_private_key", "certificate_password"),
            "always": (),
            "filled": {},
        },
        "splunk_ta_mscs_mscs_azure_event_hub": {
            "known": (
                "account",
                "event_hub_namespace",
                "event_hub_name",
                "consumer_group",
                "max_wait_time",
                "max_batch_size",
                "use_amqp_over_websocket",
                "sourcetype",
                "index",
                "interval",
            ),
            "required": ("account", "event_hub_namespace", "event_hub_name", "index", "interval"),
            "secret": (),
            "always": ("account",),
            "filled": {"sourcetype": "mscs:azure:eventhub"},
        },
    },
}


def wrapped(kind, text):
    """An add-on's own error, as Splunk passes it on."""
    return (
        f'Unexpected error "<class \'{kind}\'>" from python handler: "{text}". '
        "See splunkd.log/python.log for more details."
    )


def rest_error(status, text):
    return wrapped("splunktaucclib.rest_handler.error.RestError", f"REST Error [{status}]: {text}")


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.kvstore = "ready"
        self.starting = 0
        self.unavailable = 0
        self.apps = {
            SECURITY: {
                "version": "5.1.0",
                "disabled": False,
                "label": "Splunk Add-on for Microsoft Security",
            },
            CLOUD: {
                "version": "6.3.5",
                "disabled": False,
                "label": "Splunk Add-on for Microsoft Cloud Services",
            },
        }
        # {app: {handler: {name: {setting: text}}}}, with disabled kept as a bool.
        self.objects = {app: {handler: {} for handler in handlers} for app, handlers in HANDLERS.items()}
        # {app: {"realm:name:": password}}
        self.credentials = {app: {} for app in HANDLERS}
        self.stats = {
            "requests": 0,
            "reads": 0,
            "writes": 0,
            "refused_sign_ins": 0,
            "unavailable": 0,
            "starting": 0,
        }


STATE = State()


class Handler(BaseHTTPRequestHandler):
    server_version = "MockSplunk/1.0"

    def log_message(self, *_args):
        pass

    # Responses ------------------------------------------------------------------------------

    def send(self, status, body=None):
        raw = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def refuse(self, status, text):
        self.send(status, {"messages": [{"type": "ERROR", "text": text}]})

    def entries(self, status, entries):
        self.send(status, {"entry": [{"name": name, "content": content} for name, content in entries]})

    def form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        return {key: values[0] for key, values in parse_qs(raw, keep_blank_values=True).items()}

    # Routing --------------------------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        self.route("GET")

    def do_POST(self):  # noqa: N802
        self.route("POST")

    def do_DELETE(self):  # noqa: N802
        self.route("DELETE")

    def route(self, method):
        parts = [unquote(part) for part in urlsplit(self.path).path.split("/") if part]
        with STATE.lock:
            if parts[:1] == ["mock"]:
                return self.mock(method, parts[1:])
            STATE.stats["requests"] += 1
            if STATE.unavailable > 0:
                STATE.unavailable -= 1
                STATE.stats["unavailable"] += 1
                return self.refuse(503, "Splunkd daemon is not responding")
            if self.headers.get("Authorization") not in (BASIC, f"Bearer {TOKEN}"):
                STATE.stats["refused_sign_ins"] += 1
                return self.refuse(401, "Unauthorized")
            STATE.stats["reads" if method == "GET" else "writes"] += 1
            if parts == ["services", "server", "info"] and method == "GET":
                store = STATE.kvstore
                if STATE.starting > 0:
                    STATE.starting -= 1
                    STATE.stats["starting"] += 1
                    store = "starting"
                content = {"version": "10.4.6", "serverName": "splunk", "kvStoreStatus": store}
                return self.entries(200, [("server-info", content)])
            if parts[:3] == ["services", "apps", "local"] and len(parts) == 4 and method == "GET":
                app = STATE.apps.get(parts[3])
                if app is None:
                    return self.refuse(404, f"Could not find object id={parts[3]}")
                return self.entries(200, [(parts[3], app)])
            if parts[:2] == ["servicesNS", "nobody"] and len(parts) >= 4 and parts[2] in STATE.apps:
                if parts[3:5] == ["storage", "passwords"]:
                    return self.credentials(method, parts[2], parts[5:])
                if parts[3] in HANDLERS[parts[2]]:
                    return self.objects(method, parts[2], parts[3], parts[4:])
            return self.refuse(404, "Not Found")

    def mock(self, method, parts):
        if parts == ["stats"]:
            return self.send(200, STATE.stats)
        if parts == ["state"]:
            return self.send(
                200, {"objects": STATE.objects, "credentials": STATE.credentials, "kvstore": STATE.kvstore}
            )
        if method == "POST" and parts == ["set"]:
            length = int(self.headers.get("Content-Length") or 0)
            asked = json.loads(self.rfile.read(length) or b"{}")
            if "kvstore" in asked:
                STATE.kvstore = asked["kvstore"]
            if "unavailable" in asked:
                STATE.unavailable = int(asked["unavailable"])
            if "starting" in asked:
                STATE.starting = int(asked["starting"])
            if "app" in asked:
                if asked.get("installed") is False:
                    STATE.apps.pop(asked["app"], None)
                else:
                    app = STATE.apps.setdefault(
                        asked["app"], {"version": "0.0.0", "disabled": False, "label": ""}
                    )
                    app.update({key: asked[key] for key in ("version", "disabled") if key in asked})
            return self.send(200, {"set": asked})
        if method == "POST" and parts == ["shutdown"]:
            self.send(200, {"stopping": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return None
        return self.refuse(404, "No such mock endpoint.")

    # The add-ons' objects --------------------------------------------------------------------

    def objects(self, method, app, handler, rest):
        rules = HANDLERS[app][handler]
        held = STATE.objects[app][handler]

        def shown(content):
            out = {**rules["filled"], **content}
            return {key: (MASK if key in rules["secret"] else value) for key, value in out.items()}

        if not rest:
            if method == "GET":
                return self.entries(200, [(name, shown(content)) for name, content in sorted(held.items())])
            if method != "POST":
                return self.refuse(405, "Method Not Allowed")
            form = self.form()
            name = form.pop("name", "")
            unknown = sorted(set(form) - set(rules["known"]))
            if unknown:
                return self.refuse(400, f'Argument "{unknown[0]}" is not supported by this handler.')
            missing = sorted(set(rules["required"]) - set(form))
            if not name or missing:
                gone = ", ".join((["name"] if not name else []) + missing)
                return self.refuse(400, f"The following required arguments are missing: {gone}.")
            if name in held:
                return self.refuse(500, rest_error(409, f'Conflict -- Name "{name}" is already in use'))
            held[name] = {**form, "disabled": False}
            return self.entries(201, [(name, shown(held[name]))])

        name = rest[0]
        if len(rest) != 1:
            return self.refuse(404, "Not Found")
        if name not in held:
            return self.refuse(500, rest_error(404, f"Not Found -- Could not find object id={name}"))
        if method == "GET":
            return self.entries(200, [(name, shown(held[name]))])
        if method == "DELETE":
            del held[name]
            return self.entries(200, [])
        if method != "POST":
            return self.refuse(405, "Method Not Allowed")
        form = self.form()
        if set(form) == {"disabled"}:
            held[name]["disabled"] = form["disabled"] in ("1", "true")
            return self.entries(200, [(name, shown(held[name]))])
        unknown = sorted(set(form) - set(rules["known"]))
        if unknown:
            return self.refuse(400, f'Argument "{unknown[0]}" is not supported by this handler.')
        for needed in rules["always"]:
            if needed not in form:
                return self.refuse(500, wrapped("ValueError", f"Configuration error: {needed} is required"))
        held[name].update(form)
        return self.entries(200, [(name, shown(held[name]))])

    # The credential store --------------------------------------------------------------------

    def credentials(self, method, app, rest):
        kept = STATE.credentials[app]

        def entry(key):
            realm, name = key.split(":")[:2]
            return (
                key,
                {"realm": realm, "username": name, "clear_password": kept[key], "encr_password": MASK},
            )

        if not rest:
            if method != "POST":
                return self.refuse(405, "Method Not Allowed")
            form = self.form()
            key = f"{form.get('realm', '')}:{form.get('name', '')}:"
            if not form.get("name") or "password" not in form:
                return self.refuse(400, "The following required arguments are missing: name, password.")
            if key in kept:
                return self.refuse(409, f"A credential with the name {key} already exists.")
            kept[key] = form["password"]
            return self.entries(201, [entry(key)])
        key = rest[0]
        if len(rest) != 1 or key not in kept:
            return self.refuse(404, f"Could not find object id={key}")
        if method == "GET":
            return self.entries(200, [entry(key)])
        if method == "DELETE":
            del kept[key]
            return self.entries(200, [])
        if method == "POST":
            kept[key] = self.form().get("password", "")
            return self.entries(200, [entry(key)])
        return self.refuse(405, "Method Not Allowed")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=18089)
    args = parser.parse_args()
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
