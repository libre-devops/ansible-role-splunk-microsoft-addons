#!/usr/bin/python
# Copyright (c) 2026 Craig Thacker (Libre DevOps)
# MIT License (see LICENSE)

"""Make the accounts, inputs and other objects of Splunk add-ons match a desired state."""

from __future__ import annotations

DOCUMENTATION = r"""
---
module: splunk_addon_objects
short_description: Make the accounts, inputs and other objects of Splunk add-ons match a desired state
description:
  - Reads each object through its add-on's own REST handler on Splunk's management port, and
    creates, updates, enables, disables or removes it so that it matches the desired state.
    These are the handlers Splunk Web uses for an add-on's Configuration and Inputs pages, so
    nothing is written to a C(.conf) file and Splunk is not restarted.
  - Only the settings you give are compared. When one differs, every setting you gave is sent,
    because some handlers refuse an update that leaves a required setting out.
  - Splunk never gives a secret back, so each object's secrets are compared by fingerprint. A
    SHA-256 of them is kept in the add-on's part of Splunk's credential store, in the realm
    C(ansible_splunk_addon_objects), beside the secrets the add-on keeps there itself. A later
    run sends the secrets again only when the fingerprint differs, so a renewed certificate is
    noticed and an unchanged one changes nothing.
  - Before it changes anything it checks that Splunk answers and takes the sign-in, that each
    add-on named is installed and enabled, and, when asked, that the key value store is ready.
  - Supports check mode (reports the plan and changes nothing) and diff mode.
  - Uses only the Python standard library and Ansible's own HTTP helper.
version_added: "1.0.0"
author:
  - Craig Thacker
options:
  url:
    description: Splunk's management address, as the host this runs on reaches it.
    type: str
    default: https://127.0.0.1:8089
  username:
    description: The Splunk user to sign in as, with I(password).
    type: str
    default: admin
  password:
    description: The user's password. Give this, I(password_file) or I(token).
    type: str
  password_file:
    description:
      - A file on the host the module runs on that holds the user's password and nothing else,
        with or without a line ending after it. The password is read there, so it need never
        reach the control node.
    type: path
  token:
    description:
      - A Splunk authentication token, sent as a bearer token. Give this, I(password) or
        I(password_file).
    type: str
  objects:
    description: The desired state, one entry per object, made in this order.
    type: list
    elements: dict
    required: true
    suboptions:
      app:
        description: The add-on's folder name, for example C(Splunk_TA_MS_Security).
        type: str
        required: true
      endpoint:
        description:
          - The REST handler that holds the object, from the add-on's C(restmap.conf), for
            example C(Splunk_TA_MS_Security_account).
        type: str
        required: true
      name:
        description: The object's name.
        type: str
        required: true
      state:
        description: Whether the object is there.
        type: str
        choices: [present, absent]
        default: present
      enabled:
        description:
          - Whether an input runs. Left out, a new input is enabled and an existing one is left
            as it is.
        type: bool
      settings:
        description:
          - The object's settings, by the names the add-on's C(.conf.spec) files give them.
            A setting whose value is null is left alone.
        type: dict
        default: {}
      secrets:
        description: Settings Splunk keeps encrypted and never gives back, such as a client secret.
        type: dict
        default: {}
      secret_files:
        description:
          - Secret settings read from files on the host this runs on, each by the setting's
            name. A private key given this way never leaves that host.
        type: dict
        default: {}
  update_secrets:
    description:
      - C(on_change) sends an object's secrets when it is made, and afterwards when their
        fingerprint differs from the one kept. C(always) sends them on every run.
    type: str
    choices: [on_change, always]
    default: on_change
  minimum_versions:
    description: The lowest version of each add-on to accept, by the add-on's folder name.
    type: dict
    default: {}
  kvstore:
    description:
      - C(ready) stops before any change unless Splunk's key value store is ready. Add-ons that
        keep their checkpoints there collect nothing without it.
    type: str
    choices: [ready, ignore]
    default: ignore
  wait:
    description:
      - Seconds to wait for Splunk to answer before giving up, for a Splunk that is still starting.
        With I(kvstore=ready), a key value store that reports C(starting) is given as long.
    type: int
    default: 0
  timeout:
    description: Seconds to wait for each HTTP response.
    type: int
    default: 60
  validate_certs:
    description: Check Splunk's TLS certificate.
    type: bool
    default: true
notes:
  - The user needs the rights Splunk Web asks of whoever sets the add-on up, and
    C(list_storage_passwords) and C(edit_storage_passwords) for the fingerprints. The C(admin)
    role has them all.
  - The first run over an object that somebody made by hand has no fingerprint to compare with,
    so it sends the secrets once.
  - A secret changed in Splunk Web is not noticed. Run once with I(update_secrets=always) to
    put it back.
seealso:
  - name: Splunk Add-on for Microsoft Security
    link: https://splunkbase.splunk.com/app/6207
  - name: Splunk Add-on for Microsoft Cloud Services
    link: https://splunkbase.splunk.com/app/3110
  - name: Splunk REST API reference, storage/passwords
    link: https://help.splunk.com/en/splunk-enterprise/rest-api-reference
"""

EXAMPLES = r"""
- name: Keep an account and an input of the Splunk Add-on for Microsoft Security
  splunk_addon_objects:
    password: "{{ splunk_admin_password }}"
    kvstore: ready
    minimum_versions:
      Splunk_TA_MS_Security: 5.1.0
    objects:
      - app: Splunk_TA_MS_Security
        endpoint: Splunk_TA_MS_Security_account
        name: microsoft
        settings:
          username: 22222222-2222-4222-8222-222222222222
          tenant_id: 11111111-1111-4111-8111-111111111111
          auth_type: client_certificate
        secret_files:
          certificate_private_key: /opt/splunk/etc/auth/microsoft.pem
      - app: Splunk_TA_MS_Security
        endpoint: Splunk_TA_MS_Security_microsoft_365_defender_endpoint_incidents
        name: incidents
        settings:
          azure_app_account: microsoft
          environment: commercial-graph-api
          interval: 300
          index: main

- name: Stop an input without removing it
  splunk_addon_objects:
    token: "{{ splunk_token }}"
    objects:
      - app: Splunk_TA_microsoft-cloudservices
        endpoint: splunk_ta_mscs_mscs_azure_event_hub
        name: sentinel
        enabled: false
"""

RETURN = r"""
results:
  description: One entry per object, in the order given.
  returned: always
  type: list
  elements: dict
  contains:
    app:
      description: The add-on's folder name.
      type: str
    endpoint:
      description: The REST handler.
      type: str
    name:
      description: The object's name.
      type: str
    created:
      description: Whether the object was made (or, in check mode, would be).
      type: bool
    removed:
      description: Whether the object was removed (or would be).
      type: bool
    updated:
      description: The settings that differed, by name.
      type: list
    secrets_updated:
      description: Whether the object's secrets were sent.
      type: bool
    enabled:
      description: Whether the object is enabled after this.
      type: bool
    changed:
      description: Whether anything about the object changed (or would).
      type: bool
splunk_version:
  description: Splunk's version.
  returned: always
  type: str
apps:
  description: The version of each add-on named, by its folder name.
  returned: always
  type: dict
requests:
  description: How many requests were sent.
  returned: always
  type: int
"""

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import ssl  # noqa: E402
import time  # noqa: E402
from urllib.error import HTTPError, URLError  # noqa: E402
from urllib.parse import quote, urlencode  # noqa: E402

from ansible.module_utils.basic import AnsibleModule  # noqa: E402
from ansible.module_utils.urls import open_url  # noqa: E402

FINGERPRINT_REALM = "ansible_splunk_addon_objects"
TRUE = ("1", "true", "t", "yes", "y", "on")
FALSE = ("0", "false", "f", "no", "n", "off", "")
# Splunk answers 503 while it starts, and an add-on's handler can be gone for a moment when
# another of its objects has just changed.
RETRY_STATUSES = (502, 503, 504)
RETRIES = 5
HANDLER_ERROR = re.compile(r'from python handler: "(.*)"\. See splunkd\.log', re.DOTALL)
REST_ERROR = re.compile(r"REST Error \[(\d{3})\]")
# Seconds between looks at a key value store that is still starting.
STORE_PAUSE = 5

KVSTORE_HELP = (
    "Add-ons that keep their checkpoints there collect nothing until it is. Splunk's mongod.log says why: "
    "its MongoDB 8.0 does not start on Linux 6.19 or later, for one."
)


class SplunkError(Exception):
    """A request Splunk refused, or that never reached it."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------------------------
# Pure helpers (unit tested)
# ---------------------------------------------------------------------------------------------


def as_text(value):
    """A setting as Splunk keeps it: text, with true and false as 1 and 0, and a list joined by commas."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):  # noqa: UP038
        return ",".join(as_text(item) for item in value)
    return str(value)


def is_true(value):
    """Whether Splunk means yes by a value. Anything it does not use for yes or no is not a yes."""
    return as_text(value).strip().lower() in TRUE


def same(wanted, held):
    """Whether Splunk already holds a setting as wanted. Splunk gives numbers back as text, and
    true and false in several spellings."""
    if isinstance(wanted, bool) or isinstance(held, bool):
        both = (as_text(wanted).strip().lower(), as_text(held).strip().lower())
        if all(text in TRUE + FALSE for text in both):
            return is_true(wanted) == is_true(held)
    return as_text(wanted) == as_text(held)


def differences(settings, content):
    """The names of the settings Splunk does not hold as wanted, in order."""
    return sorted(name for name, value in settings.items() if not same(value, content.get(name)))


def fingerprint(secrets):
    """What stands for an object's secrets in the credential store: a hash that shows whether
    they changed and cannot be turned back into them. Empty when there are none."""
    if not secrets:
        return ""
    canonical = json.dumps({name: as_text(value) for name, value in secrets.items()}, sort_keys=True)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def reason(body):
    """What Splunk said was wrong, without the wrapper an add-on's handler puts round its own error."""
    if not isinstance(body, dict):
        return str(body)
    texts = [message.get("text", "") for message in body.get("messages", []) if isinstance(message, dict)]
    text = " ".join(part for part in texts if part) or str(body.get("raw", ""))
    inner = HANDLER_ERROR.search(text)
    return inner.group(1) if inner else text


def real_status(status, text):
    """An add-on's handler answers 500 around an error of its own, which names the real status."""
    inner = REST_ERROR.search(text)
    return int(inner.group(1)) if inner else status


def version_tuple(version):
    """A version's leading numbers, so that 5.10.0 is later than 5.9.0."""
    return tuple(int(part) for part in re.findall(r"\d+", str(version).split("-")[0])[:4])


def older(version, minimum):
    """Whether a version is before the lowest one accepted."""
    return version_tuple(version) < version_tuple(minimum)


def short(mark):
    """Enough of a fingerprint to tell two apart in a diff, and too little to test guesses against."""
    return mark[:19] if mark else ""


def fingerprint_name(endpoint, name):
    """The name a fingerprint is kept under. The credential store joins realm and name with colons."""
    return f"{endpoint}.{name}".replace(":", "_")


def check_object(wanted):
    """Refuse an entry that cannot be right, before anything is sent."""
    label = f"{wanted['app']}/{wanted['endpoint']}/{wanted['name']}"
    for part in ("app", "endpoint", "name"):
        if not wanted[part] or "/" in wanted[part]:
            raise ValueError(f"{label}: {part} must be a name, with no slash in it.")
    both = sorted(set(wanted["secrets"]) & set(wanted["secret_files"]))
    if both:
        raise ValueError(f"{label}: give {', '.join(both)} in secrets or in secret_files, not both.")
    plain = sorted((set(wanted["secrets"]) | set(wanted["secret_files"])) & set(wanted["settings"]))
    if plain:
        raise ValueError(f"{label}: {', '.join(plain)} is a secret and a setting. Give it once.")
    if "disabled" in wanted["settings"]:
        raise ValueError(f"{label}: use enabled, not the disabled setting.")
    if wanted["state"] == "absent" and wanted["enabled"] is not None:
        raise ValueError(f"{label}: an object that is absent is neither enabled nor disabled.")


# ---------------------------------------------------------------------------------------------
# Splunk
# ---------------------------------------------------------------------------------------------


class SplunkClient:
    """As much of Splunk's REST interface as the add-ons' objects need."""

    def __init__(
        self,
        url,
        username="admin",
        password="",  # noqa: S107
        token="",  # noqa: S107
        timeout=60,
        validate_certs=True,
        opener=None,
        sleep=None,
        clock=None,
    ):
        self.root = url.rstrip("/")
        if token:
            self.authorization = "Bearer " + token
        else:
            pair = f"{username}:{password}".encode()
            self.authorization = "Basic " + base64.b64encode(pair).decode("ascii")
        self.timeout = timeout
        self.validate_certs = validate_certs
        self.opener = opener or open_url
        self.sleep = sleep or time.sleep
        self.clock = clock or time.monotonic
        self.requests = 0
        self._listed = {}

    def request(self, method, path, fields=None, wait=0):
        """Send a request and return the parsed JSON body. A Splunk that is starting or reloading
        is asked again: for as long as wait says, or a few times."""
        url = f"{self.root}{path}?output_mode=json" + ("&count=0" if method == "GET" else "")
        headers = {"Authorization": self.authorization, "Accept": "application/json"}
        data = None
        if fields is not None:
            data = urlencode({name: as_text(value) for name, value in fields.items()}).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        give_up = self.clock() + wait
        attempt = 0
        while True:
            self.requests += 1
            try:
                response = self.opener(
                    url,
                    method=method,
                    data=data,
                    headers=headers,
                    timeout=self.timeout,
                    validate_certs=self.validate_certs,
                    follow_redirects="none",
                )
                raw = response.read()
                return json.loads(raw) if raw else {}
            except HTTPError as error:
                raw = error.read() if hasattr(error, "read") else b""
                try:
                    parsed = json.loads(raw) if raw else {}
                except ValueError:
                    parsed = {"raw": raw.decode("utf-8", "replace")[:500]}
                said = reason(parsed)
                status = real_status(error.code, said)
                problem = SplunkError(
                    f"{method} {path} returned {status}: {said or 'no reason given'}", status
                )
                if error.code not in RETRY_STATUSES:
                    raise problem from error
                cause = error
            except (URLError, OSError) as error:
                why = getattr(error, "reason", None) or error
                problem = SplunkError(f"{method} {path} failed: {why}")
                # Asking again does not make a certificate any more trusted.
                if isinstance(why, ssl.SSLError) or isinstance(error, ssl.SSLError):
                    raise problem from error
                cause = error
            attempt += 1
            if self.clock() >= give_up and attempt > (0 if wait else RETRIES):
                raise problem from cause
            self.sleep(min(2 * attempt, 10))

    @staticmethod
    def handler(app, endpoint):
        return f"/servicesNS/nobody/{quote(app, safe='')}/{quote(endpoint, safe='')}"

    def content(self, path, wait=0):
        """The content of the one entry a path answers with."""
        entries = self.request("GET", path, wait=wait).get("entry") or []
        if not entries or not isinstance(entries[0].get("content"), dict):
            raise SplunkError(
                f"GET {path} did not answer as Splunk does. Is {self.root} its management port?"
            )
        return entries[0]["content"]

    # Splunk itself ---------------------------------------------------------------------------

    def server(self, wait=0, store=False):
        """Splunk's version and the state of its key value store, which is also the first sign
        that the address and the sign-in are right. With store, a key value store that is still
        starting is given the same time as Splunk itself."""
        give_up = self.clock() + wait
        while True:
            try:
                content = self.content("/services/server/info", wait=wait)
            except SplunkError as error:
                if error.status == 401:
                    raise SplunkError(f"Splunk at {self.root} refused the sign-in.", 401) from error
                raise
            found = {
                "version": str(content.get("version", "")),
                "kvstore": str(content.get("kvStoreStatus", "")),
            }
            if not store or found["kvstore"] != "starting" or self.clock() >= give_up:
                return found
            self.sleep(STORE_PAUSE)

    def app(self, name):
        """An add-on's version, or why it cannot be used."""
        try:
            content = self.content(f"/services/apps/local/{quote(name, safe='')}")
        except SplunkError as error:
            if error.status == 404:
                raise SplunkError(
                    f"The add-on {name} is not installed in Splunk at {self.root}.", 404
                ) from error
            raise
        if is_true(content.get("disabled")):
            raise SplunkError(f"The add-on {name} is installed and disabled. Enable it in Splunk first.")
        return str(content.get("version", ""))

    # Objects ---------------------------------------------------------------------------------

    def objects(self, app, endpoint):
        """Every object a handler holds, by name. A handler answers 500 for one name that is not
        there, so the list is what is asked for, once until something in it changes."""
        key = (app, endpoint)
        if key not in self._listed:
            body = self.request("GET", self.handler(app, endpoint))
            self._listed[key] = {entry["name"]: entry.get("content", {}) for entry in body.get("entry", [])}
        return self._listed[key]

    def create(self, app, endpoint, name, fields):
        self._listed.pop((app, endpoint), None)
        self.request("POST", self.handler(app, endpoint), {"name": name, **fields})

    def update(self, app, endpoint, name, fields):
        self._listed.pop((app, endpoint), None)
        self.request("POST", f"{self.handler(app, endpoint)}/{quote(name, safe='')}", fields)

    def delete(self, app, endpoint, name):
        self._listed.pop((app, endpoint), None)
        self.request("DELETE", f"{self.handler(app, endpoint)}/{quote(name, safe='')}")

    # Fingerprints ----------------------------------------------------------------------------

    def _fingerprint_path(self, app, name=None):
        path = f"/servicesNS/nobody/{quote(app, safe='')}/storage/passwords"
        return path if name is None else f"{path}/{quote(f'{FINGERPRINT_REALM}:{name}:', safe='')}"

    def kept_fingerprint(self, app, name):
        """The fingerprint kept for an object, or nothing."""
        try:
            body = self.request("GET", self._fingerprint_path(app, name))
        except SplunkError as error:
            if error.status == 404:
                return ""
            raise
        entries = body.get("entry", [])
        return str(entries[0].get("content", {}).get("clear_password", "")) if entries else ""

    def keep_fingerprint(self, app, name, value, there):
        if there:
            self.request("POST", self._fingerprint_path(app, name), {"password": value})
        else:
            self.request(
                "POST",
                self._fingerprint_path(app),
                {"realm": FINGERPRINT_REALM, "name": name, "password": value},
            )

    def forget_fingerprint(self, app, name):
        try:
            self.request("DELETE", self._fingerprint_path(app, name))
        except SplunkError as error:
            if error.status != 404:
                raise


# ---------------------------------------------------------------------------------------------
# The desired state
# ---------------------------------------------------------------------------------------------


def read_secret(path):
    """A secret from a file on this host, as it is written."""
    try:
        with open(path, encoding="utf-8") as file:
            text = file.read()
    except OSError as error:
        raise ValueError(f"{path}: {error.strerror or error}") from error
    if not text.strip():
        raise ValueError(f"{path} is empty.")
    return text


def one_line(text):
    """A password from a file: what the file holds, less the line ending an editor leaves after it."""
    return text.rstrip("\r\n")


def apply_object(client, wanted, update_secrets, check_mode, read=read_secret):
    """Make one object match, and say what that took."""
    app, endpoint, name = wanted["app"], wanted["endpoint"], wanted["name"]
    settings = {key: value for key, value in wanted["settings"].items() if value is not None}
    secrets = {key: value for key, value in wanted["secrets"].items() if value is not None}
    for key, path in wanted["secret_files"].items():
        secrets[key] = read(path)
    mark = fingerprint(secrets)
    marked_as = fingerprint_name(endpoint, name)

    held = client.objects(app, endpoint).get(name)
    result = {
        "app": app,
        "endpoint": endpoint,
        "name": name,
        "created": False,
        "removed": False,
        "updated": [],
        "secrets_updated": False,
        "enabled": None,
        "changed": False,
        "_before": None,
        "_after": None,
    }

    if wanted["state"] == "absent":
        if held is not None:
            result.update(
                removed=True, changed=True, _before={"state": "present"}, _after={"state": "absent"}
            )
            if not check_mode:
                client.delete(app, endpoint, name)
                client.forget_fingerprint(app, marked_as)
        return result

    # Looked for even when the object is new: somebody may have removed it in Splunk Web, which
    # leaves its fingerprint behind.
    kept = client.kept_fingerprint(app, marked_as) if secrets else ""
    # When anything is sent, everything is: the secrets go with a changed setting too.
    if held is None:
        result.update(created=True, secrets_updated=bool(secrets), changed=True)
        if not check_mode:
            client.create(app, endpoint, name, {**settings, **secrets})
    else:
        result["updated"] = differences(settings, held)
        renewed = bool(secrets) and (update_secrets == "always" or kept != mark)
        if result["updated"] or renewed:
            result.update(secrets_updated=bool(secrets), changed=True)
            if not check_mode:
                client.update(app, endpoint, name, {**settings, **secrets})
    if result["secrets_updated"] and kept != mark and not check_mode:
        client.keep_fingerprint(app, marked_as, mark, there=bool(kept))

    # A new input starts enabled, and an input nobody asked about stays as it is.
    was_enabled = None if held is None else not is_true(held.get("disabled"))
    result["enabled"] = wanted["enabled"] if wanted["enabled"] is not None else was_enabled
    if held is None and result["enabled"] is None:
        result["enabled"] = True
    if wanted["enabled"] is not None and wanted["enabled"] != (True if held is None else was_enabled):
        result["changed"] = True
        if not check_mode:
            client.update(app, endpoint, name, {"disabled": not wanted["enabled"]})

    shown = sorted(settings)
    result["_before"] = (
        None
        if held is None
        else {
            "settings": {key: as_text(held.get(key)) for key in shown},
            "secrets": short(kept),
            "enabled": was_enabled,
        }
    )
    result["_after"] = {
        "settings": {key: as_text(settings[key]) for key in shown},
        "secrets": short(mark if result["secrets_updated"] else kept),
        "enabled": result["enabled"],
    }
    return result


def strip_private(result):
    return {key: value for key, value in result.items() if not key.startswith("_")}


def main():
    module = AnsibleModule(
        argument_spec={
            "url": {"type": "str", "default": "https://127.0.0.1:8089"},
            "username": {"type": "str", "default": "admin"},
            "password": {"type": "str", "no_log": True},
            "password_file": {"type": "path", "no_log": False},
            "token": {"type": "str", "no_log": True},
            "objects": {
                "type": "list",
                "elements": "dict",
                "required": True,
                "options": {
                    "app": {"type": "str", "required": True},
                    "endpoint": {"type": "str", "required": True},
                    "name": {"type": "str", "required": True},
                    "state": {"type": "str", "choices": ["present", "absent"], "default": "present"},
                    "enabled": {"type": "bool"},
                    "settings": {"type": "dict", "default": {}},
                    "secrets": {"type": "dict", "default": {}, "no_log": True},
                    "secret_files": {"type": "dict", "default": {}, "no_log": False},
                },
            },
            "update_secrets": {
                "type": "str",
                "choices": ["on_change", "always"],
                "default": "on_change",
                "no_log": False,
            },
            "minimum_versions": {"type": "dict", "default": {}},
            "kvstore": {"type": "str", "choices": ["ready", "ignore"], "default": "ignore"},
            "wait": {"type": "int", "default": 0},
            "timeout": {"type": "int", "default": 60},
            "validate_certs": {"type": "bool", "default": True},
        },
        required_one_of=[("password", "password_file", "token")],
        mutually_exclusive=[("password", "password_file", "token")],
        supports_check_mode=True,
    )
    params = module.params
    password = params["password"] or ""
    if params["password_file"]:
        try:
            password = one_line(read_secret(params["password_file"]))
        except ValueError as error:
            module.fail_json(msg=str(error), changed=False, results=[], splunk_version="", apps={})
    client = SplunkClient(
        params["url"],
        username=params["username"],
        password=password,
        token=params["token"] or "",
        timeout=params["timeout"],
        validate_certs=params["validate_certs"],
    )

    results, versions, server = [], {}, {"version": ""}
    try:
        for wanted in params["objects"]:
            check_object(wanted)
        server = client.server(wait=params["wait"], store=params["kvstore"] == "ready")
        if params["kvstore"] == "ready" and server["kvstore"] != "ready":
            state = server["kvstore"] or "not reported"
            raise SplunkError(f"Splunk's key value store is {state}, not ready. {KVSTORE_HELP}")
        for name in dict.fromkeys(wanted["app"] for wanted in params["objects"]):
            versions[name] = client.app(name)
            minimum = params["minimum_versions"].get(name)
            if minimum and older(versions[name], minimum):
                raise SplunkError(f"The add-on {name} is {versions[name]}, and {minimum} or later is needed.")
        for wanted in params["objects"]:
            results.append(apply_object(client, wanted, params["update_secrets"], module.check_mode))
    except (SplunkError, ValueError) as error:
        module.fail_json(
            msg=str(error),
            results=[strip_private(result) for result in results],
            splunk_version=server["version"],
            apps=versions,
        )

    label = "{app}/{endpoint}/{name}".format
    module.exit_json(
        changed=any(result["changed"] for result in results),
        results=[strip_private(result) for result in results],
        splunk_version=server["version"],
        apps=versions,
        requests=client.requests,
        diff={
            "before": {label(**result): result["_before"] for result in results},
            "after": {label(**result): result["_after"] for result in results},
        },
    )


if __name__ == "__main__":
    main()
