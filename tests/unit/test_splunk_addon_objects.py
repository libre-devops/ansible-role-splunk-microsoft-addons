"""Unit tests for library/splunk_addon_objects.py."""

import io
import json
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs

import pytest
import splunk_addon_objects as m

ROOT = "https://splunk.example.test:8089"
APP = "Splunk_TA_MS_Security"
ACCOUNT = "Splunk_TA_MS_Security_account"
INPUT = "Splunk_TA_MS_Security_microsoft_365_defender_endpoint_incidents"
KEPT = f"/servicesNS/nobody/{APP}/storage/passwords"


# --- helpers ---------------------------------------------------------------------------------


class Response:
    def __init__(self, body=None):
        self.body = b"" if body is None else json.dumps(body).encode()

    def read(self):
        return self.body


def http_error(code, text=""):
    raw = json.dumps({"messages": [{"type": "ERROR", "text": text}]}).encode()
    return HTTPError(ROOT, code, "error", {}, io.BytesIO(raw))


def handler_error(code, text):
    """An add-on's own error, wrapped in a 500 as Splunk passes it on."""
    kind = "splunktaucclib.rest_handler.error.RestError"
    return http_error(
        500,
        f"Unexpected error \"<class '{kind}'>\" from python handler: "
        f'"REST Error [{code}]: {text}". See splunkd.log/python.log for more details.',
    )


def listed(**objects):
    return {"entry": [{"name": name, "content": content} for name, content in objects.items()]}


class FakeOpener:
    """Returns or raises the queued results in order, and records every call."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def __call__(self, url, method=None, data=None, headers=None, **_kwargs):
        form = (
            {key: values[0] for key, values in parse_qs(data.decode(), keep_blank_values=True).items()}
            if data
            else None
        )
        self.calls.append({"url": url, "method": method, "form": form, "headers": headers})
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return Response(result)

    @property
    def sent(self):
        return [(call["method"], call["url"].removeprefix(ROOT).partition("?")[0]) for call in self.calls]


def client(opener, sleeps=None, **settings):
    recorded = sleeps if sleeps is not None else []
    ticks = iter(range(10_000))
    return m.SplunkClient(
        ROOT, password="secret", opener=opener, sleep=recorded.append, clock=lambda: next(ticks), **settings
    )


def wanted(endpoint=INPUT, name="incidents", **more):
    entry = {
        "app": APP,
        "endpoint": endpoint,
        "name": name,
        "state": "present",
        "enabled": None,
        "settings": {},
        "secrets": {},
        "secret_files": {},
    }
    entry.update(more)
    return entry


SETTINGS = {"azure_app_account": "microsoft", "interval": 300, "index": "main"}
HELD = {
    "azure_app_account": "microsoft",
    "interval": "300",
    "index": "main",
    "disabled": False,
    "lookback": "0",
}


# --- pure helpers ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (True, "1"),
        (False, "0"),
        (None, ""),
        (300, "300"),
        ("main", "main"),
        (["A", "B"], "A,B"),
        ((1, 2), "1,2"),
    ],
)
def test_as_text(value, text):
    assert m.as_text(value) == text


@pytest.mark.parametrize(
    ("wanted_value", "held", "equal"),
    [
        (300, "300", True),
        (300, "60", False),
        (True, "1", True),
        (True, "true", True),
        (True, True, True),
        (False, "0", True),
        (False, "false", True),
        (False, None, True),
        (True, None, False),
        ("main", "main", True),
        ("main", None, False),
        ("", None, True),
        (["A", "B"], "A,B", True),
        # Text that happens to read as yes or no is still text.
        ("yes", "1", False),
        # A setting that is not a yes or a no is compared as written.
        (True, "sometimes", False),
    ],
)
def test_same(wanted_value, held, equal):
    assert m.same(wanted_value, held) is equal


def test_differences_names_only_what_differs():
    assert m.differences({"interval": 60, "index": "main", "new": "x"}, HELD) == ["interval", "new"]
    assert m.differences(SETTINGS, HELD) == []


def test_fingerprint_changes_with_the_secret_and_not_with_its_order():
    one = m.fingerprint({"a": "1", "b": "2"})
    assert one == m.fingerprint({"b": "2", "a": "1"})
    assert one != m.fingerprint({"a": "1", "b": "3"})
    assert one.startswith("sha256:") and len(one) == 71
    assert m.fingerprint({}) == ""


def test_short_shows_too_little_to_test_guesses_against():
    assert m.short("sha256:" + "a" * 64) == "sha256:" + "a" * 12
    assert m.short("") == ""


def test_reason_unwraps_a_handlers_own_error():
    body = {
        "messages": [
            {
                "type": "ERROR",
                "text": "Unexpected error \"<class 'ValueError'>\" from python handler: "
                '"Configuration error: azure_app_account is required". '
                "See splunkd.log/python.log for more details.",
            }
        ]
    }
    assert m.reason(body) == "Configuration error: azure_app_account is required"
    assert m.reason({"messages": [{"type": "ERROR", "text": "Unauthorized"}]}) == "Unauthorized"
    assert m.reason({"raw": "<html>"}) == "<html>"
    assert m.reason({}) == ""


def test_real_status_reads_the_status_a_handler_wrapped():
    assert m.real_status(500, 'REST Error [409]: Conflict -- Name "x" is already in use') == 409
    assert m.real_status(500, "Configuration error") == 500


@pytest.mark.parametrize(
    ("version", "minimum", "is_older"),
    [
        ("5.1.0", "5.1.0", False),
        ("5.0.9", "5.1.0", True),
        ("5.10.0", "5.9.0", False),
        ("6.3.5-beta", "6.3.5", False),
    ],
)
def test_older(version, minimum, is_older):
    assert m.older(version, minimum) is is_older


def test_fingerprint_name_has_no_colon_for_the_credential_store_to_split_on():
    assert m.fingerprint_name("handler", "a:b") == "handler.a_b"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"name": "a/b"}, "name must be a name"),
        ({"secrets": {"k": "1"}, "secret_files": {"k": "/f"}}, "in secrets or in secret_files"),
        ({"secrets": {"k": "1"}, "settings": {"k": "1"}}, "is a secret and a setting"),
        ({"settings": {"disabled": "1"}}, "use enabled"),
        ({"state": "absent", "enabled": False}, "neither enabled nor disabled"),
    ],
)
def test_check_object_refuses(change, message):
    with pytest.raises(ValueError, match=message):
        m.check_object(wanted(**change))


def test_check_object_accepts_an_ordinary_entry():
    m.check_object(wanted(settings=SETTINGS, secrets={"password": "x"}, enabled=True))


# --- requests --------------------------------------------------------------------------------


def test_a_password_signs_in_with_basic_and_a_token_as_a_bearer():
    opener = FakeOpener(listed())
    client(opener).request("GET", "/x")
    assert opener.calls[0]["headers"]["Authorization"] == "Basic YWRtaW46c2VjcmV0"
    opener = FakeOpener(listed())
    m.SplunkClient(ROOT, token="abc", opener=opener).request("GET", "/x")
    assert opener.calls[0]["headers"]["Authorization"] == "Bearer abc"


def test_a_read_asks_for_json_and_every_object_and_a_write_sends_a_form():
    opener = FakeOpener(listed(), {})
    splunk = client(opener)
    splunk.request("GET", "/x")
    splunk.request("POST", "/x", {"interval": 300, "on": True, "types": ["A", "B"]})
    assert opener.calls[0]["url"] == f"{ROOT}/x?output_mode=json&count=0"
    assert opener.calls[1]["url"] == f"{ROOT}/x?output_mode=json"
    assert opener.calls[1]["form"] == {"interval": "300", "on": "1", "types": "A,B"}


def test_a_refusal_carries_splunks_reason_and_the_real_status():
    opener = FakeOpener(handler_error(409, 'Conflict -- Name "microsoft" is already in use'))
    with pytest.raises(
        m.SplunkError, match='returned 409: REST Error \\[409\\]: Conflict -- Name "microsoft"'
    ) as caught:
        client(opener).request("POST", "/x", {})
    assert caught.value.status == 409
    assert len(opener.calls) == 1


def test_a_splunk_that_is_reloading_is_asked_again():
    sleeps = []
    opener = FakeOpener(http_error(503, "Splunkd daemon is not responding"), URLError("refused"), listed())
    assert client(opener, sleeps).request("GET", "/x") == listed()
    assert sleeps == [2, 4]


def test_asking_again_ends():
    opener = FakeOpener(*[URLError("refused")] * 6)
    with pytest.raises(m.SplunkError, match="GET /x failed: refused"):
        client(opener).request("GET", "/x")
    assert len(opener.calls) == 6


def test_a_splunk_that_is_starting_is_waited_for():
    # The clock ticks once per look, so a wait of 5 allows a few more answers of 503.
    opener = FakeOpener(*[http_error(503)] * 3, listed())
    assert client(opener).request("GET", "/x", wait=5) == listed()
    opener = FakeOpener(*[http_error(503)] * 9)
    with pytest.raises(m.SplunkError, match="returned 503"):
        client(opener).request("GET", "/x", wait=5)
    assert len(opener.calls) < 9


def test_a_certificate_that_is_not_trusted_is_not_asked_about_again():
    opener = FakeOpener(URLError(ssl.SSLCertVerificationError("self-signed certificate")))
    with pytest.raises(m.SplunkError, match="self-signed certificate"):
        client(opener).request("GET", "/x")
    assert len(opener.calls) == 1


# --- splunk itself ---------------------------------------------------------------------------


def test_server_gives_the_version_and_the_key_value_store():
    opener = FakeOpener(listed(info={"version": "10.4.6", "kvStoreStatus": "ready"}))
    assert client(opener).server() == {"version": "10.4.6", "kvstore": "ready"}


def test_a_key_value_store_that_is_starting_is_waited_for_when_asked():
    starting = listed(info={"version": "10.4.6", "kvStoreStatus": "starting"})
    ready = listed(info={"version": "10.4.6", "kvStoreStatus": "ready"})
    sleeps = []
    opener = FakeOpener(starting, starting, ready)
    assert client(opener, sleeps).server(wait=60, store=True)["kvstore"] == "ready"
    assert sleeps == [m.STORE_PAUSE, m.STORE_PAUSE]
    # Nobody asked, or no time was given: the first answer stands.
    assert client(FakeOpener(starting, ready)).server(wait=60)["kvstore"] == "starting"
    assert client(FakeOpener(starting, ready)).server(store=True)["kvstore"] == "starting"
    # Time runs out: the last answer stands, and a store that failed is not asked about again.
    assert client(FakeOpener(*[starting] * 50)).server(wait=5, store=True)["kvstore"] == "starting"
    failed = listed(info={"version": "10.4.6", "kvStoreStatus": "failed"})
    opener = FakeOpener(failed, ready)
    assert client(opener).server(wait=60, store=True)["kvstore"] == "failed"
    assert len(opener.calls) == 1


def test_a_refused_sign_in_says_so():
    with pytest.raises(m.SplunkError, match="refused the sign-in"):
        client(FakeOpener(http_error(401, "Unauthorized"))).server()


def test_something_that_is_not_splunk_says_so():
    with pytest.raises(m.SplunkError, match="did not answer as Splunk does"):
        client(FakeOpener({"hello": "world"})).server()


def test_app_gives_the_version():
    assert client(FakeOpener(listed(app={"version": "5.1.0", "disabled": False}))).app(APP) == "5.1.0"


def test_an_add_on_that_is_missing_or_disabled_says_so():
    with pytest.raises(m.SplunkError, match="is not installed"):
        client(FakeOpener(http_error(404, "Could not find object id=x"))).app(APP)
    with pytest.raises(m.SplunkError, match="installed and disabled"):
        client(FakeOpener(listed(app={"version": "5.1.0", "disabled": True}))).app(APP)


def test_the_list_is_read_once_until_something_in_it_changes():
    opener = FakeOpener(listed(incidents=HELD), {}, listed(incidents=HELD))
    splunk = client(opener)
    splunk.objects(APP, INPUT)
    splunk.objects(APP, INPUT)
    assert len(opener.calls) == 1
    splunk.update(APP, INPUT, "incidents", {"interval": 60})
    splunk.objects(APP, INPUT)
    assert [call["method"] for call in opener.calls] == ["GET", "POST", "GET"]


def test_a_fingerprint_that_is_not_kept_reads_as_nothing():
    assert client(FakeOpener(http_error(404, "Could not find object"))).kept_fingerprint(APP, "x") == ""


def test_a_fingerprint_is_made_once_and_changed_after():
    opener = FakeOpener({}, {})
    splunk = client(opener)
    splunk.keep_fingerprint(APP, "h.n", "sha256:a", there=False)
    splunk.keep_fingerprint(APP, "h.n", "sha256:b", there=True)
    assert opener.sent == [("POST", KEPT), ("POST", f"{KEPT}/ansible_splunk_addon_objects%3Ah.n%3A")]
    assert opener.calls[0]["form"] == {
        "realm": "ansible_splunk_addon_objects",
        "name": "h.n",
        "password": "sha256:a",
    }
    assert opener.calls[1]["form"] == {"password": "sha256:b"}


# --- one object ------------------------------------------------------------------------------


def apply(opener, entry, update_secrets="on_change", check_mode=False, files=None):
    return m.apply_object(client(opener), entry, update_secrets, check_mode, read=(files or {}).__getitem__)


def test_a_new_input_is_made_with_every_setting():
    opener = FakeOpener(listed(), {})
    result = apply(opener, wanted(settings=SETTINGS))
    assert result["created"] and result["changed"] and result["enabled"] is True
    assert opener.calls[1]["form"] == {
        "name": "incidents",
        "azure_app_account": "microsoft",
        "interval": "300",
        "index": "main",
    }


def test_an_input_that_is_right_sends_nothing():
    opener = FakeOpener(listed(incidents=HELD))
    result = apply(opener, wanted(settings=SETTINGS))
    assert not result["changed"] and result["updated"] == [] and result["enabled"] is True
    assert opener.sent == [("GET", f"/servicesNS/nobody/{APP}/{INPUT}")]


def test_one_setting_that_differs_sends_them_all():
    # The add-on refuses a change that leaves azure_app_account out.
    opener = FakeOpener(listed(incidents=HELD), {})
    result = apply(opener, wanted(settings={**SETTINGS, "interval": 60}))
    assert result["updated"] == ["interval"] and result["changed"] and not result["created"]
    assert opener.calls[1]["form"] == {"azure_app_account": "microsoft", "interval": "60", "index": "main"}
    assert (
        result["_before"]["settings"]["interval"] == "300"
        and result["_after"]["settings"]["interval"] == "60"
    )


def test_a_setting_given_as_null_is_left_alone():
    opener = FakeOpener(listed(incidents=HELD))
    assert not apply(opener, wanted(settings={**SETTINGS, "start_date": None}))["changed"]


def test_check_mode_reports_and_sends_nothing():
    opener = FakeOpener(listed())
    result = apply(opener, wanted(settings=SETTINGS, enabled=False), check_mode=True)
    assert result["created"] and result["changed"] and result["enabled"] is False
    assert [call["method"] for call in opener.calls] == ["GET"]


def test_an_input_is_disabled_and_enabled_on_its_own():
    opener = FakeOpener(listed(incidents=HELD), {})
    result = apply(opener, wanted(settings=SETTINGS, enabled=False))
    assert result["changed"] and result["updated"] == [] and result["enabled"] is False
    assert opener.calls[1]["form"] == {"disabled": "1"}
    opener = FakeOpener(listed(incidents={**HELD, "disabled": True}), {})
    assert apply(opener, wanted(settings=SETTINGS, enabled=True))["changed"]
    assert opener.calls[1]["form"] == {"disabled": "0"}


def test_an_input_nobody_asked_about_stays_disabled():
    opener = FakeOpener(listed(incidents={**HELD, "disabled": True}))
    result = apply(opener, wanted(settings=SETTINGS))
    assert not result["changed"] and result["enabled"] is False


def test_a_new_input_can_start_disabled():
    opener = FakeOpener(listed(), {}, {})
    result = apply(opener, wanted(settings=SETTINGS, enabled=False))
    assert result["created"] and result["enabled"] is False
    assert opener.calls[2]["form"] == {"disabled": "1"}


def test_an_input_is_removed_with_its_fingerprint():
    opener = FakeOpener(listed(incidents=HELD), {}, http_error(404, "Could not find object"))
    result = apply(opener, wanted(state="absent"))
    assert result["removed"] and result["changed"]
    assert [call["method"] for call in opener.calls] == ["GET", "DELETE", "DELETE"]


def test_an_input_that_is_already_gone_sends_nothing():
    opener = FakeOpener(listed())
    result = apply(opener, wanted(state="absent"))
    assert not result["changed"] and not result["removed"]
    assert len(opener.calls) == 1


# --- secrets ---------------------------------------------------------------------------------

SIGN_IN = {"username": "client", "tenant_id": "tenant", "auth_type": "client_certificate"}
ACCOUNT_HELD = {**SIGN_IN, "certificate_private_key": "******", "disabled": False}
FILES = {"/pem": "-----BEGIN CERTIFICATE-----\nmade up\n"}
MARK = m.fingerprint({"certificate_private_key": FILES["/pem"]})


def account(**more):
    return wanted(
        ACCOUNT, "microsoft", settings=SIGN_IN, secret_files={"certificate_private_key": "/pem"}, **more
    )


def kept(value):
    return listed(**{"ansible_splunk_addon_objects:x:": {"clear_password": value}})


def test_a_new_account_is_made_with_its_secret_and_the_fingerprint_is_kept():
    opener = FakeOpener(listed(), http_error(404, "Could not find object"), {}, {})
    result = apply(opener, account(), files=FILES)
    assert result["created"] and result["secrets_updated"]
    assert opener.calls[2]["form"]["certificate_private_key"] == FILES["/pem"]
    assert opener.calls[3]["form"] == {
        "realm": "ansible_splunk_addon_objects",
        "name": f"{ACCOUNT}.microsoft",
        "password": MARK,
    }
    assert FILES["/pem"] not in json.dumps({k: v for k, v in result.items()})


def test_an_account_whose_secret_is_unchanged_sends_nothing():
    opener = FakeOpener(listed(microsoft=ACCOUNT_HELD), kept(MARK))
    result = apply(opener, account(), files=FILES)
    assert not result["changed"] and not result["secrets_updated"]
    assert [call["method"] for call in opener.calls] == ["GET", "GET"]


def test_a_renewed_certificate_is_sent_and_its_fingerprint_changed():
    opener = FakeOpener(listed(microsoft=ACCOUNT_HELD), kept("sha256:old"), {}, {})
    result = apply(opener, account(), files=FILES)
    assert result["changed"] and result["secrets_updated"] and result["updated"] == []
    assert opener.calls[2]["form"] == {**SIGN_IN, "certificate_private_key": FILES["/pem"]}
    assert opener.calls[3]["form"] == {"password": MARK}
    assert result["_before"]["secrets"] == "sha256:old" and result["_after"]["secrets"] == m.short(MARK)


def test_an_account_made_by_hand_gets_its_secret_once():
    opener = FakeOpener(listed(microsoft=ACCOUNT_HELD), http_error(404, "Could not find object"), {}, {})
    result = apply(opener, account(), files=FILES)
    assert result["secrets_updated"] and not result["created"]
    assert opener.calls[3]["form"]["realm"] == "ansible_splunk_addon_objects"


def test_always_sends_the_secret_and_leaves_a_right_fingerprint_alone():
    opener = FakeOpener(listed(microsoft=ACCOUNT_HELD), kept(MARK), {})
    result = apply(opener, account(), update_secrets="always", files=FILES)
    assert result["changed"] and result["secrets_updated"]
    assert [call["method"] for call in opener.calls] == ["GET", "GET", "POST"]


def test_an_account_removed_in_splunk_web_is_made_again_over_its_old_fingerprint():
    opener = FakeOpener(listed(), kept(MARK), {})
    result = apply(opener, account(), files=FILES)
    assert result["created"]
    assert [call["method"] for call in opener.calls] == ["GET", "GET", "POST"]


def test_a_changed_setting_takes_the_secret_with_it():
    opener = FakeOpener(listed(microsoft={**ACCOUNT_HELD, "tenant_id": "other"}), kept(MARK), {})
    result = apply(opener, account(), files=FILES)
    assert result["updated"] == ["tenant_id"] and result["secrets_updated"]
    assert opener.calls[2]["form"]["certificate_private_key"] == FILES["/pem"]
    assert len(opener.calls) == 3


def test_a_password_from_a_file_loses_its_line_ending_and_nothing_else():
    assert m.one_line("secret\n") == "secret"
    assert m.one_line("secret\r\n") == "secret"
    assert m.one_line(" sec ret ") == " sec ret "


def test_read_secret_reads_a_file_and_refuses_one_that_is_missing_or_empty(tmp_path):
    pem = tmp_path / "bundle.pem"
    pem.write_text("made up\n", encoding="utf-8")
    assert m.read_secret(str(pem)) == "made up\n"
    with pytest.raises(ValueError, match="No such file"):
        m.read_secret(str(tmp_path / "missing.pem"))
    pem.write_text(" \n", encoding="utf-8")
    with pytest.raises(ValueError, match="is empty"):
        m.read_secret(str(pem))


def test_what_is_returned_holds_no_private_part():
    assert m.strip_private({"name": "x", "_before": {}, "_after": {}}) == {"name": "x"}
