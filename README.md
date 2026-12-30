<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
    </picture>
  </a>
</div>

# Ansible Role: Splunk's Microsoft add-ons

Sets up the Splunk Add-on for Microsoft Security and the Splunk Add-on for Microsoft Cloud Services with no visit to Splunk Web: the account each signs in to Microsoft with, and the inputs that bring Defender XDR incidents, Defender's streaming events and Microsoft Sentinel's tables into Splunk. Running it again changes nothing, and a renewed certificate is noticed and sent.

[![CI](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/ansible-role-splunk-microsoft-addons?sort=semver&label=release)](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons/releases/latest)
[![Galaxy](https://img.shields.io/badge/galaxy-libre__devops.splunk__microsoft__addons-EE0000?logo=ansible&logoColor=white)](https://galaxy.ansible.com/ui/standalone/roles/libre_devops/splunk_microsoft_addons/documentation/)
[![Licence](https://img.shields.io/github/license/libre-devops/ansible-role-splunk-microsoft-addons)](./LICENSE)

---

> **Status:** run on 30 December 2026 against Splunk Enterprise 10.4.6 with the Splunk Add-on for Microsoft Security 5.1.0 and the Splunk Add-on for Microsoft Cloud Services 6.3.5, signing in to Microsoft with a certificate. The same day it set up a server built from nothing, run by [SIEMbiosis](https://github.com/libre-devops/siembiosis/tree/main/stacks/06-splunk-addons) through a Bastion: both accounts and three inputs in 13 seconds, with incidents in Splunk's index ten seconds later. CI tests it against a mock built from what that Splunk answered. [Confirmed and assumed](#confirmed-and-assumed) says what has and has not been tried.

## What it does

The role talks to the REST handlers the add-ons themselves serve on Splunk's management port, the ones Splunk Web uses for an add-on's Configuration and Inputs pages. In one run it:

1. Checks that Splunk answers and takes the sign-in, that each add-on it needs is installed and enabled, and, for the Splunk Add-on for Microsoft Security, that Splunk's key value store is ready. It stops there if not, before changing anything.
2. Makes the account in each add-on that has an input to run, with the app registration's tenant, client ID and certificate or client secret.
3. Makes each input you list: Defender XDR incidents from Microsoft Graph, Defender's streaming events from an event hub, and anything else in an event hub, such as the tables Microsoft Sentinel exports.
4. Compares what Splunk holds with what you asked for, setting by setting, and sends a change only where they differ. It can also stop an input, start it again, or remove it.
5. Reports what it made, changed, removed and left alone, and sets the `splunk_microsoft_addons_results` fact.

Nothing is written to a `.conf` file and Splunk is not restarted. A certificate's private key is read on the host the role runs on and goes nowhere but Splunk, and Splunk's own password can be read there too. The role does not install the add-ons, make indexes, or create anything in Azure.

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [What this is for](#what-this-is-for)
- [Where it runs](#where-it-runs)
- [Signing in to Splunk](#signing-in-to-splunk)
- [Signing in to Microsoft](#signing-in-to-microsoft)
- [The inputs](#the-inputs)
- [Check mode and diff](#check-mode-and-diff)
- [Role variables](#role-variables)
- [Examples](#examples)
- [Troubleshooting](#troubleshooting)
- [The REST calls it makes](#the-rest-calls-it-makes)
- [Confirmed and assumed](#confirmed-and-assumed)
- [Developing](#developing)
- [Releasing](#releasing)
- [Sources](#sources)

## Requirements

| What | Detail |
|---|---|
| Control node | `ansible-core` 2.16 or later. No collections and no Python packages: the module uses the standard library and Ansible's own HTTP helper. |
| The host the role runs on | The Splunk server, or any host that reaches Splunk's management port, the control node included. It needs Python 3.7 or later. |
| Splunk | Splunk Enterprise with its management port (8089) reachable from that host, and its key value store ready if you use the Splunk Add-on for Microsoft Security. |
| Add-ons | Already installed: the [Splunk Add-on for Microsoft Security](https://splunkbase.splunk.com/app/6207), 5.1.0 or later for a certificate, and the [Splunk Add-on for Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110) if you list event hubs for it. Splunkbase asks for a sign-in, so the role cannot fetch them. |
| A Splunk user | With the rights Splunk Web asks of whoever sets the add-ons up, and `list_storage_passwords` and `edit_storage_passwords`. The `admin` role has them all. |
| An app registration | In Microsoft Entra ID, with a certificate or a client secret, and the permissions and roles the inputs need (below). |
| Indexes | The indexes the inputs write to. `main` is there already. |

### What the app registration needs

The role sets Splunk up to sign in. What that sign-in may read is decided in Azure, not here.

| Input | Needs |
|---|---|
| Defender XDR incidents, from Microsoft Graph | The Microsoft Graph application permission `SecurityIncident.Read.All`, with admin consent. |
| An event hub, in either add-on | The role `Azure Event Hubs Data Receiver` on the hub or its namespace, and a consumer group that nothing else reads with. |

[SIEMbiosis](https://github.com/libre-devops/siembiosis) builds all of that with Terraform, and names what goes here in its `splunk_settings` output.

## Installation

From Galaxy:

```bash
ansible-galaxy role install libre_devops.splunk_microsoft_addons
```

Or pin a release from GitHub, as in [`examples/requirements.yml`](./examples/requirements.yml):

```yaml
roles:
  - name: libre_devops.splunk_microsoft_addons
    src: https://github.com/libre-devops/ansible-role-splunk-microsoft-addons.git
    scm: git
    version: 1.0.0
```

Without Galaxy, or to keep a copy inside your organisation, see [Using the role without Galaxy](./docs/using-without-galaxy.md). It covers git, release archives, requirements files that point at your own servers, AWX and Automation Controller, and execution environments.

## Quick start

```yaml
- name: Connect Splunk to Microsoft
  hosts: splunk
  become: true
  gather_facts: false
  roles:
    - role: libre_devops.splunk_microsoft_addons
      vars:
        splunk_microsoft_addons_password: "{{ vault_splunk_admin_password }}"
        splunk_microsoft_addons_validate_certs: false   # 127.0.0.1, with the certificate Splunk ships
        splunk_microsoft_addons_tenant_id: 11111111-1111-4111-8111-111111111111
        splunk_microsoft_addons_client_id: 22222222-2222-4222-8222-222222222222
        splunk_microsoft_addons_certificate_file: /opt/splunk/etc/auth/microsoft.pem
        splunk_microsoft_addons_incidents:
          - name: incidents
        splunk_microsoft_addons_defender_event_hubs:
          - name: defender
            namespace: evhns-example.servicebus.windows.net
            event_hub: evh-defender
            consumer_group: cgrp-splunk
        splunk_microsoft_addons_event_hubs:
          - name: sentinel
            namespace: evhns-example.servicebus.windows.net
            event_hub: evh-sentinel
            consumer_group: cgrp-splunk
```

The first run makes an account called `microsoft` in each add-on and the three inputs, and Splunk starts collecting. Run it again and nothing changes. Add `--check --diff` to see what a run would do without doing it.

`become` is there because the certificate file is usually readable by Splunk's user and root alone. The role itself needs no other privilege.

## What this is for

Microsoft's security data reaches Splunk through two add-ons, and each is set up by hand: somebody opens Splunk Web, pastes a tenant ID and a client ID into an account form, uploads a certificate, and fills in an input for each feed. It is done once, by one person, and written down nowhere. When the certificate expires a year later, the same person has to remember where it went.

This role does that setup from variables, so it can sit beside the Terraform that made the app registration and the event hubs, and so renewing a certificate is a file changed and a run.

It was written for [SIEMbiosis](https://github.com/libre-devops/siembiosis), which moves security data both ways between Microsoft Sentinel, Defender XDR and Splunk, and whose test server it sets up. It works against any Splunk with the add-ons installed.

## Where it runs

The module makes its requests from the host the play puts it on, and reads the certificate file there.

| Run it on | When | Address |
|---|---|---|
| The Splunk server | You can reach the server with Ansible. The private key never leaves it, and the management port need not be open to anything else. | The default, `https://127.0.0.1:8089`. |
| The control node (`hosts: localhost`, or `delegate_to: localhost`) | You can reach the management port and not the server. | `splunk_microsoft_addons_url`, and the certificate file is on the control node. |

With several search heads or heavy forwarders, run it on the one that holds the add-ons' inputs. An input set up on two Splunk servers is collected twice.

## Signing in to Splunk

Give one of these, and only one:

| Variables | Sign-in |
|---|---|
| `splunk_microsoft_addons_username` (default `admin`) and `splunk_microsoft_addons_password` | Basic authentication. |
| `splunk_microsoft_addons_username` and `splunk_microsoft_addons_password_file` | The same, with the password read from a file on the host the role runs on. The file holds the password and nothing else. On a Splunk server that already keeps its administrator's password in a file only root reads, the password then never reaches the control node, a vault file or a pipeline's variables. |
| `splunk_microsoft_addons_token` | A Splunk authentication token, sent as a bearer token. Make one under **Settings**, **Tokens**, with an expiry. |

Splunk ships with a TLS certificate that no client trusts. On the Splunk server, to `127.0.0.1`, set `splunk_microsoft_addons_validate_certs: false`. To any other address, give Splunk a certificate you trust and leave the check on.

`splunk_microsoft_addons_wait` makes the role wait that many seconds for a Splunk that is still starting, and for a key value store that reports `starting` when the Splunk Add-on for Microsoft Security has inputs to make. It helps when the role runs straight after the server is built.

## Signing in to Microsoft

Both add-ons use one app registration, by a certificate or a client secret.

**A certificate.** `splunk_microsoft_addons_certificate_file` names a PEM file that holds the certificate and its private key, one after the other, on the host the role runs on. To make one from a `.pfx`:

```bash
openssl pkcs12 -in certificate.pfx -out microsoft.pem -nodes
```

Give the public certificate to whoever looks after the app registration. If the key has a password, set `splunk_microsoft_addons_certificate_password`.

**A client secret.** Set `splunk_microsoft_addons_client_secret` and leave the certificate file out.

### A renewed certificate

Splunk never gives a secret back, so the role cannot read the certificate it stored and compare. It keeps a fingerprint in its place: a SHA-256 of the account's secrets, in the add-on's part of Splunk's credential store, in the realm `ansible_splunk_addon_objects`. On each run it compares that with the fingerprint of the file. The same, and nothing is sent. Different, and the account gets the new certificate and the fingerprint is replaced.

So to renew: add the new certificate to the app registration, replace the file, and run the role.

Three things follow from this:

- The first run over an account somebody made by hand finds no fingerprint, and sends the certificate once.
- A secret changed in Splunk Web is not noticed. Run once with `splunk_microsoft_addons_update_secrets: always` to put yours back.
- Neither add-on tries a new account against Microsoft when it is made. A wrong secret is accepted, and shows up in the input's log when it first collects.

## The inputs

Each list holds one entry per input. Every entry takes `name`, and may take `enabled`, `state` and `settings`.

### `splunk_microsoft_addons_incidents`

Defender XDR incidents and their alerts, in the Splunk Add-on for Microsoft Security. Sourcetypes `ms365:defender:incident` and `ms365:defender:incident:alerts`.

| Key | Default | Meaning |
|---|---|---|
| `name` | | The input's name. Required. |
| `index` | `main` | The index the incidents go to. |
| `interval` | `300` | Seconds between collections. |
| `environment` | `commercial-graph-api` | Which API and cloud: `commercial-graph-api` and `gcc-high-graph-api` read Microsoft Graph, and `commercial`, `gcc` and `gcc-high` read the older Defender API. |
| `start_date` | | Where to start, as `2026-12-01T00:00:00Z`. Left out, the add-on starts 30 days back. |

### `splunk_microsoft_addons_defender_event_hubs`

Defender's streaming events, in the Splunk Add-on for Microsoft Security. Sourcetype `ms:defender:eventhub`.

| Key | Default | Meaning |
|---|---|---|
| `name` | | The input's name. Required. |
| `namespace` | | The namespace's host name, such as `evhns-example.servicebus.windows.net`. Required. |
| `event_hub` | | The event hub's name. Required. |
| `consumer_group` | `$Default` | The consumer group. Give Splunk one of its own. |
| `index` | `main` | The index the events go to. |
| `event_types` | | A list of streaming event types, such as `[AlertInfo, AlertEvidence]`. Left out, the add-on takes every type. |

### `splunk_microsoft_addons_event_hubs`

Anything else in an event hub, in the Splunk Add-on for Microsoft Cloud Services: the tables Microsoft Sentinel exports, diagnostic logs, the activity log.

| Key | Default | Meaning |
|---|---|---|
| `name` | | The input's name. Required. |
| `namespace` | | The namespace's host name. Required. |
| `event_hub` | | The event hub's name. Required. |
| `consumer_group` | `$Default` | The consumer group. |
| `index` | `main` | The index the events go to. |
| `sourcetype` | `mscs:azure:eventhub` | The sourcetype the events get. |
| `interval` | `3600` | Seconds after which Splunk starts the input again if it has stopped. |

### In every entry

| Key | Default | Meaning |
|---|---|---|
| `enabled` | | `false` stops the input and keeps it. `true` starts it. Left out, a new input runs and an existing one is left as it is, so an input somebody stopped in Splunk Web stays stopped. |
| `state` | `present` | `absent` removes the input. Only `name` is needed then. |
| `settings` | `{}` | Any other setting of the input, by the name the add-on's `inputs.conf.spec` gives it, such as `max_batch_size` or `lookback`. These win over the keys above. |

Only what you give is compared. A setting the add-on filled in for itself, and one somebody changed in Splunk Web that you never mention, are left alone.

An add-on gets its account when it has an input to run. When every input of an add-on is `absent`, its account is left where it is: inputs made by hand may use it.

## Check mode and diff

`--check` reports what a run would make, change and remove, and sends nothing but reads. `--diff` shows each object's settings before and after:

```yaml
before:
  Splunk_TA_MS_Security/Splunk_TA_MS_Security_microsoft_365_defender_endpoint_incidents/incidents:
    enabled: true
    secrets: ''
    settings:
      azure_app_account: microsoft
      environment: commercial-graph-api
      index: main
      interval: '60'
after:
  Splunk_TA_MS_Security/Splunk_TA_MS_Security_microsoft_365_defender_endpoint_incidents/incidents:
    enabled: true
    secrets: ''
    settings:
      azure_app_account: microsoft
      environment: commercial-graph-api
      index: main
      interval: '300'
```

For an account, `secrets` shows the first twelve characters of the fingerprint before and after, which is enough to see that a certificate changed and too little to test guesses against.

## Role variables

All variables start with `splunk_microsoft_addons_`. Defaults are in [`defaults/main.yml`](./defaults/main.yml), and [`meta/argument_specs.yml`](./meta/argument_specs.yml) checks types and choices before the role runs.

### Splunk

| Variable | Default | Meaning |
|---|---|---|
| `splunk_microsoft_addons_url` | `https://127.0.0.1:8089` | Splunk's management address, as the host the role runs on reaches it. |
| `splunk_microsoft_addons_username` | `admin` | The Splunk user to sign in as, with the password. |
| `splunk_microsoft_addons_password` | `""` | The user's password. Give this, the password file or the token. |
| `splunk_microsoft_addons_password_file` | `""` | A file on the host the role runs on that holds the password and nothing else. |
| `splunk_microsoft_addons_token` | `""` | A Splunk authentication token. |
| `splunk_microsoft_addons_validate_certs` | `true` | Check Splunk's TLS certificate. |
| `splunk_microsoft_addons_timeout` | `60` | Seconds to wait for each HTTP response. |
| `splunk_microsoft_addons_wait` | `0` | Seconds to wait for a Splunk, and a key value store, that is still starting, before giving up. |

### Microsoft

| Variable | Default | Meaning |
|---|---|---|
| `splunk_microsoft_addons_tenant_id` | `""` | The Microsoft Entra tenant of the app registration. |
| `splunk_microsoft_addons_client_id` | `""` | The app registration's application (client) ID. |
| `splunk_microsoft_addons_certificate_file` | `""` | A PEM file with the certificate and its private key, on the host the role runs on. Give this or the client secret. |
| `splunk_microsoft_addons_certificate_password` | `""` | The private key's password, when it has one. |
| `splunk_microsoft_addons_client_secret` | `""` | The app registration's client secret, in place of a certificate. |
| `splunk_microsoft_addons_update_secrets` | `on_change` | `on_change` sends the certificate or secret when an account is made and when its fingerprint differs. `always` sends it on every run. |
| `splunk_microsoft_addons_certificate_versions` | `{Splunk_TA_MS_Security: 5.1.0}` | The lowest version of each add-on to accept with a certificate, by the add-on's folder name. |
| `splunk_microsoft_addons_account` | `microsoft` | The name the account has in each add-on. |
| `splunk_microsoft_addons_cloud` | `public` | `public` or `government`, for the Cloud Services add-on's account. |

### Inputs

| Variable | Default | Meaning |
|---|---|---|
| `splunk_microsoft_addons_incidents` | `[]` | Defender XDR incidents inputs. See [The inputs](#the-inputs). |
| `splunk_microsoft_addons_defender_event_hubs` | `[]` | Defender event hub inputs. |
| `splunk_microsoft_addons_event_hubs` | `[]` | Event hub inputs of the Cloud Services add-on. |

### Facts set by the role

`splunk_microsoft_addons_results` holds one entry per account and input, accounts first, then inputs in the order given:

| Key | Meaning |
|---|---|
| `app`, `endpoint`, `name` | The add-on's folder name, its REST handler, and the object's name. |
| `created` | Whether the object was made, or in check mode would be. |
| `removed` | Whether it was removed, or would be. |
| `updated` | The names of the settings that differed. |
| `secrets_updated` | Whether the object's secrets were sent. |
| `enabled` | Whether the object is enabled after the run. |
| `changed` | Whether anything about it changed, or would. |

`splunk_microsoft_addons_versions` holds Splunk's version under `splunk` and each add-on's under its folder name.

## Examples

### On the Splunk server, with the example playbook

[`examples/playbook.yml`](./examples/playbook.yml) takes its values from the inventory or `-e`:

```bash
ansible-playbook -i splunk01.example.internal, examples/playbook.yml -e @vault.yml --ask-vault-pass
```

[`examples/vault.example.yml`](./examples/vault.example.yml) shows what goes in the vault file.

### From the control node, with a token

```yaml
- name: Connect Splunk to Microsoft
  hosts: localhost
  gather_facts: false
  roles:
    - role: libre_devops.splunk_microsoft_addons
      vars:
        splunk_microsoft_addons_url: https://splunk.example.internal:8089
        splunk_microsoft_addons_token: "{{ vault_splunk_token }}"
        splunk_microsoft_addons_tenant_id: 11111111-1111-4111-8111-111111111111
        splunk_microsoft_addons_client_id: 22222222-2222-4222-8222-222222222222
        splunk_microsoft_addons_client_secret: "{{ vault_client_secret }}"
        splunk_microsoft_addons_incidents:
          - name: incidents
            index: defender
            interval: 60
```

### Stop one input and remove another

```yaml
splunk_microsoft_addons_event_hubs:
  - name: sentinel
    namespace: evhns-example.servicebus.windows.net
    event_hub: evh-sentinel
    enabled: false
  - name: activity_log
    state: absent
```

### A setting the role has no key for

```yaml
splunk_microsoft_addons_event_hubs:
  - name: sentinel
    namespace: evhns-example.servicebus.windows.net
    event_hub: evh-sentinel
    settings:
      max_batch_size: 500
      use_amqp_over_websocket: true
```

### Use the results

```yaml
- name: Say which inputs were made
  ansible.builtin.debug:
    msg: "{{ splunk_microsoft_addons_results | selectattr('created') | map(attribute='name') | list }}"
```

## Troubleshooting

| Symptom | What to check |
|---|---|
| `Splunk's key value store is failed, not ready` (or `starting`, on a server just built: set `splunk_microsoft_addons_wait`) | The Splunk Add-on for Microsoft Security keeps its checkpoints there, and every one of its inputs stops with `KV Store initialization failed` without it. Read `mongod.log` in Splunk's log folder. On Linux 6.19 or later, the MongoDB 8.0 in Splunk 10 [does not start](https://jira.mongodb.org/browse/SERVER-121912): Splunk itself looks healthy, and searches. Run Splunk on an older kernel, such as Ubuntu 24.04's `linux-azure-lts-24.04` or `linux-generic` at 6.8. A container has its host's kernel. |
| `Splunk at ... refused the sign-in` | The password or token is wrong or has expired, or the user is locked out. |
| `... failed: [SSL: CERTIFICATE_VERIFY_FAILED]` | Splunk is using the certificate it ships with. On the Splunk server, to `127.0.0.1`, set `splunk_microsoft_addons_validate_certs: false`. Elsewhere, give Splunk a certificate you trust. |
| `... failed: [Errno 111] Connection refused`, or a timeout | Splunk is not running, its management port is not 8089, or a firewall is in the way. For a Splunk that is still starting, set `splunk_microsoft_addons_wait`. |
| `GET ... did not answer as Splunk does` | The address is Splunk Web (8000) or something else. Use the management port. |
| `The add-on ... is not installed` | Install it from Splunkbase first. The folder names are `Splunk_TA_MS_Security` and `Splunk_TA_microsoft-cloudservices`. |
| `The add-on Splunk_TA_MS_Security is ..., and 5.1.0 or later is needed` | Upgrade the add-on, or sign in with a client secret. |
| `... returned 400: Argument "..." is not supported by this handler` | A name under `settings` is not one of the input's settings. Check the add-on's `README/inputs.conf.spec`. |
| `... returned 400: The following required arguments are missing: ...` | The add-on wants a setting the role did not send. Add it under `settings`, and please open an issue. |
| `... returned 403` | The Splunk user may not change the add-on. Use one with the `admin` role. |
| `...: No such file or directory`, or `Permission denied` | `splunk_microsoft_addons_certificate_file` and `splunk_microsoft_addons_password_file` are paths on the host the role runs on, not on the control node. Add `become: true` if only root may read them. |
| The run is green and nothing arrives | Read the input's own log in Splunk's log folder: `Splunk_TA_MS_Security_*.log` and `splunk_ta_microsoft_cloudservices_*.log`. A sign-in Microsoft refuses shows there, since neither add-on tries the account when it is made. So does a namespace that does not resolve: with a private endpoint, Splunk needs the private DNS zone. |
| The same event twice | The input is set up on two Splunk servers, or two inputs share a consumer group. |
| An account reports `secrets sent` on every run | `splunk_microsoft_addons_update_secrets` is `always`, or the certificate file changes between runs. |

## The REST calls it makes

All to `splunk_microsoft_addons_url`, with `output_mode=json`.

| Call | Used for |
|---|---|
| `GET /services/server/info` | Splunk's version and `kvStoreStatus`, and the first sign that the address and the sign-in are right. |
| `GET /services/apps/local/{app}` | Whether an add-on is installed and enabled, and its version. |
| `GET /servicesNS/nobody/{app}/{handler}?count=0` | Every object a handler holds. One name that is not there answers 500, so the list is read. |
| `POST /servicesNS/nobody/{app}/{handler}` with `name` and the settings | Make an account or an input. |
| `POST /servicesNS/nobody/{app}/{handler}/{name}` with every setting given | Change one. Some handlers refuse a change that leaves a required setting out, so they are all sent. |
| `POST /servicesNS/nobody/{app}/{handler}/{name}` with `disabled` alone | Stop or start an input. |
| `DELETE /servicesNS/nobody/{app}/{handler}/{name}` | Remove an input. |
| `GET`, `POST` and `DELETE /servicesNS/nobody/{app}/storage/passwords/...` | Read, keep and forget a fingerprint. |

The handlers, from each add-on's `restmap.conf`:

| Add-on | Handler | Holds |
|---|---|---|
| `Splunk_TA_MS_Security` | `Splunk_TA_MS_Security_account` | Accounts |
| | `Splunk_TA_MS_Security_microsoft_365_defender_endpoint_incidents` | Incidents inputs |
| | `Splunk_TA_MS_Security_microsoft_defender_event_hub` | Defender event hub inputs |
| `Splunk_TA_microsoft-cloudservices` | `splunk_ta_mscs_azureaccount` | Accounts |
| | `splunk_ta_mscs_mscs_azure_event_hub` | Event hub inputs |

The `splunk_addon_objects` module in [`library`](./library/splunk_addon_objects.py) is not tied to these five. It takes any add-on's folder name, handler and settings, so a play of your own can use it for other objects of these add-ons, or for another add-on built the same way.

## Confirmed and assumed

Confirmed on 30 December 2026, on Splunk Enterprise 10.4.6 with the Splunk Add-on for Microsoft Security 5.1.0 and the Splunk Add-on for Microsoft Cloud Services 6.3.5:

- The handlers and settings above, which are the ones each add-on's `restmap.conf` and `.conf.spec` files name.
- Both accounts take a certificate and its key as one PEM text in `certificate_private_key`, with `auth_type` set to `client_certificate`, and both add-ons then sign in to Microsoft with it and collect.
- A secret comes back as six asterisks, a number as text, and `disabled` as true or false.
- A change to an input that leaves `azure_app_account` out is refused with a 500. A change to an account that sends one setting is accepted.
- One name that is not there answers 500 around a 404, and a name that is taken answers 500 around a 409.
- A setting the handler does not know answers 400, and so does a new input with a required setting missing. The Cloud Services add-on's event hub input requires `interval`.
- `disabled` sent alone stops and starts an input.
- An account is made without being tried against Microsoft: one with a made-up client secret was accepted.
- A credential in the add-on's part of `storage/passwords` can be made, read in clear, changed and removed by the `admin` user.
- With the key value store down, the Security add-on's inputs stopped with `KV Store initialization failed`, and the Cloud Services add-on's event hub input went on collecting.
- The role, run on the Splunk server over two accounts and three inputs that had been made by hand: it sent each account its certificate once, found the three inputs already as wanted, and on a second run changed nothing.

Assumed, and handled defensively:

- **Other versions answer the same way.** The mock in this repository is built from the answers above. If a version differs, the run stops with Splunk's own message.
- **Which version first took a certificate.** The Security add-on has been tried with one on 5.1.0 only, so the role accepts nothing older with a certificate. Lower `splunk_microsoft_addons_certificate_versions` if you know better. No lowest version is set for the Cloud Services add-on.
- **A client secret.** The settings are from the add-ons' `.conf.spec` files (`password` in the Security add-on, `client_secret` in the Cloud Services add-on). No real secret has been tried.
- **A Splunk authentication token.** Sent as `Authorization: Bearer`, as Splunk documents. Tried against the mock only.
- **A password file.** Tried against the mock only.
- **The government cloud.** `account_class_type` 2 is from the Cloud Services add-on's `.conf.spec`. Not tried.
- **`event_types`.** Sent as one comma-separated setting, `streaming_event_types`, as the `.conf.spec` describes it. Not tried with a list of your own.
- **Splunk Cloud.** Not tried. The role needs the add-ons' REST handlers on the management port, which Splunk Cloud opens only on request.
- **A search head cluster.** Not tried. Set the add-ons up where their inputs run, usually a heavy forwarder.

## Developing

You need [uv](https://docs.astral.sh/uv/) and [just](https://github.com/casey/just). CI runs the same recipes. No containers and no Splunk are needed.

| Recipe | What it does |
|---|---|
| `just deps` | Installs the pinned Python tools (`uv.lock`, at least seven days old). |
| `just lint` | `yamllint`, `ansible-lint` on the production profile, `zizmor` on the workflows, and `ruff` on the Python. |
| `just unit` | The module's unit tests with `pytest`: comparing, fingerprints, retries, refusals, and every path through one object. |
| `just test` | Runs the Molecule scenario against the mock Splunk. |
| `just mock [port]` | Starts the mock in the foreground, for trying the role by hand. |
| `just live [args]` | Runs [`examples/playbook.yml`](./examples/playbook.yml) against a real Splunk: `just live -i splunk01.example.internal, -e @vault.yml --ask-vault-pass`. |
| `just secrets` | Scans the git history with gitleaks. |

[`molecule/fixtures/mock_splunk.py`](./molecule/fixtures/mock_splunk.py) is a stand-in for Splunk's management port with both add-ons installed, using only the Python standard library and keeping everything in memory. It answers as the real one did in each case listed under [Confirmed and assumed](#confirmed-and-assumed), down to the wrapped errors, and it can be told to stop its key value store, to be unavailable for a few requests, and to change, disable or lose an add-on.

The `default` scenario runs on the control node:

| Step | What it proves |
|---|---|
| converge | Signs in with a password. Makes both accounts from a certificate file, an incidents input, a Defender event hub input, and two event hub inputs, one of them disabled and with a setting passed through. |
| idempotence | A second run changes nothing. |
| side_effect | Check mode plans a change and makes none. A run that finds everything right only reads, and leaves a stopped input stopped. A renewed certificate reaches both accounts once, and the run after it changes nothing. A password read from a file signs in. A token signs in, and two answers of 503 and a key value store that is still starting are sat out. An input is stopped and another removed. A client secret, another account name and the government cloud make a second account. Sixteen refusals each stop with the expected message, among them a wrong password, a certificate and a secret together, a missing certificate file, a setting the add-on does not know, a key value store that is down, and an add-on that is too old, disabled or not installed. None of them leaves anything behind. |
| verify | Every account and input is exactly as expected, the accounts hold the renewed certificate, a fingerprint is kept for each account and for nothing else, and the counters match: one refused sign-in, two answers of 503 and one look at a store that was starting. |
| destroy | Stops the mock. It also runs first, to clear a mock left by a failed run. |

## Releasing

1. Move the Unreleased entries in [`CHANGELOG.md`](./CHANGELOG.md) under the new version.
2. Run `just release 1.2.3`. It tags the commit and pushes the tag.
3. The Release workflow creates the GitHub release, imports the tag into Galaxy, which takes the version from the tag, and installs it back from Galaxy to check. It needs the `GALAXY_API_KEY` secret, which the libre-devops organisation provides. The import goes through Galaxy's API with [`scripts/galaxy-import.py`](./scripts/galaxy-import.py), not `ansible-galaxy role import`, because Galaxy namespaces cannot contain a hyphen.

## Sources

| Topic | Source |
|---|---|
| The handlers and their settings | Each add-on's own `default/restmap.conf`, `README/inputs.conf.spec` and account `.conf.spec` files, read from the versions above on 30 December 2026. |
| How the handlers answer | The same Splunk, asked on the same day. [Confirmed and assumed](#confirmed-and-assumed) lists each answer. |
| The add-ons | [Splunk Add-on for Microsoft Security](https://splunkbase.splunk.com/app/6207), [Splunk Add-on for Microsoft Cloud Services](https://splunkbase.splunk.com/app/3110) |
| MongoDB and Linux 6.19 | [SERVER-121912](https://jira.mongodb.org/browse/SERVER-121912) |
| What uses the role | [SIEMbiosis](https://github.com/libre-devops/siembiosis) |

## Licence

[MIT](./LICENSE).
