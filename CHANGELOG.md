# Changelog

Notable changes to this role. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## 1.0.0 - 2026-12-30

### Added

- First release.
- The `splunk_addon_objects` module: makes the accounts and inputs of a Splunk add-on match a desired state through the REST handlers the add-on serves on Splunk's management port, using only the Python standard library and Ansible's HTTP helper. It takes any add-on's folder name, handler and settings.
- An account in the Splunk Add-on for Microsoft Security and in the Splunk Add-on for Microsoft Cloud Services, signing in to Microsoft with a certificate or a client secret, for each add-on that has an input to run.
- Three kinds of input: Defender XDR incidents from Microsoft Graph, Defender's streaming events from an event hub, and any other event hub through the Cloud Services add-on. Each can be stopped, started and removed, and takes any other setting of the add-on through `settings`.
- A certificate's private key read from a file on the host the role runs on, so it need never reach the control node.
- A renewed certificate or secret noticed through a fingerprint kept in the add-on's part of Splunk's credential store, and sent once. `splunk_microsoft_addons_update_secrets: always` sends it on every run.
- Checks before anything changes: Splunk's sign-in, each add-on installed and enabled, the Security add-on at 5.1.0 or later for a certificate, and Splunk's key value store ready when the Security add-on has inputs.
- Sign-in to Splunk with a password, a password read from a file on the host the role runs on, or an authentication token. Retries for 502, 503 and 504 and for a connection that fails, and `splunk_microsoft_addons_wait` for a Splunk, and a key value store, that is still starting.
- Check mode and diff mode. A diff never shows a secret, and shows twelve characters of a fingerprint.
- The `splunk_microsoft_addons_results` and `splunk_microsoft_addons_versions` facts, and a one-line summary per account and input.
- An example playbook, with example requirements and vault files.
- Unit tests, and a Molecule scenario against a mock of Splunk's management port built from what Splunk Enterprise 10.4.6 answered with both add-ons installed.
- `docs/using-without-galaxy.md`, linked from the README's Installation section: installing the role without Galaxy (git, release archives, requirements files that name their own source), keeping a copy on your own git server or artifact store, AWX, Automation Controller and execution environments, and the ansible-core and Python versions it needs.
