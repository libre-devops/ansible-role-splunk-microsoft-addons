<!-- markdownlint-disable first-line-h1 -->

## Overview

<!-- What this pull request changes, and why. -->

## This PR fixes / adds / changes / removes

1. *Replace me*

### Breaking changes

1. *Replace me, or state "None".*

## Testing evidence

<!-- CI run, or the output of the just recipes you ran locally. For changes to what is sent
to Splunk, a run against a test Splunk with `just live`, with tenant and client IDs, namespaces
and host names removed, and the versions of Splunk and of each add-on. -->

## Checklist

- [ ] `just lint` passes.
- [ ] `just unit` passes.
- [ ] `just test` passes.
- [ ] `README.md`, `meta/argument_specs.yml` and `defaults/main.yml` agree on every variable.
- [ ] `CHANGELOG.md` has an entry under Unreleased.
- [ ] No real tenant, client ID, namespace, host name or credential is committed. Tests use the mock Splunk in `molecule/fixtures`.
