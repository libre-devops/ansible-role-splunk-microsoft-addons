# Contributing

Issues and pull requests are welcome. Open an issue first for anything large, so we can agree the approach before you write it.

## Set up

You need [uv](https://docs.astral.sh/uv/) and [just](https://github.com/casey/just). Then:

```bash
just deps      # pinned Python tools
just lint      # yamllint, ansible-lint (production profile), zizmor, ruff
just unit      # the module's unit tests
just test      # Molecule against the mock Splunk
```

`just` on its own lists every recipe.

## Rules

- Every variable is in `defaults/main.yml`, `meta/argument_specs.yml` and the README variables table, with the same default and description in all three.
- Internal variables start with `__splunk_microsoft_addons_` and are registered or set in tasks.
- Use fully qualified module names, name every task, and keep `ansible-lint` on the production profile clean. A `noqa` needs a comment saying why.
- Runs must be idempotent: `just test` runs an idempotence check. A run that finds every account and input as it should be only reads.
- A private key given as a file is read on the host the module runs on and goes nowhere but Splunk. No secret and no whole fingerprint is returned or shown in a diff. Keep it that way, and keep the tests that prove it.
- The module uses the Python standard library and `ansible.module_utils` only. Add a unit test for any new behaviour in `library/`.
- Never commit a real tenant ID, client ID, namespace, host name, certificate or credential. Tests use the mock in `molecule/fixtures`. When Splunk or an add-on behaves differently from the mock, change the mock to match, and say in the pull request which versions you saw it on.
- Docs and comments are in British English.

## Commits and releases

Write commit subjects in the imperative, wrapped at 72 characters. Add an entry under Unreleased in `CHANGELOG.md`.

Maintainers release with `just release 1.2.3`, which tags and pushes. The Release workflow then creates the GitHub release and imports the tag into Galaxy.
