# Security policy

## Reporting a vulnerability

Report vulnerabilities in this role privately, through [GitHub's private vulnerability reporting](https://github.com/libre-devops/ansible-role-splunk-microsoft-addons/security/advisories/new). Do not open a public issue.

## What the role handles that is sensitive

- **Splunk's sign-in.** The role signs in to Splunk's management port as a user who may change the add-ons, with a password or an authentication token. Both are marked `no_log` in the role's argument specification and in the module, and are sent only to `splunk_microsoft_addons_url`. A password can be read from a file on the host the role runs on in their place, and then never reaches the control node. Redirects are not followed. Keep them in Ansible Vault or a secret store, and prefer a token that expires.
- **The certificate's private key.** `splunk_microsoft_addons_certificate_file` names a file on the host the role runs on. The module reads it there and sends it to Splunk, which keeps it encrypted. It is never copied to the control node, never returned and never logged. Run the role on the Splunk server and the key never leaves that server.
- **A client secret, or the key's password.** These come from your variables, so they pass through the control node. They are marked `no_log`, and the task that builds the list of accounts hides its output. Keep them in Ansible Vault or a secret store.
- **Fingerprints.** For each account the role keeps a SHA-256 of its secrets in the add-on's part of Splunk's credential store, in the realm `ansible_splunk_addon_objects`, to tell a renewed certificate from an unchanged one. It sits beside the secret the add-on keeps there itself, and anybody who can read it can read that too. A diff shows only its first twelve characters.
- **What the account can do.** The role gives Splunk whatever the app registration is allowed. Use an app registration made for Splunk alone, with read-only permissions, and a certificate in place of a secret where you can.
- **TLS.** Splunk's certificate is checked unless you set `splunk_microsoft_addons_validate_certs: false`. Splunk ships with a certificate no client trusts, so on the Splunk server itself, to `127.0.0.1`, turning the check off gives nothing away. To any other address, give Splunk a certificate you trust in its place.
- **Names.** Tenant IDs, client IDs, namespaces and index names describe your estate. The examples hold made-up values only, and `.gitignore` keeps `vault.yml` and `*.local.yml` out of git.
