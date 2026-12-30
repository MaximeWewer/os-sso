# API

The OPNsense API only accepts its own keys. os-sso trades a token from your identity provider
for a **key that lasts minutes**, so no long-lived key sits in a pipeline or on a laptop.

```mermaid
flowchart LR
    A[IdP or CI] -->|signed token| B["/api/sso/token/exchange"]
    B -->|key, 15 min| C[OPNsense API]
```

| Who calls the API               | Token from                      | Example                                                                 |
|---------------------------------|---------------------------------|-------------------------------------------------------------------------|
| A script or cron job            | Keycloak service account (OIDC) | [Nightly backup](#workflow-nightly-configuration-backup)                |
| A person on the command line    | Keycloak device login, with MFA | [Block an address](#workflow-block-an-address-from-the-command-line)    |
| A CI pipeline                   | GitHub Actions, GitLab          | [Blocklist from Git](#workflow-publish-a-blocklist-from-github-actions) |
| A person behind an access proxy | Teleport, oauth2-proxy          | [Through a proxy](#through-an-access-proxy)                             |

**With SAML?** A SAML assertion cannot be traded for a key. If your IdP also speaks OIDC
(Keycloak, Authentik, Entra ID, Okta do), keep SAML for the WebGUI and add an OIDC client there
for the API. Otherwise, issue a normal key on the user's account in **System ▸ Access ▸
Users**: it gets the privileges of the groups SSO gave them.

## Set it up

**1. Create the accounts** in **System ▸ Access ▸ Users**, one per use. Put each in a group
that holds only the privileges it needs. The key can do what the account can do.

| Account                 | Privilege                            |
|-------------------------|--------------------------------------|
| `fw-backup`             | *Diagnostics: Configuration History* |
| `fw-blocklist`, `alice` | *Diagnostics: PF Table IP addresses* |

**2. Add a server** in **System ▸ Access ▸ Servers**. The type is **JWT forward-auth**, even
when the tokens come from an OIDC provider:

| Field                      | Value                                                              |
|----------------------------|--------------------------------------------------------------------|
| Descriptive name           | `automation`                                                       |
| Issuer (iss)               | `https://kc.example.com/realms/corp`                               |
| Audience (aud)             | `opnsense-api`                                                     |
| JWKS URL                   | `https://kc.example.com/realms/corp/protocol/openid-connect/certs` |
| Maximum token age (s)      | `300`                                                              |
| Hide login button          | on                                                                 |
| API token exchange         | on                                                                 |
| API rules                  | see below                                                          |
| API key lifetime (minutes) | `15` (the default; at most `1440`)                                 |

Leave **Trusted proxy IPs/CIDRs** empty: only the WebGUI login needs it.

**3. Write the rules.** They say which token becomes which account. The first match wins:

```text
azp=fw-backup-job => fw-backup; azp=fw-cli & preferred_username=alice => alice
```

- `;` separates rules. `&` means all conditions must hold.
- The left side is a claim of the token, e.g. `azp`, `sub`, `repository`, `groups`.
- Values accept `*` and `?`. A list such as `groups` matches when one of its values does.
- `root` can never be named.

**4. In Keycloak, create the clients.** Give each one an *Audience* mapper: **Client scopes ▸
`<client>`-dedicated ▸ Add mapper ▸ By configuration ▸ Audience**, with *Included Custom
Audience* = `opnsense-api`.

| Client          | Type         | Turn on                                     |
|-----------------|--------------|---------------------------------------------|
| `fw-backup-job` | Confidential | *Service accounts roles* only               |
| `fw-cli`        | Public       | *OAuth 2.0 Device Authorization Grant* only |

## Workflow: nightly configuration backup

A cron job signs in as a Keycloak service account and downloads `config.xml`.

```bash
#!/bin/bash
# fw-backup.sh - needs curl and jq
set -euo pipefail
FW=https://fw.example.com
KC=https://kc.example.com/realms/corp

token=$(curl -sf "$KC/protocol/openid-connect/token" \
  -d grant_type=client_credentials -d client_id=fw-backup-job \
  --data-urlencode "client_secret=$CLIENT_SECRET" | jq -er .access_token)

key=$(curl -sf "$FW/api/sso/token/exchange" -d provider=automation \
  --data-urlencode "subject_token=$token" | jq -er '"\(.api_key):\(.api_secret)"')

umask 077
curl -sf -u "$key" "$FW/api/core/backup/download/this" -o "fw-$(date +%F).xml"
```

The file holds every secret of the firewall: encrypt it where you store it. That privilege also
allows reverting the configuration, so protect the client secret accordingly.

## Workflow: block an address from the command line

On-call finds an attacker at 3 a.m. They sign in with their own account and MFA, block the
address, and the audit log says who did it.

First create an alias `blocklist` (type *Host(s)*) and a rule that blocks it.

```bash
#!/bin/bash
# fw-login.sh - prints a key for the signed-in user
set -euo pipefail
FW=https://fw.example.com
KC=https://kc.example.com/realms/corp/protocol/openid-connect

login=$(curl -sf "$KC/auth/device" -d client_id=fw-cli -d scope=openid)
echo "Open $(jq -r .verification_uri_complete <<<"$login")" >&2

for _ in $(seq 60); do
  sleep 5
  token=$(curl -s "$KC/token" -d client_id=fw-cli \
    -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
    -d "device_code=$(jq -r .device_code <<<"$login")" | jq -r '.access_token // empty')
  [ -n "$token" ] && break
done

curl -sf "$FW/api/sso/token/exchange" -d provider=automation \
  --data-urlencode "subject_token=$token" | jq -er '"\(.api_key):\(.api_secret)"'
```

```bash
FWKEY=$(./fw-login.sh)
A=https://fw.example.com/api/firewall/alias_util

curl -u "$FWKEY" "$A/add/blocklist"    -d address=203.0.113.9    # block
curl -u "$FWKEY" "$A/list/blocklist"                             # check
curl -u "$FWKEY" "$A/delete/blocklist" -d address=203.0.113.9    # unblock
```

## Workflow: publish a blocklist from GitHub Actions

A merge to `main` adds the addresses in `blocklist.txt` to the firewall. No secret is stored in
GitHub.

Add a second server for GitHub, named `github`:

| Field              | Value                                                          |
|--------------------|----------------------------------------------------------------|
| Issuer (iss)       | `https://token.actions.githubusercontent.com`                  |
| Audience (aud)     | `opnsense-api`                                                 |
| JWKS URL           | `https://token.actions.githubusercontent.com/.well-known/jwks` |
| Single-use tokens  | on                                                             |
| API token exchange | on                                                             |
| API rules          | `repository=acme/infra & ref=refs/heads/main => fw-blocklist`  |

```yaml
# .github/workflows/blocklist.yml
on:
  push:
    branches: [main]
    paths: [blocklist.txt]

permissions:
  id-token: write      # lets the job ask GitHub for a token
  contents: read

jobs:
  publish:
    runs-on: self-hosted      # a runner that reaches the firewall
    env:
      FW: https://fw.example.com
    steps:
      - uses: actions/checkout@v4
      - shell: bash
        run: |
          set -euo pipefail
          token=$(curl -sf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=opnsense-api" | jq -er .value)
          key=$(curl -sf "$FW/api/sso/token/exchange" -d provider=github \
            --data-urlencode "subject_token=$token" | jq -er '"\(.api_key):\(.api_secret)"')
          echo "::add-mask::$key"
          while read -r ip; do
            [ -n "$ip" ] || continue
            curl -sf -u "$key" "$FW/api/firewall/alias_util/add/blocklist" -d "address=$ip"
          done < blocklist.txt
```

Always name the repository **and** the branch in the rule. `repository=acme/*` alone would let
any branch of any of your repositories in.

**Other platforms** work the same way:

| Platform   | Issuer                | JWKS URL                                  | Claims for the rule                            |
|------------|-----------------------|-------------------------------------------|------------------------------------------------|
| GitLab.com | `https://gitlab.com`  | `https://gitlab.com/oauth/discovery/keys` | `project_path`, `ref`                          |
| Kubernetes | Your cluster's issuer | Its JWKS, reachable over HTTPS            | `sub=system:serviceaccount:<namespace>:<name>` |

A Kubernetes token is reused for its whole life: set **Maximum token age**, not **Single-use
tokens**.

## Through an access proxy

Behind Teleport or oauth2-proxy, the user never sees the token: the proxy adds it to each
request. Turn on **API token exchange** on that [forward-auth server](jwt.md) and call the
endpoint without `subject_token`. With Teleport and the rule `roles=opnsense-admins &
username=alice => alice`:

```sh
tsh login --proxy=teleport.example.com --user=alice
tsh proxy app opnsense --port 18443 &
curl -s -X POST -d provider=teleport http://127.0.0.1:18443/api/sso/token/exchange
```

## The answer

```json
{"api_key": "...", "api_secret": "...", "username": "fw-backup", "expires_in": 900, "token_type": "opnsense-api-key"}
```

| Status              | Meaning                                             |
|---------------------|-----------------------------------------------------|
| 200                 | Use `api_key` as user and `api_secret` as password  |
| 400 `invalid_grant` | Refused. The reason is in the audit log only        |
| 429                 | More than 30 requests in a minute from this address |

```text
os-sso: event=api_key_issued user=fw-backup provider=automation subject=3a6f3aab-... minutes=15 ip=192.0.2.10
os-sso: event=login_failure protocol=api-exchange provider=automation reason="SSO: no API rule of 'automation' matches..."
```

- A key is deleted when its time is up, at most 10 minutes late.
- If the server has **Required groups**, the token must carry one of them. Workload tokens
  usually have no groups: give them a server without that setting.

## Manage the SSO servers

Core has no API for **System ▸ Access ▸ Servers**. os-sso adds one for its own types, for
Ansible or Terraform. The API user needs the privilege *System: Access: SSO servers (API)*.

> Whoever holds that privilege can make anyone an administrator. Treat its key like root's.

| Call                                 | Does                                       |
|--------------------------------------|--------------------------------------------|
| `GET /api/sso/servers/search`        | List the servers                           |
| `GET /api/sso/servers/schema/{type}` | List the fields of `oidc`, `saml` or `jwt` |
| `GET /api/sso/servers/get/{name}`    | Read one                                   |
| `POST /api/sso/servers/add`          | Create one                                 |
| `POST /api/sso/servers/set/{name}`   | Change the fields you send                 |
| `POST /api/sso/servers/del/{name}`   | Delete one                                 |

```sh
curl -u "$KEY:$SECRET" -H 'Content-Type: application/json' \
  https://fw.example.com/api/sso/servers/add -d '{"server": {
    "type": "oidc", "name": "keycloak",
    "sso_issuer": "https://kc.example.com/realms/corp",
    "sso_client_id": "opnsense", "sso_client_secret": "...",
    "sso_base_url": "https://fw.example.com",
    "sso_required_groups": ["firewall-admins"],
    "sso_group_map": "firewall-admins:admins"}}'
```

The same with Ansible, safe to run again:

```yaml
- name: Keycloak on the firewall
  hosts: localhost
  gather_facts: false
  vars:
    fw: https://fw.example.com
    server:
      sso_issuer: https://kc.example.com/realms/corp
      sso_client_id: opnsense
      sso_client_secret: "{{ kc_client_secret }}"
      sso_base_url: https://fw.example.com
      sso_required_groups: [firewall-admins]
      sso_group_map: firewall-admins:admins
  module_defaults:
    ansible.builtin.uri:
      url_username: "{{ fw_key }}"
      url_password: "{{ fw_secret }}"
      force_basic_auth: true
  tasks:
    - name: List the servers
      ansible.builtin.uri:
        url: "{{ fw }}/api/sso/servers/search"
      register: found

    - name: Create or update keycloak
      vars:
        exists: "{{ 'keycloak' in (found.json.servers | map(attribute='name')) }}"
      ansible.builtin.uri:
        url: "{{ fw }}/api/sso/servers/{{ 'set/keycloak' if exists else 'add' }}"
        method: POST
        body_format: json
        body:
          server: "{{ server if exists else server | combine({'type': 'oidc', 'name': 'keycloak'}) }}"
      register: result
      changed_when: result.json.changed | default(true)
      failed_when: result.json.status != 'ok'
```

- A refused value comes back as `{"status": "failed", "validations": {"<field>": "<reason>"}}`.
- Secrets read back as `********`. Sending `********` keeps the stored one.
- A server cannot be renamed or change type. One used by a VPN profile or a portal zone cannot
  be deleted.
- Each change is logged as `provider_added`, `provider_changed` or `provider_deleted`.

## Manage the OpenVPN profiles

The [web-auth profiles](openvpn.md) have an API too. The API user needs the privilege
*System: Access: SSO VPN web-auth*, and *VPN: OpenVPN: Instances* to look up an instance.

| Call                                            | Does                                       |
|-------------------------------------------------|--------------------------------------------|
| `GET /api/sso/settings/searchProfile`           | List the profiles, with their `uuid`       |
| `GET /api/sso/settings/getProfile/{uuid}`       | Read one, with the values each list offers |
| `POST /api/sso/settings/addProfile`             | Create one                                 |
| `POST /api/sso/settings/setProfile/{uuid}`      | Change the fields you send                 |
| `POST /api/sso/settings/toggleProfile/{uuid}/0` | Turn one off, or on with `1`               |
| `POST /api/sso/settings/delProfile/{uuid}`      | Delete one                                 |
| `POST /api/sso/settings/reconfigure`            | **Apply**. Needed after any change         |

| Field              | Value                                                           |
|--------------------|-----------------------------------------------------------------|
| `name`             | Letters, digits and `_`, 32 at most                             |
| `protocol`         | `oidc` (default) or `saml`                                      |
| `provider`         | Name of the SSO server                                          |
| `host`             | `host` or `host:port` the user's browser opens                  |
| `openvpn_instance` | `uuid` of the instance, or several separated by commas          |
| `enforce_username` | `1` (default): the VPN username must match the account          |
| `device_flow`      | `1`: allow clients without a browser. `0` by default, OIDC only |
| `timeout`          | Seconds to sign in, 30 to 900. `180` by default                 |
| `enabled`          | `1` (default) or `0`                                            |

This playbook finds the instance by its description. It is safe to run again:

```yaml
- name: OpenVPN sign-in with Keycloak
  hosts: localhost
  gather_facts: false
  vars:
    fw: https://fw.example.com
    instance: Staff VPN
    profile:
      name: staff
      protocol: oidc
      provider: keycloak
      host: vpn.example.com
  module_defaults:
    ansible.builtin.uri:
      url_username: "{{ fw_key }}"
      url_password: "{{ fw_secret }}"
      force_basic_auth: true
  tasks:
    - name: List the OpenVPN instances
      ansible.builtin.uri:
        url: "{{ fw }}/api/openvpn/instances/search"
      register: instances

    - name: List the profiles
      ansible.builtin.uri:
        url: "{{ fw }}/api/sso/settings/searchProfile"
      register: profiles

    - name: Compare with what is wanted
      ansible.builtin.set_fact:
        current: "{{ profiles.json.rows | selectattr('name', 'eq', profile.name) | first | default({}) }}"
        wanted: "{{ profile | combine({'openvpn_instance': vpn.uuid}) }}"
      vars:
        vpn: "{{ instances.json.rows | selectattr('description', 'eq', instance) | first }}"

    - name: Create or update the profile
      ansible.builtin.uri:
        url: "{{ fw }}/api/sso/settings/{{ 'setProfile/' ~ current.uuid if current else 'addProfile' }}"
        method: POST
        body_format: json
        body:
          profile: "{{ wanted }}"
      register: saved
      when: current | combine(wanted) != current
      changed_when: true
      failed_when: saved.json.result != 'saved'

    - name: Apply
      ansible.builtin.uri:
        url: "{{ fw }}/api/sso/settings/reconfigure"
        method: POST
        body_format: json
        body: {}
      register: applied
      changed_when: "'changed=1' in applied.json.output"
      failed_when: applied.json.status != 'ok'
```

- A refused value comes back as
  `{"result": "failed", "validations": {"profile.<field>": "<reason>"}}`.
- `reconfigure` answers `held`: the number of instances that no enabled profile covers any more.
  They refuse every login until you cover them or
  [take them off SSO](openvpn.md#taking-an-instance-off-sso).
- Each change is logged as `vpn_profile_added`, `vpn_profile_changed` or `vpn_profile_deleted`.
