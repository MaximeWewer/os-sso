# Automation

Manage the firewall, the SSO servers and the OpenVPN profiles from Ansible or a script. Use the
key of a normal OPNsense user, or a [short-lived one](api.md).

## Firewall configuration with the oxlorg.opnsense collection

The [oxlorg.opnsense](https://github.com/O-X-L/ansible-opnsense) collection manages aliases,
rules, DNS, VPN and more. It takes an API key, so it works with a short-lived one: the job
shows its token, gets a key, and no key is stored in Ansible.

First [set up the exchange](api.md#set-it-up). Give the account the privileges of the modules
you use, *Firewall: Alias: Edit* for the example below.

### Run a playbook with a key that renews itself

A key lasts as long as **API key lifetime (minutes)** on the server says, 15 by default. A
playbook may run longer than that. This script gets a key, runs your command, and replaces the
key halfway through its life until the command ends. The previous key still works for the other
half, so no task is cut off.

Save it as `with-opnsense-key`. It needs `curl` and `jq`:

```sh
#!/bin/sh
# usage: with-opnsense-key ansible-playbook site.yml
# FW        https://fw.example.com
# PROVIDER  the JWT server on the firewall
# TOKEN_CMD prints a fresh token from your IdP
umask 077
dir=$(mktemp -d) || exit 1
export OPNSENSE_KEY_FILE="$dir/key"

renew() {
    answer=$($TOKEN_CMD | curl -sSf --max-time 20 -d "provider=$PROVIDER" \
        --data-urlencode subject_token@- "$FW/api/sso/token/exchange") || return 1
    echo "$answer" | jq -er '"key=\(.api_key)\nsecret=\(.api_secret)"' > "$dir/new" || return 1
    mv "$dir/new" "$OPNSENSE_KEY_FILE"
    pause=$(($(echo "$answer" | jq .expires_in) / 2))
}

trap 'kill $loop 2>/dev/null; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
renew || { echo "no API key: see the audit log of the firewall" >&2; exit 1; }
while sleep "$pause" >/dev/null 2>&1; do renew || pause=30; done &
loop=$!
"$@"
```

The collection reads the key file again at each task:

```yaml
- name: Firewall
  hosts: localhost
  gather_facts: false
  module_defaults:
    group/oxlorg.opnsense.all:
      firewall: fw.example.com
      api_credential_file: "{{ lookup('ansible.builtin.env', 'OPNSENSE_KEY_FILE') }}"
  tasks:
    - name: Web servers
      oxlorg.opnsense.alias:
        name: WEB_SERVERS
        type: host
        content: [192.0.2.10, 192.0.2.11]
```

```sh
ansible-galaxy collection install oxlorg.opnsense
pip install 'httpx[http2]'

export FW=https://fw.example.com PROVIDER=automation TOKEN_CMD=./my-token.sh
./with-opnsense-key ansible-playbook site.yml
```

If one single task lasts longer than half the key lifetime, raise **API key lifetime
(minutes)**.

### Through Teleport

Teleport can give the job its token, and the route to the firewall. Publish the API as a
**TCP** application. The collection only speaks HTTPS, and the local end of a Teleport HTTP
application is plain HTTP:

```yaml
apps:
  - name: opnsense-api
    uri: tcp://fw.example.com:443
```

`tbot` keeps the token fresh and opens the tunnel:

```yaml
version: v2
proxy_server: teleport.example.com:443
onboarding:
  join_method: bound_keypair
  token: opnsense-ci            # from: tctl bots add
  bound_keypair:
    registration_secret_path: /etc/tbot-secret    # same command, first start only
storage: {type: directory, path: /var/lib/tbot}
services:
  - type: workload-identity-jwt
    selector: {name: opnsense-ci}
    audiences: [opnsense-api]
    destination: {type: directory, path: /run/opnsense-svid}
    credential_ttl: 10m
    renewal_interval: 3m
  - type: application-tunnel
    app_name: opnsense-api
    listen: tcp://127.0.0.1:18443
```

On the firewall, the JWT server names the Teleport cluster:

| Field                 | Value                                                          |
|-----------------------|----------------------------------------------------------------|
| Issuer (iss)          | `https://teleport.example.com/workload-identity`               |
| Audience (aud)        | `opnsense-api`                                                 |
| JWKS URL              | `https://teleport.example.com/workload-identity/jwt-jwks.json` |
| Maximum token age (s) | `300`, more than the `renewal_interval` of `tbot`              |
| API rules             | `sub=spiffe://teleport.example.com/ci/opnsense => fw-ansible`  |

Then:

- add `127.0.0.1 fw.example.com` to `/etc/hosts` where Ansible runs, so that the certificate of
  the firewall is still checked;
- add `api_port: 18443` to the `module_defaults` of the playbook;
- run it with the token of `tbot`:

```sh
export FW=https://fw.example.com:18443 PROVIDER=teleport-bots
export TOKEN_CMD="cat /run/opnsense-svid/jwt_svid"
./with-opnsense-key ansible-playbook site.yml
```

If the job already has a route to the firewall, leave out the tunnel, `/etc/hosts` and
`api_port`.

## SSO servers

Core has no API for **System ▸ Access ▸ Servers**. os-sso adds one for its own types. The API
user needs the privilege *System: Access: SSO servers (API)*.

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

### Ansible playbook for a server

Safe to run again:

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

### Good to know about servers

- A refused value comes back as `{"status": "failed", "validations": {"<field>": "<reason>"}}`.
- Secrets read back as `********`. Sending `********` keeps the stored one.
- A server cannot be renamed or change type. One used by a VPN profile or a portal zone cannot
  be deleted.
- Each change is logged as `provider_added`, `provider_changed` or `provider_deleted`.

## OpenVPN profiles

The [web-auth profiles](openvpn.md) have an API too. The API user needs the privilege *System:
Access: SSO VPN web-auth*, and *VPN: OpenVPN: Instances* to look up an instance.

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

### Ansible playbook for a profile

It finds the instance by its description, and is safe to run again:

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

### Good to know about profiles

- A refused value comes back as `{"result": "failed", "validations": {"profile.<field>":
  "<reason>"}}`.
- `reconfigure` answers `held`: the number of instances that no enabled profile covers any
  more. They refuse every login until you cover them or [take them off
  SSO](openvpn.md#taking-an-instance-off-sso).
- Each change is logged as `vpn_profile_added`, `vpn_profile_changed` or `vpn_profile_deleted`.
