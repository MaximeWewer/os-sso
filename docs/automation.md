# Automation

Manage SSO servers and OpenVPN profiles from Ansible or a script. Call these APIs with the key
of a normal OPNsense user, or with a [short-lived one](api.md).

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
