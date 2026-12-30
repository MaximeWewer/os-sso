# Test lab

| Layer   | What it is                                                                    | Needs                       |
|---------|-------------------------------------------------------------------------------|-----------------------------|
| `unit/` | The logic that decides who gets in, called directly                           | PHP                         |
| `e2e/`  | Real logins against an OPNsense VM, with Keycloak and Authentik in containers | Vagrant, VirtualBox, Docker |

## Unit tests

From the root of the repository:

```sh
php test/unit/run.php          # everything
php test/unit/run.php scim     # only the matching suites
```

Some cases need `/var/db/os-sso` and are reported as `skip` without it. To run them all:

```sh
docker run --rm -v "$PWD:/w" -w /w php:8.3-cli php test/unit/run.php
```

## First-time setup

These files are ignored by git. Create them once, from `test/`.

1. The PHP libraries:

   ```sh
   composer install --no-dev -d ../src/opnsense/mvc/app/library/OPNsense/SSO
   ```

2. The lab CA and the certificates of the IdPs:

   ```sh
   mkdir -p idp/certs
   openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=os-sso-lab-CA" \
       -keyout idp/certs/ca.key -out idp/certs/ca.crt
   for h in authentik.test keycloak.test; do
       openssl req -newkey rsa:2048 -nodes -subj "/CN=$h" \
           -keyout "idp/certs/$h.key" -out "idp/certs/$h.csr"
       printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\n' "$h" > idp/certs/san.ext
       openssl x509 -req -in "idp/certs/$h.csr" -CA idp/certs/ca.crt -CAkey idp/certs/ca.key \
           -CAcreateserial -days 3650 -extfile idp/certs/san.ext -out "idp/certs/$h.crt"
   done
   ```

3. The passwords of the IdPs:

   ```sh
   echo "KC_ADMIN_PASSWORD=$(openssl rand -hex 16)" > idp/keycloak/.env
   for v in PG_PASS AUTHENTIK_SECRET_KEY AUTHENTIK_BOOTSTRAP_PASSWORD AUTHENTIK_BOOTSTRAP_TOKEN; do
       echo "$v=$(openssl rand -hex 32)"
   done > idp/authentik/.env
   ```

4. The host names, in `/etc/hosts`:

   ```text
   127.0.0.1 authentik.test keycloak.test
   ```

## Start the lab

```sh
vagrant up            # the OPNsense VM, with the plugin deployed
idp/up.sh             # Keycloak, Authentik and their TLS proxy
e2e/run-all.sh        # creates the realm and the servers if needed, then runs every suite
```

After a change to the code, `vagrant provision` deploys it again.

To create the IdP clients and the servers without running the suites:

```sh
bash idp/keycloak/setup-keycloak.sh && vagrant/register-authservers.sh
bash idp/authentik/setup.sh && IDP=authentik vagrant/register-authservers.sh
```

`register-authservers.sh` keeps the servers that exist. `FORCE=1` replaces them.

### Settings

| Variable       | Default                 | Use                                                  |
|----------------|-------------------------|------------------------------------------------------|
| `SSO_LAN_IP`   | `192.168.60.10`         | Address of the VM                                    |
| `SSO_GUI_PORT` | `8443`                  | Port of the WebGUI on `127.0.0.1`                    |
| `SSO_BOX`      | `puzzle/opnsense`       | Vagrant box                                          |
| `KC_HTTP_PORT` | `8081`                  | Keycloak administration port                         |
| `SP_BASE`      | `https://192.168.60.10` | Firewall URL registered at the IdP, and **Base URL** |
| `SSO_GUI_URL`  | `https://192.168.60.10` | Firewall URL the suites open                         |

`SP_BASE` and `SSO_GUI_URL` must be the same URL, or the login loses its cookie on the way back.

### OPNsense 26.7

`puzzle/opnsense` stops at 26.1 (FreeBSD 14, PHP 8.3). For FreeBSD 15 and PHP 8.5, build a box
from the official image and pass its name:

```sh
SSO_BOX=opnsense/26.7 vagrant up
```

The box needs a `vagrant` user in the `wheel` group, Vagrant's insecure public key, passwordless
sudo, and `bash`.

## Run the suites

```sh
e2e/run-all.sh                    # everything, with Keycloak
IDP=authentik e2e/run-all.sh      # everything, with Authentik
e2e/run-all.sh oidc saml          # some suites
```

| Suite        | Runs on | Covers                                                                                                                                               |
|--------------|---------|------------------------------------------------------------------------------------------------------------------------------------------------------|
| `oidc`       | host    | Login, PAR, JAR, JARM, DPoP, required groups, deprovisioning, session lifetime, back- and front-channel logout, revalidation, step-up, service scope |
| `saml`       | host    | Metadata, login, replay, IdP-initiated login, POST binding, single logout                                                                            |
| `portal`     | host    | A captive portal client signs in, then loses access when revoked                                                                                     |
| `vpn-client` | host    | A real OpenVPN client, with a browser and with a device code                                                                                         |
| `scim`       | host    | Discovery, token and source address, users, groups, refusals, Authentik's SCIM client, push to the HA peer                                           |
| `features`   | host    | Servers API, expiring credentials, unused accounts, e-mail domains, IdP reachability                                                                 |
| `jwt`        | VM      | Source address, signature, audience, age, single use, group mapping                                                                                  |
| `cp`         | VM      | Captive portal authorization and CORS                                                                                                                |
| `vpn`        | VM      | OpenVPN hook, profiles, address and username checks, revocation                                                                                      |

`oidc` needs `node` on the host to check the **Step up** button; without it, that check is skipped.

`vpn-client` needs `openvpn` on the host and the [lab VPN server](vpn-client/README.md). It is
reported as skipped when `openvpn` is missing.

Other labs: [OpenVPN by hand](vpn-client/README.md), [Teleport](teleport/README.md).

## When the lab is at fault

| Symptom                                    | Cause and fix                                                                                                                       |
|--------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------|
| `Cannot handle token with iat prior to`    | The VM clock drifted while suspended. `run-all.sh` sets it again.                                                                   |
| TLS handshake error on the WebGUI          | A captive portal zone is still on. Run `vagrant/disable_cp_zones.php` in the VM.                                                    |
| A login refused for an account that worked | An earlier suite disabled or bound it. `run-all.sh` resets accounts before each suite; run `vagrant/reset_sso_users.php` otherwise. |
| `Could not resolve host: keycloak.test`    | OPNsense rewrote `/etc/hosts`. `run-all.sh` adds the names again.                                                                   |

Scripts in the VM are under `/home/vagrant/os-sso/test/`:

```sh
vagrant ssh -c 'sudo php /home/vagrant/os-sso/test/vagrant/reset_sso_users.php'
```
