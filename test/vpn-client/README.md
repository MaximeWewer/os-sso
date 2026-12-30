# OpenVPN web-auth by hand

`e2e/vpn-client.sh` tests this flow with the command line client. Use this page to try it with
a graphical one. Run the commands from `test/`, with the [lab](../README.md) started.

## Connect

1. Start the lab VPN server:

   ```sh
   vagrant ssh -c 'sudo sh /home/vagrant/os-sso/test/vagrant/setup-vpn-server.sh'
   ```

2. Choose the server that signs users in:

   ```sh
   vagrant ssh -c 'sudo php /home/vagrant/os-sso/test/vagrant/set_vpn_settings.php \
       protocol=oidc provider=keycloak host=192.168.60.10'
   ```

3. Get the client profile, with the address of the VM:

   ```sh
   vagrant ssh -c 'sudo cat /usr/local/etc/sso/client.ovpn' \
       | sed 's/^remote .*/remote 192.168.60.10 1194/' > client.ovpn
   ```

4. Connect with a client that opens a browser, such as
   [OpenVPN Connect](https://openvpn.net/client/) or
   [OpenVPN 3 Linux](https://github.com/OpenVPN/openvpn3-linux):

   ```sh
   openvpn3 session-start --config client.ovpn
   ```

   Enter the username you use at the IdP, and leave the password empty.

5. In the browser, click **Yes, sign in and connect** and sign in. The page says **VPN authorized**
   and the client gets an address in `10.8.0.0/24`.

The browser warns about the lab certificates. Accept them.

## Without a browser

The plain `openvpn` command can use the device flow. Turn it on, then declare the client as
text-only:

```sh
vagrant ssh -c 'sudo php /home/vagrant/os-sso/test/vagrant/set_vpn_settings.php device_flow=1'
echo 'setenv IV_SSO crtext' >> client.ovpn
```

## Profile fields

`set_vpn_settings.php` edits the first profile, or the one named with `profile=<name>`.

| Field              | Value                                                                    |
|--------------------|--------------------------------------------------------------------------|
| `protocol`         | `oidc` or `saml`                                                         |
| `provider`         | Name of the server, such as `keycloak` or `keycloak-saml`                |
| `host`             | Host the browser opens                                                   |
| `timeout`          | Seconds to sign in                                                       |
| `enforce_username` | `1` refuses a username that differs from the account signed in (default) |
| `device_flow`      | `1` allows clients without a browser                                     |

`/usr/local/etc/sso/vpn.conf` is generated from these fields. Do not edit it.

## When it is refused

Read `/var/log/openvpn-sso.log` in the VM, then the
[troubleshooting table](../../docs/diagnostics.md#troubleshooting). The usual cause here is an
address mismatch: the client and the browser must both use `192.168.60.10`.
