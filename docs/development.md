# Development

## Tests

```sh
php test/unit/run.php                                   # unit suite, no setup

cd test && vagrant up && (cd idp && ./up.sh)            # OPNsense VM, Keycloak, Authentik
SSO_GUI_URL=https://192.168.60.10 e2e/run-all.sh        # end-to-end suites
```

The lab is described in [`test/README.md`](../test/README.md).

## Translations

Wrap every string a user can see in `gettext()` (PHP) or `lang._()` (Volt), then refresh the
template. CI fails when it is out of date.

```sh
sh tools/extract-strings.sh     # rewrites lang/os-sso.pot; needs gettext-tools and python3
```

The translations themselves live in [opnsense/lang](https://github.com/opnsense/lang).
