# Development

## Test / lab

Two layers, both under [`test/`](../test/) with their own [README](../test/README.md): a
dependency-free **unit suite** over the logic that decides security (every case is a
refusal - the part an end-to-end run never reaches), and **nine end-to-end suites**
against a Vagrant OPNsense VM with Authentik and Keycloak in Docker, driving real browser
ceremonies and a real OpenVPN client.

```sh
php test/unit/run.php                                       # ~1,500 assertions, no setup
cd test && vagrant up && (cd idp && ./up.sh)                # bring the lab up
SSO_GUI_URL=https://192.168.60.10 test/e2e/run-all.sh       # ~250 checks, either IdP
```

## Translations

OPNsense has a single gettext domain (`OPNsense`, bound to `/usr/local/share/locale`) and
its catalogues live in [opnsense/lang](https://github.com/opnsense/lang), built from the
core and plugin sources - so a plugin ships no catalogue of its own, it ships translatable
strings. What that needs from this repository is that every user-facing string goes through
`gettext()` (PHP) or `lang._()` (Volt), which is what [`lang/os-sso.pot`](../lang/os-sso.pot)
makes checkable:

```sh
sh tools/extract-strings.sh    # rewrites lang/os-sso.pot (needs gettext-tools and python3)
```

Anything user-facing that is missing from the template is a string somebody forgot to
wrap. The XML files' text - form labels and help, menu entries, ACL names, model
validation messages and options - is translated by the WebGUI at display time;
`tools/xml-strings.py` stages it for `xgettext` the way opnsense/lang's collector does for
core. CI fails when the committed template is missing a string.

## Release notes

Before tagging `v<version>`, write `docs/releases/<version>.md`: what to check before
upgrading, the security fixes and the new features. The release workflow puts it at the top
of the GitHub release, above the last five commits and pull requests.
