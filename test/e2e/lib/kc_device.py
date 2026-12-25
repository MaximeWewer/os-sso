#!/usr/bin/env python3
"""Approve an OAuth device code at the IdP, the way a user on a phone would.

  kc_device.py <verification_uri_complete> <user> <password> [deny] [--idp authentik]

Opens the page the VPN client printed, signs in, and answers the consent screen
(yes, or no with "deny"). Prints the final HTTP status.
"""

import html
import re
import sys
import urllib.parse

import requests

from idp_login import keycloak_authenticate, authentik_run_flow

requests.packages.urllib3.disable_warnings()


def authentik_approve(session, url, user, password):
    """Sign in, then let the device flow run to its finish stage.

    Authentik parks the browser on a login flow and then on the provider's authorization
    flow; the lab's has implicit consent, so reaching the device-code finish stage is
    the approval. Returns the HTTP status to print, 200 when it got there.
    """
    page = session.get(url, allow_redirects=True)
    for _ in range(3):
        if "/if/flow/" not in page.url:
            break
        try:
            response = authentik_run_flow(session, page, user, password)
        except Exception as error:  # the finish stage is not one the login driver scripts
            if "ak-provider-oauth2-device-code-finish" in str(error):
                return 200
            print(error, file=sys.stderr)
            return 0
        page = session.get(urllib.parse.urljoin(page.url, response.headers.get("location", page.url))
                           if response.is_redirect else response.url, allow_redirects=True)
    print(f"never reached the device-code finish stage ({page.url})", file=sys.stderr)
    return 0


def main():
    args, idp = list(sys.argv[1:]), "keycloak"
    if "--idp" in args:
        at = args.index("--idp")
        idp = args[at + 1]
        del args[at:at + 2]
    url, user, password = args[0:3]
    deny = len(args) > 3 and args[3] == "deny"
    session = requests.Session()
    session.verify = False
    if idp == "authentik":
        print(authentik_approve(session, url, user, password))
        return
    page = session.get(url, allow_redirects=True)
    # The code is in the link: Keycloak may still ask to confirm it before the login.
    if 'name="device_user_code"' in page.text:
        action = urllib.parse.urljoin(page.url, html.unescape(re.search(r'action="([^"]+)"', page.text).group(1)))
        code = re.search(r'user_code=([A-Z0-9-]+)', url).group(1)
        page = session.post(action, data={"device_user_code": code}, allow_redirects=True)
    response = keycloak_authenticate(session, page, user, password)
    while response.is_redirect:
        response = session.get(urllib.parse.urljoin(response.url, response.headers["location"]),
                               allow_redirects=False)
    # The grant screen: "Do you grant these access privileges?"
    if 'name="accept"' in response.text or 'name="cancel"' in response.text:
        action = urllib.parse.urljoin(response.url, html.unescape(re.search(r'action="([^"]+)"', response.text).group(1)))
        field = "cancel" if deny else "accept"
        response = session.post(action, data={field: field}, allow_redirects=True)
    print(response.status_code)
    print(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", response.text))[:300], file=sys.stderr)


if __name__ == "__main__":
    main()
