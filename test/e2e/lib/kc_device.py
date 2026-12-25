#!/usr/bin/env python3
"""Approve an OAuth device code at Keycloak, the way a user on a phone would.

  kc_device.py <verification_uri_complete> <user> <password> [deny]

Opens the page the VPN client printed, signs in, and answers the consent screen
(yes, or no with "deny"). Prints the final HTTP status.
"""

import html
import re
import sys
import urllib.parse

import requests

from idp_login import keycloak_authenticate

requests.packages.urllib3.disable_warnings()


def main():
    url, user, password = sys.argv[1:4]
    deny = len(sys.argv) > 4 and sys.argv[4] == "deny"
    session = requests.Session()
    session.verify = False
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
