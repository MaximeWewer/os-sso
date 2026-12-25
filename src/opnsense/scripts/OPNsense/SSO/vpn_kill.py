#!/usr/local/bin/python3
"""
    Copyright (C) 2026 Maxime Wewer
    SPDX-License-Identifier: BSD-2-Clause

    Disconnect every OpenVPN tunnel belonging to a common name.

        vpn_kill.py <common_name>

    A tunnel that came up through SSO web-auth outlives the thing that authorized it:
    the IdP session can end, the account can be deactivated over SCIM, and the tunnel
    stays up until its own renegotiation or the client leaves. This is what os-sso calls
    to close that gap, so a revocation reaches the VPN and not only the WebGUI.

    Every management socket is tried rather than asking the operator which OpenVPN
    instance a profile belongs to: killing a common name that is not connected there is
    a no-op, and the alternative is an internal instance id in the configuration that
    nobody can be expected to know.
"""
import glob
import json
import os
import re
import socket
import sys

SOCKET_GLOB = '/var/etc/openvpn/*.sock'
TIMEOUT = 3


def kill_command(common_name):
    """
    The management command that drops a common name, or None for one it cannot name.

    The name comes from a certificate or from what a client typed: accents, commas and
    apostrophes are all ordinary in it, and refusing them left the tunnel up. It is
    quoted, so that a space or a quote stays part of the name. What stays refused is a
    control character, which would end the command and start another, and a colon, which
    makes OpenVPN read the argument as an address and kill whoever is there instead.
    """
    if not common_name or len(os.fsencode(common_name)) > 250:
        return None
    if ':' in common_name or any(ord(char) < 32 or ord(char) == 127 for char in common_name):
        return None
    quoted = common_name.replace('\\', '\\\\').replace('"', '\\"')
    # fsencode: the argument's own bytes, whatever encoding the name was in.
    return b'kill "%s"\n' % os.fsencode(quoted)


def killed_by(answer):
    """How many clients an answer says were dropped: the count is after the name."""
    if 'SUCCESS' not in answer:
        return 0
    count = re.search(r'(\d+) client\(s\) killed', answer)
    return int(count.group(1)) if count else 1


def kill_on(socket_path, command):
    """Ask one instance to drop the common name. Returns how many it dropped."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect(socket_path)
            sock.recv(4096)  # greeting
            sock.sendall(command)
            answer = sock.recv(4096).decode(errors='replace')
    except (OSError, socket.timeout):
        return 0
    # "SUCCESS: common name 'x' found, 1 client(s) killed"
    return killed_by(answer)


if __name__ == '__main__':
    name = sys.argv[1] if len(sys.argv) > 1 else ''
    request = kill_command(name)
    if request is None:
        print(json.dumps({'status': 'invalid common name', 'killed': 0}))
        sys.exit(1)

    killed = 0
    sockets = sorted(glob.glob(SOCKET_GLOB))
    for path in sockets:
        if os.path.exists(path):
            killed += kill_on(path, request)
    print(json.dumps({'status': 'ok', 'killed': killed, 'instances': len(sockets)}))
