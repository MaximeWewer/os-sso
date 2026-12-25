#!/usr/bin/env python3
"""Stand-in HA peer for the e2e suites: an XML-RPC endpoint at /xmlrpc.php that checks
the HA sync credentials and appends every call it receives to a JSON-lines file.

The lab has one firewall, so what os-sso pushes to "the backup" is checked here, on the
host, as core's own sync would deliver it (opnsense.restore_config_section)."""
import argparse
import base64
import json
from xmlrpc.server import SimpleXMLRPCRequestHandler, SimpleXMLRPCServer

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, required=True)
ap.add_argument("--user", required=True)
ap.add_argument("--password", required=True)
ap.add_argument("--out", required=True)
args = ap.parse_args()
expected = "Basic " + base64.b64encode(f"{args.user}:{args.password}".encode()).decode()


class Handler(SimpleXMLRPCRequestHandler):
    rpc_paths = ("/xmlrpc.php",)

    def log_message(self, *a):
        pass

    def _dispatch(self, method, params):
        authed = self.headers.get("Authorization") == expected
        with open(args.out, "a") as f:
            f.write(json.dumps({"method": method, "authed": authed, "params": params}) + "\n")
        if not authed:
            return "Authentication failed"
        return True


class Server(SimpleXMLRPCServer):
    allow_reuse_address = True


# do_POST hands the request to the handler's own _dispatch, headers at hand.
Server(("0.0.0.0", args.port), requestHandler=Handler, logRequests=False, allow_none=True).serve_forever()
