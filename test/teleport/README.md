# Teleport lab

Teleport Community 19 on a one-node kind cluster, in front of the lab firewall:

| Path   | How it works                                                                                                                                 |
|--------|----------------------------------------------------------------------------------------------------------------------------------------------|
| WebGUI | Teleport proxies `https://192.168.60.10` and signs each request in `Teleport-Jwt-Assertion`. The JWT server `teleport` checks it.            |
| API    | A bot (`tbot`) gets a signed token from Workload Identity and trades it for a short-lived API key. The JWT server `teleport-bots` checks it. |

Teleport answers on `teleport.192.168.60.1.nip.io:3443`, a name that resolves to the host. On the
firewall, add an Unbound host override for it, to `192.168.60.1`: Unbound drops private addresses
sent by public DNS.

## Start it

From `test/teleport/`, with the lab CA of the [main lab](../README.md#first-time-setup):

```sh
# certificate from the lab CA, for the proxy and every app
H=teleport.192.168.60.1.nip.io; C=../idp/certs
openssl req -new -newkey rsa:2048 -nodes -keyout teleport.key -subj "/CN=$H" -out t.csr
printf "subjectAltName=DNS:$H,DNS:*.$H\nextendedKeyUsage=serverAuth\n" > san.ext
openssl x509 -req -in t.csr -CA $C/ca.crt -CAkey $C/ca.key -CAcreateserial -days 365 \
    -sha256 -extfile san.ext -out teleport.crt && cat teleport.crt $C/ca.crt > teleport-chain.crt

kind create cluster --config kind.yaml
kubectl create namespace teleport
kubectl -n teleport create secret tls teleport-tls --cert=teleport-chain.crt --key=teleport.key
kubectl -n teleport create secret generic teleport-ca --from-file=ca.pem=$C/ca.crt
helm repo add teleport https://charts.releases.teleport.dev
helm install teleport teleport/teleport-cluster --version 19.0.3 -n teleport -f teleport-values.yaml
kubectl -n teleport patch svc teleport --type=json \
    -p '[{"op":"replace","path":"/spec/ports/0/nodePort","value":30443}]'

tctl() { kubectl -n teleport exec -i deploy/teleport-auth -c teleport -- tctl "$@"; }
helm install opnsense-app teleport/teleport-kube-agent --version 19.0.3 -n teleport \
    -f app-agent-values.yaml --set authToken="$(tctl tokens add --type=app --format=text)"
tctl create -f < roles.yaml
tctl create -f < workload-identity.yaml
tctl users add alice --roles=opnsense-admins          # invite link: password + OTP
tctl bots add opnsense-ci --roles=opnsense-workload --format=json
```

The bot joins with `bound_keypair` (Teleport 19's default):

```sh
tbot start workload-identity-jwt --proxy-server=teleport.192.168.60.1.nip.io:3443 --insecure \
    --join-method=bound_keypair --token=<token_id> --registration-secret=<registration_secret> \
    --storage=file:///tmp/tbot --destination=file:///tmp/svid \
    --name-selector=opnsense-backup --audience=opnsense-api --oneshot
```

If the job has no route to the firewall, reach the API through Teleport too, with an application
tunnel:

```yaml
version: v2
proxy_server: teleport.192.168.60.1.nip.io:3443
onboarding: {join_method: bound_keypair, token: <token_id>}
storage: {type: directory, path: /tmp/tbot}
services:
  - type: workload-identity-jwt
    selector: {name: opnsense-backup}
    audiences: [opnsense-api]
    destination: {type: directory, path: /tmp/svid}
  - type: application-tunnel
    app_name: opnsense
    listen: tcp://127.0.0.1:18443
```

```sh
tbot start -c tbot.yaml --insecure &
T=http://127.0.0.1:18443
curl -s -d provider=teleport-bots --data-urlencode "subject_token=$(cat /tmp/svid/jwt_svid)" \
    $T/api/sso/token/exchange                     # -> api_key, api_secret
curl -s -u "$KEY:$SECRET" $T/api/core/firmware/status
```

## Firewall side

Add `opnsense.teleport.192.168.60.1.nip.io` to the alternate host names of the WebGUI, then two
JWT servers:

| Field              | `teleport`                                                        | `teleport-bots`                                                             |
|--------------------|-------------------------------------------------------------------|-----------------------------------------------------------------------------|
| Issuer             | `teleport-lab`                                                    | `https://teleport.192.168.60.1.nip.io:3443/workload-identity`               |
| Audience           | `https://192.168.60.10`                                           | `opnsense-api`                                                              |
| JWKS URL           | `https://teleport.192.168.60.1.nip.io:3443/.well-known/jwks.json` | `https://teleport.192.168.60.1.nip.io:3443/workload-identity/jwt-jwks.json` |
| Algorithm          | `ES256`                                                           | `RS256`                                                                     |
| Trusted proxies    | `192.168.60.1`                                                    | None                                                                        |
| Header             | `Teleport-Jwt-Assertion`                                          | -                                                                           |
| Username claim     | `username`                                                        | -                                                                           |
| Groups claim       | `roles`                                                           | -                                                                           |
| Group mapping      | `opnsense-admins:admins`                                          | -                                                                           |
| API token exchange | Off                                                               | On                                                                          |
| API rules          | -                                                                 | `sub=spiffe://teleport-lab/ci/* => ci-backup`                               |

Open the WebGUI through Teleport, straight at the SSO login:

```text
https://teleport.192.168.60.1.nip.io:3443/web/launch/opnsense.teleport.192.168.60.1.nip.io/teleport-lab/opnsense.teleport.192.168.60.1.nip.io?path=%2Fapi%2Fsso%2Fjwt%2Flogin%3Fprovider%3Dteleport
```

## Stop it

```sh
kind delete cluster --name teleport-lab
```
