# Teleport lab (kind)

Teleport Community 19 on a one-node kind cluster, in front of the lab firewall in two
ways:

- **WebGUI** - Teleport App Access proxies `https://192.168.60.10` and signs every
  request with `Teleport-Jwt-Assertion` (ES256); os-sso's JWT forward-auth provider
  verifies it. Teleport roles arrive in the `roles` claim.
- **API** - a Machine ID bot (`tbot`) gets a JWT-SVID from Workload Identity (RS256) and
  trades it at `/api/sso/token/exchange` for a short-lived OPNsense API key.

Names: `teleport.192.168.60.1.nip.io:3443`, apps under it. nip.io resolves to the IP it
carries, for the host and kind alike; `*.localhost` will not do, as curl (and so PHP)
never resolves it past the loopback. The firewall's Unbound refuses private answers
from public DNS, so it needs a host override (`teleport` / `192.168.60.1.nip.io` ->
`192.168.60.1`).

## Up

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

To reach the API *through* Teleport as well (no route from the job to the firewall),
run tbot with an application tunnel next to the JWT-SVID (the bot's role allows the app):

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

- WebGUI alternate hostname `opnsense.teleport.192.168.60.1.nip.io`.
- JWT server `teleport`: issuer `teleport-lab`, audience `https://192.168.60.10`, trusted
  proxy `192.168.60.1`, header `Teleport-Jwt-Assertion`, JWKS
  `https://teleport.192.168.60.1.nip.io:3443/.well-known/jwks.json`, ES256, username claim
  `username`, groups claim `roles`, group map `opnsense-admins:admins`.
- JWT server `teleport-bots`: issuer `https://teleport.192.168.60.1.nip.io:3443/workload-identity`,
  audience `opnsense-api`, JWKS `…/workload-identity/jwt-jwks.json`, RS256, API token
  exchange on, rules `sub=spiffe://teleport-lab/ci/* => ci-backup`, no trusted proxies.

Open the WebGUI through Teleport straight at the SSO login:
`https://teleport.192.168.60.1.nip.io:3443/web/launch/opnsense.teleport.192.168.60.1.nip.io/teleport-lab/opnsense.teleport.192.168.60.1.nip.io?path=%2Fapi%2Fsso%2Fjwt%2Flogin%3Fprovider%3Dteleport`

## Down

`kind delete cluster --name teleport-lab`
