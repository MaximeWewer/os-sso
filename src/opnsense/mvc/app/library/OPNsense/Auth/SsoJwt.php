<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\Auth;

/**
 * IAuthConnector shim registering the "jwt" forward-auth server type. The firewall
 * sits behind a trusted upstream proxy that authenticates the user and forwards a
 * SIGNED JWT in a header; os-sso verifies it and opens the session. Like
 * the other shims, authenticate() is inert -- the flow runs through the SSO API
 * controller (JwtController).
 */
class SsoJwt extends Local implements IAuthConnector
{
    public $ssoJwtIssuer = null;
    public $ssoJwtAudience = null;
    public $ssoJwtHeader = 'X-Auth-Request-Jwt';
    public $ssoJwtJwksUrl = null;
    public $ssoJwtPublicKey = null;
    // Common asymmetric algorithms supported out-of-the-box (the verifier rejects
    // symmetric HS*/none regardless). RS256 stays first: it is the default applied
    // to JWKS keys lacking an "alg" and to a static PEM key. PS* is absent:
    // the plugin does not support it (JwkSet::UNVERIFIABLE).
    public $ssoJwtAlgorithms = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'EdDSA'];
    public $ssoJwtClockSkew = 60;
    public $ssoJwtMaxAge = 0;
    public $ssoJwtSingleUse = false;
    public $ssoJwtTrustedProxies = [];
    public $ssoApiExchange = false;
    public $ssoApiUsers = null;
    public $ssoApiKeyMinutes = 0;
    public $ssoUsernameClaim = 'preferred_username';
    public $ssoGroupsClaim = 'groups';
    public $ssoSessionLifetime = 0;
    public $ssoScimEnabled = false;
    public $ssoScimToken = null;
    public $ssoScimTrusted = [];
    public $ssoScimCreateGroups = false;
    public $ssoServices = [];
    public $ssoCreateUsers = false;
    public $ssoStrictBinding = false;
    public $ssoRequiredGroups = [];
    public $ssoDeprovision = false;
    public $ssoDefaultGroups = [];
    public $ssoGroupMap = null;
    public $ssoGroupSync = false;
    public $ssoButtonLabel = null;
    public $ssoHideButton = false;
    public $ssoLoginRedirect = null;

    public static function getType()
    {
        return 'jwt';
    }

    public function getDescription()
    {
        return "<i class='fa fa-key fa-fw'></i> " . gettext('JWT - Forward-auth');
    }

    public function setProperties($config)
    {
        $map = [
            'sso_jwt_issuer' => 'ssoJwtIssuer',
            'sso_jwt_audience' => 'ssoJwtAudience',
            'sso_jwt_header' => 'ssoJwtHeader',
            'sso_jwt_jwks_url' => 'ssoJwtJwksUrl',
            'sso_jwt_public_key' => 'ssoJwtPublicKey',
            'sso_username_claim' => 'ssoUsernameClaim',
            'sso_groups_claim' => 'ssoGroupsClaim',
            'sso_button_label' => 'ssoButtonLabel',
            'sso_login_redirect' => 'ssoLoginRedirect',
            'sso_group_map' => 'ssoGroupMap',
            'sso_scim_token' => 'ssoScimToken',
            'sso_api_users' => 'ssoApiUsers',
        ];
        foreach ($map as $k => $prop) {
            if (!empty($config[$k]) && property_exists($this, $prop)) {
                $this->$prop = $config[$k];
            }
        }
        $this->ssoServices = \OPNsense\SSO\ServiceScope::parse($config['sso_services'] ?? '');
        $this->ssoApiExchange = !empty($config['sso_api_exchange']);
        $this->ssoApiKeyMinutes = max(0, (int)($config['sso_api_key_minutes'] ?? 0));
        $this->ssoCreateUsers = !empty($config['sso_create_users']);
        $this->ssoStrictBinding = !empty($config['sso_strict_binding']);
        $this->ssoScimEnabled = !empty($config['sso_scim_enabled']);
        $this->ssoScimTrusted = array_filter(array_map('trim', explode(',', $config['sso_scim_trusted'] ?? '')));
        $this->ssoScimCreateGroups = !empty($config['sso_scim_create_groups']);
        $this->ssoDeprovision = !empty($config['sso_deprovision']);
        if (isset($config['sso_session_lifetime']) && $config['sso_session_lifetime'] !== '') {
            $this->ssoSessionLifetime = (int)$config['sso_session_lifetime'];
        }
        $this->ssoGroupSync = !empty($config['sso_group_sync']);
        $this->ssoHideButton = !empty($config['sso_hide_button']);
        if (!empty($config['sso_jwt_algorithms'])) {
            $this->ssoJwtAlgorithms = array_filter(array_map('trim', explode(',', $config['sso_jwt_algorithms'])));
        }
        if (isset($config['sso_jwt_clock_skew']) && $config['sso_jwt_clock_skew'] !== '') {
            $this->ssoJwtClockSkew = (int)$config['sso_jwt_clock_skew'];
        }
        if (isset($config['sso_jwt_max_age']) && $config['sso_jwt_max_age'] !== '') {
            $this->ssoJwtMaxAge = (int)$config['sso_jwt_max_age'];
        }
        $this->ssoJwtSingleUse = !empty($config['sso_jwt_single_use']);
        $this->ssoJwtTrustedProxies = array_filter(
            array_map('trim', explode(',', $config['sso_jwt_trusted_proxies'] ?? ''))
        );
        $this->ssoRequiredGroups = array_filter(array_map('trim', explode(',', $config['sso_required_groups'] ?? '')));
        $this->ssoDefaultGroups = array_filter(array_map('trim', explode(',', $config['sso_default_groups'] ?? '')));
    }

    public function getConfigurationOptions()
    {
        $help = gettext('Point your reverse proxy at') .
            ' <code>https://{opnsense}/api/sso/jwt/login?provider={name}</code> ' .
            gettext('and have it inject the signed JWT in the configured header.');
        return [
            'sso_jwt_issuer' => [
                'name' => gettext('Issuer (iss)'),
                'help' => gettext('Expected token issuer.') . ' ' . $help,
                'type' => 'text',
                'validate' => fn($v) => !empty($v) ? [] : [gettext('Issuer is required.')],
            ],
            'sso_jwt_audience' => [
                'name' => gettext('Audience (aud)'),
                'help' => gettext('Expected audience -- must identify this firewall.'),
                'type' => 'text',
                'validate' => fn($v) => !empty($v) ? [] : [gettext('Audience is required.')],
            ],
            'sso_jwt_trusted_proxies' => [
                'name' => gettext('Trusted proxy IPs/CIDRs'),
                'help' => gettext('Comma separated source IPs or CIDRs of the proxy allowed to '
                    . 'present the JWT header. REQUIRED: the header is ignored from any other source '
                    . '(otherwise anyone could forge it). The check uses the direct TCP peer '
                    . '(REMOTE_ADDR), never a forwardable header -- so list the IP that actually '
                    . 'connects to the firewall. If another reverse proxy sits in front of the WebGUI, '
                    . 'this must be that proxy IP, and that proxy must strip the JWT header from '
                    . 'untrusted clients. May stay empty on a server used only for the API token '
                    . 'exchange: the exchange does not read this header, and an empty list lets no '
                    . 'source sign in to the WebGUI with it.'),
                'type' => 'text',
                // The legacy form hands a validator its own field only, so the exchange box is
                // read from the submitted form; the servers API passes the other values.
                'validate' => fn($v, $all = null) => !empty($v) || !empty(($all ?? $_POST)['sso_api_exchange']) ? []
                    : [gettext('At least one trusted proxy IP/CIDR is required, unless the server '
                        . 'is used for the API token exchange.')],
            ],
            'sso_jwt_header' => [
                'name' => gettext('JWT header'),
                'help' => gettext('Request header carrying the token (e.g. X-Auth-Request-Jwt or Authorization). '
                    . 'Only this header is read.'),
                'type' => 'text',
                'default' => 'X-Auth-Request-Jwt',
            ],
            'sso_jwt_jwks_url' => [
                'name' => gettext('JWKS URL'),
                'help' => gettext('HTTPS JWKS endpoint of the signer (preferred, supports key rotation).'),
                'type' => 'text',
                'validate' => fn($v) => empty($v)
                    || (filter_var($v, FILTER_VALIDATE_URL) && stripos($v, 'https://') === 0)
                    ? [] : [gettext('JWKS URL must be a valid https URL.')],
            ],
            'sso_jwt_public_key' => [
                'name' => gettext('Static public key (PEM)'),
                'help' => gettext('Alternative to JWKS: the signer PEM public key. The first algorithm below '
                    . 'must match it.'),
                'type' => 'text',
            ],
            'sso_jwt_algorithms' => [
                'name' => gettext('Algorithms'),
                'help' => gettext('Comma separated, asymmetric only (RS256/ES256/EdDSA...). Symmetric HS* and '
                    . 'RSA-PSS (PS*) are rejected.'),
                'type' => 'text',
                'default' => join(',', $this->ssoJwtAlgorithms),
            ],
            'sso_jwt_clock_skew' => [
                'name' => gettext('Clock skew tolerance (s)'),
                'help' => gettext('Allowed clock difference (seconds) when checking exp/nbf. Default 60, max 300.'),
                'type' => 'text',
                'default' => (string)$this->ssoJwtClockSkew,
                'validate' => fn($v) => ($v === '' || (ctype_digit((string)$v) && (int)$v <= 300))
                    ? [] : [gettext('Clock skew must be a number of seconds (0-300).')],
            ],
            'sso_jwt_max_age' => [
                'name' => gettext('Maximum token age (s)'),
                'help' => gettext('Refuse a token whose "iat" is older than this, whatever its "exp" says. '
                    . 'Bounds how long a captured token stays usable when the signer issues long-lived '
                    . 'tokens. 0 disables the check.'),
                'type' => 'text',
                'default' => (string)$this->ssoJwtMaxAge,
                'validate' => fn($v) => ($v === '' || ctype_digit((string)$v))
                    ? [] : [gettext('Maximum token age must be a number of seconds (0 = disabled).')],
            ],
            'sso_jwt_single_use' => [
                'name' => gettext('Single-use tokens'),
                'help' => gettext('Accept each token only once (replay protection, keyed on "jti" when the '
                    . 'signer sets one). Enable when the proxy mints a fresh token per login. Leave off if it '
                    . 'reuses one token for the whole session -- the second login would be refused.'),
                'type' => 'checkbox',
            ],
            'sso_api_exchange' => [
                'name' => gettext('API token exchange'),
                'help' => gettext('Let a workload trade a JWT this provider verifies (a GitHub Actions or GitLab '
                    . 'OIDC token, a Kubernetes service account token, an IdP client_credentials token) for a '
                    . 'short-lived OPNsense API key: POST provider and subject_token to /api/sso/token/exchange. '
                    . 'The key belongs to the local account the API rules below name, and is deleted when its '
                    . 'time is up. Independent of the forward-auth login: a provider used only for this can '
                    . 'leave the trusted proxies empty.'),
                'type' => 'checkbox',
            ],
            'sso_api_users' => [
                'name' => gettext('API rules'),
                'help' => gettext('Which token becomes which local account, first match wins: "repository=acme/infra '
                    . '& ref=refs/heads/main => ci-deploy; sub=svc-backup => backup-api". Rules separated by ";", '
                    . 'conditions by "&", all must hold; values are shell patterns (* and ?) matched against the '
                    . 'claim at that (dotted) path. The account must exist and be enabled; root is never handed '
                    . 'out. Its privileges are what the key can do: give each workload an account of its own.'),
                'type' => 'text',
                'validate' => fn($v) => \OPNsense\SSO\ApiTokenExchange::validate((string)$v),
            ],
            'sso_api_key_minutes' => [
                'name' => gettext('API key lifetime (minutes)'),
                'help' => gettext('How long an exchanged key works. Empty = 15, at most 1440. The sweeper deletes '
                    . 'expired keys every 10 minutes, so a key may outlive this by up to 10 minutes.'),
                'type' => 'text',
                'validate' => fn($v) => trim((string)$v) === '' || ctype_digit(trim((string)$v))
                    ? [] : [gettext('API key lifetime must be a whole number of minutes.')],
            ],
            'sso_username_claim' => [
                'name' => gettext('Username claim'),
                'help' => gettext('Claim mapped to the local username, e.g. preferred_username or email.'),
                'type' => 'text',
                'default' => $this->ssoUsernameClaim,
            ],
            'sso_groups_claim' => [
                'name' => gettext('Groups claim'),
                'help' => gettext('Claim listing the user\'s groups/roles (array, or comma/space '
                    . 'separated). Dot notation reaches a nested claim, which is where most IdPs '
                    . 'actually put them - e.g. "realm_access.roles" or '
                    . '"resource_access.<client-id>.roles" on Keycloak. A claim whose own name '
                    . 'contains dots is matched whole first.'),
                'type' => 'text',
                'default' => $this->ssoGroupsClaim,
            ],
            'sso_session_lifetime' => [
                'name' => gettext('Maximum session lifetime (s)'),
                'help' => gettext('End the access this long after login whatever the user is doing, unlike '
                    . 'the idle timeout - the WebGUI session, and also the captive-portal client and the '
                    . 'OpenVPN tunnel, neither of which has an idle timeout of ours to fall back on. Enforced '
                    . 'by the scheduled "os-sso: expire SSO sessions" job (added for you under System > '
                    . 'Settings > Cron) and on every SSO login. Portal and VPN grants are capped at 24h '
                    . 'regardless. 0 keeps sessions until they idle out.'),
                'type' => 'text',
                'default' => '0',
                'validate' => fn($v) => ($v === '' || ctype_digit((string)$v))
                    ? [] : [gettext('Maximum session lifetime must be a number of seconds (0 = disabled).')],
            ],
            'sso_create_users' => [
                'name' => gettext('Automatic user creation'),
                'help' => gettext('Discouraged on a firewall. Persists new users to config.xml with no local '
                    . 'password.'),
                'type' => 'checkbox',
            ],
            'sso_strict_binding' => [
                'name' => gettext('Strict account binding'),
                'help' => gettext('Only let this provider bind to a local account that no OTHER provider has '
                    . 'already claimed - by a previous login, or by a SCIM push. Leave it on unless two '
                    . 'authentication servers front the SAME directory (one organisation behind both OIDC and '
                    . 'SAML, say), which is the case it exists to allow. Off, an account provisioned for one '
                    . 'directory is inherited by whoever presents its username at another, since a username '
                    . 'claim is not proof of being the same person. The durable subject stamp is unaffected: '
                    . 'this only governs a first-time match by username or verified email.'),
                'type' => 'checkbox',
                'default' => '1',
            ],
            'sso_required_groups' => [
                'name' => gettext('Required groups'),
                'help' => gettext('Access gate: comma separated IdP group names, at least one of which the '
                    . 'user must hold to log in through this provider (WebGUI, Captive Portal and VPN alike). '
                    . 'Evaluated on the IdP-asserted groups, before any local account is matched, created or '
                    . 'updated. Leave empty to let every account the IdP authenticates log in.'),
                'type' => 'text',
            ],
            'sso_deprovision' => [
                'name' => gettext('Deprovision on refused login'),
                'help' => gettext('When a login is refused by the required groups above, also disable the '
                    . 'local account it belongs to and end its open sessions. This is how a revocation at the '
                    . 'IdP reaches the firewall: a login attempt is the only moment we hear about it. Only '
                    . 'os-sso-managed accounts are touched, never a privileged one, and they are disabled, '
                    . 'not deleted. Needs a required-groups list to be of any use.'),
                'type' => 'checkbox',
            ],
            'sso_inactive_days' => [
                'name' => gettext('Disable accounts unused for (days)'),
                'help' => gettext('0 or empty = off. The scheduled sweeper disables an account this provider '
                    . 'created at a login once nobody has signed in to it through SSO for that many days - '
                    . 'useful without SCIM, where nothing else tells the firewall that a person left. Never '
                    . 'an account created or linked by hand, one with a local password, or a SCIM-provisioned '
                    . 'one; an account bound to several providers only when all of them set this (the '
                    . 'largest value applies). Disabled, not deleted: if the IdP still lets the person in, '
                    . 'their next login enables it again. Not acted on by a CARP backup.'),
                'type' => 'text',
                'validate' => fn($v) => \OPNsense\SSO\InactiveAccounts::validateDays($v),
            ],
            'sso_default_groups' => [
                'name' => gettext('Default groups'),
                'help' => gettext('Comma separated OPNsense groups granted to mapped users.'),
                'type' => 'text',
            ],
            'sso_group_map' => [
                'name' => gettext('Group mapping'),
                'help' => gettext('Optional explicit IdP-group to OPNsense-group map, comma separated '
                    . 'as "idpGroup:opnsenseGroup". Mapped groups are trusted and may target privileged '
                    . 'groups (e.g. admins). Unmapped IdP groups fall back to a 1:1 name match that '
                    . 'refuses privileged groups.'),
                'type' => 'text',
            ],
            'sso_group_sync' => [
                'name' => gettext('Strict group sync'),
                'help' => gettext('Reconcile group membership on every login: remove the user from '
                    . 'groups os-sso previously granted but the IdP no longer asserts. Only groups '
                    . 'os-sso itself granted are touched (manual assignments are kept), and the last '
                    . 'member of a privileged group is never removed. Off = additive (memberships are '
                    . 'only ever added): somebody who leaves a group at the IdP keeps it here.'),
                'type' => 'checkbox',
                'default' => '1',
            ],
            'sso_scim_enabled' => [
                'name' => gettext('Enable SCIM provisioning'),
                'help' => gettext('Let this IdP push account lifecycle to the firewall over SCIM 2.0, instead '
                    . 'of os-sso only learning about changes when someone logs in. Base URL to register at the '
                    . 'IdP: <code>https://{opnsense}/api/sso/scim</code>. Accounts are created disabled-free, '
                    . 'never privileged, and a SCIM delete deactivates rather than removes.'),
                'type' => 'checkbox',
            ],
            'sso_scim_token' => [
                'name' => gettext('SCIM bearer token'),
                'help' => gettext('Shared secret the IdP presents as "Authorization: Bearer ...". It is the '
                    . 'whole authentication of a write API into the account database - generate a long random '
                    . 'value and treat it as a credential.'),
                'type' => 'text',
                'validate' => fn($v) => empty($v) || strlen($v) >= 32
                    ? [] : [gettext('The SCIM token should be at least 32 characters.')],
            ],
            'sso_scim_trusted' => [
                'name' => gettext('SCIM source IPs/CIDRs'),
                'help' => gettext('Comma separated addresses the IdP connects from. REQUIRED when SCIM is '
                    . 'enabled: it bounds who can even attempt to use the token, and an empty list refuses '
                    . 'every request rather than accepting any source. Matched on the direct TCP peer, never '
                    . 'on a forwardable header.'),
                'type' => 'text',
            ],
            'sso_scim_create_groups' => [
                'name' => gettext('SCIM may create groups'),
                'help' => gettext('Let this IdP create groups over SCIM (Entra group provisioning, Okta Push '
                    . 'Groups) instead of only filling the ones that exist. A group it creates starts with no '
                    . 'privilege - granting it any stays your decision - and it may rename, replace or delete '
                    . 'only the groups it created, while they carry no privilege. A directory name core does '
                    . 'not accept as a group name ("VPN Users") is kept for SCIM and becomes VPN_Users here.'),
                'type' => 'checkbox',
            ],
            'sso_button_label' => [
                'name' => gettext('Login button label'),
                'help' => gettext('Text shown on the login-page button (defaults to the server name).'),
                'type' => 'text',
            ],
            'sso_hide_button' => [
                'name' => gettext('Hide login button'),
                'help' => gettext('Do not offer this provider on the WebGUI login page. For a proxy that '
                    . 'starts the login itself and injects the header on that request only: a click on the '
                    . 'button would arrive without the header and fail. The login endpoint keeps working.'),
                'type' => 'checkbox',
            ],
            'sso_login_redirect' => [
                'name' => gettext('Default landing URL'),
                'help' => gettext('Same-site relative path where users land after login (e.g. /ui/dashboard). '
                    . 'Leave empty for the requested page or the dashboard.'),
                'type' => 'text',
                'validate' => fn($v) => empty($v)
                    || ($v[0] === '/' && !str_starts_with($v, '//') && strpbrk($v, "\\\r\n\t") === false)
                    ? [] : [gettext('Landing URL must be a same-site path starting with "/".')],
            ],
            // Upgrade the PEM input to a textarea (legacy Servers form renders text only).
            '__sso_jwt_script' => [
                'name' => '',
                'help' => '<script>' . $this->formScript() . '</script>',
            ],
        ];
    }

    /** JS that turns the PEM input into a textarea in the legacy Servers form. */
    private function formScript()
    {
        return <<<'JS'
(function () {
    function toTextarea(name) {
        var el = document.querySelector('[name="' + name + '"]');
        if (!el || el.tagName.toLowerCase() === 'textarea') { return; }
        var ta = document.createElement('textarea');
        for (var i = 0; i < el.attributes.length; i++) {
            ta.setAttribute(el.attributes[i].name, el.attributes[i].value);
        }
        ta.value = el.value;
        ta.setAttribute('rows', '5');
        ta.style.width = '100%';
        ta.style.fontFamily = 'monospace';
        el.parentNode.replaceChild(ta, el);
    }
    function apply() {
        toTextarea('sso_jwt_public_key');
        var a = document.getElementById('help_for_field_jwt___sso_jwt_script');
        if (a) { var tr = a.closest('tr'); if (tr) { tr.style.display = 'none'; } }
    }
    if (document.readyState !== 'loading') { apply(); }
    else { document.addEventListener('DOMContentLoaded', apply); }
})();
JS;
    }

    public function getLastAuthProperties()
    {
        return [];
    }

    public function preauth($username)
    {
        return false;
    }

    /** Inert: SSO never authenticates via the password path. */
    public function authenticate($username, $password)
    {
        return false;
    }
}
