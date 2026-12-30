# WebGUI login

Users sign in with a button for each IdP, or type their e-mail address and let the firewall
find the IdP. The local username and password stay available in both cases.

## Choose buttons or an e-mail box

|                | Buttons                                                            | E-mail box                                                  |
|----------------|--------------------------------------------------------------------|-------------------------------------------------------------|
| Looks like     | ![Login page with one button per IdP](../assets/login_buttons.png) | ![Login page with an e-mail box](../assets/login_email.png) |
| The user       | Clicks their IdP                                                   | Types their address and clicks **Continue**                 |
| Choose it when | You have one or two IdPs                                           | You have several, or users do not know which one is theirs  |
| Set up         | Nothing: each server adds its button                               | [Fill the domains](#set-up-the-e-mail-box)                  |

If you do both, the page shows the box above the buttons. Pick one, so users have a single way
in.

## Set up the buttons

**Login button label** sets the text of the button.

To remove a button and keep its login, tick **Hide login button** and give users the **Login
(direct link)** shown in SSO Diagnostics. It suits bookmarks and IdP app launchers.

To open a given page after the login, add its path to the link:

```text
https://fw.example.com/api/sso/oidc/login?provider=keycloak&url=/ui/core/dashboard
```

Someone already signed in goes straight to that page. Links to another site are ignored.

The button shows the icon of the IdP, when it has one. The firewall fetches it and keeps it for
a day.

To refuse WebGUI logins through a server, leave `webgui` out of **Applies to**.

## Set up the e-mail box

1. On each server, list its domains in **E-mail domains**:

   | Server     | E-mail domains    | Who goes there        |
   |------------|-------------------|-----------------------|
   | `keycloak` | `corp.example`    | `jane@corp.example`   |
   | `partner`  | `partner.example` | `joe@partner.example` |

2. On each server, tick **Hide login button** to leave only the box.

Subdomains are included, and the most specific domain wins. OIDC providers receive the address,
so users do not type it twice. The box only picks the IdP; that IdP still decides who gets in.

## Give users the Logout menu item

The item needs the *Lobby: Logout* privilege. Groups that had core's logout privilege, or *All
pages*, have it already. Add it to the groups you create later.

What a logout ends is in [Sessions and logout](sessions.md).
