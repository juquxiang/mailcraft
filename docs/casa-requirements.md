# CASA: the security floor

> **Last reviewed:** 2026-12-15 · **Last updated:** 2026-12-15 · **Change:** major · **Spec:** App Defense Alliance CASA Specification v2.1.1 (2026-06-03), on OWASP ASVS 4.0.3

MailCraft meets every requirement of the App Defense Alliance's **Cloud Application Security
Assessment (CASA)** that applies to it. This is an **absolute minimum**, not a target. CASA is the
floor and MailCraft's own rules build on it:
[`AGENTS.md`](../AGENTS.md), [`mail-privacy-rules.md`](mail-privacy-rules.md) and
[`threat-model.md`](threat-model.md). Where one of those is stricter, the stricter rule applies.
Nothing in MailCraft may be weaker than CASA.

**Every security review checks against this list**, whether it is a pull-request review, a release, an
audit, or a review run by an agent ([How a security review uses this list](#how-a-security-review-uses-this-list)).
A change that makes a row below untrue does not merge. If a row here doesn't hold in the code,
that is a security bug: report it as [`SECURITY.md`](../SECURITY.md) says.

## Where CASA reaches in MailCraft

CASA is written for web applications and for web and mobile APIs. MailCraft is mostly a program on
the owner's own computer, and the project runs no server of its own that holds anyone's mail. Each
requirement is therefore read against every surface where it can apply:

| Surface | What it is in CASA's terms |
|---|---|
| The browser build (`apps/mailcraft-web`) | A web application |
| The control port (`crates/ui-egui/src/control.rs`) and the MCP server (`crates/mcp`) | APIs that take commands and give out mail |
| Sign-in and the providers' APIs: Microsoft (OAuth, Graph, EWS), Google (OAuth, IMAP/SMTP), an owner's own OpenID Connect provider, JMAP, CalDAV/CardDAV | Third-party APIs for authentication and user data. Under the spec's scoping guidance, Authentication, Session Management and Access Control apply to how MailCraft uses them |
| The desktop app, the CLI and the Android and iOS apps | Clients that hold the mailbox and the sign-ins. Each requirement is read for what it protects: a token is a token whether a browser or a desktop program holds it |
| The project's own hosted things: the GitHub organisation and repository, release downloads and signing, the website and its domains, the OAuth registrations | Administrative interfaces and domains (3.3, 6.4); kept by the owner |

A row may say **Not applicable** only when it gives the reason. Re-check that reason whenever the
surface changes. If MailCraft ever runs a server that holds or passes on anyone's mail, every
requirement applies to that server in full, before it ships.

**Google.** Gmail's `https://mail.google.com/` scope is restricted. Google's
[restricted-scope verification](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification)
can require a CASA assessment by an ADA-authorised lab, at Assurance Level 1 (the developer's
evidence, reviewed by the lab) or 2 (the lab tests the app itself). Google, not the developer,
chooses the level. Either way the requirements are the same; only the method differs. The ADA asks
for revalidation every year. This document is where the evidence starts
([`releasing.md`](releasing.md#google-desktop-oauth-release-readiness)).

## How a security review uses this list

1. **Find the controls the change touches.** Use this table as a guide; when in doubt, include the
   control.

   | The change touches | Check |
   |---|---|
   | Sign-in, OAuth, passwords, tokens, the credential store | 1.1–1.3, 2.1–2.4, 3.2, 6.5, 6.7 |
   | The control port, the MCP server, anything else that takes commands | 1.2, 2.1, 3.1, 6.3, 6.5 |
   | Connections, TLS, certificates, S/MIME, OpenPGP, any cryptography | 4.1 |
   | Anything read from outside: messages, HTML, links, pictures, attachments, server answers, files that are opened or imported | 5.1, 5.2 |
   | Dependencies, `Cargo.lock`, `deny.toml`, the toolchain | 6.1 |
   | Logs, error text, diagnostics, `Debug` output | 6.5 |
   | Build features, environment variables, command-line switches, anything that loosens a check | 6.2 |
   | The browser build's storage, cookies, page headers | 2.3, 6.3, 6.6 |
   | Domains, DNS, the website, release hosting, the GitHub organisation | 3.3, 6.4 |

2. **Check each touched requirement.** Confirm its row still holds, and that the evidence named in
   it (code, tests) is still there. A change that alters how a requirement is met updates the row
   in the same pull request.
3. **A failure blocks the change, whatever its CWE or severity.** CASA passes only when every
   applicable requirement passes, so no finding against this list is "low enough to ship".
4. **A newly found gap** goes into [Gaps against CASA](#gaps-against-casa) and into
   [`gaps.md`](gaps.md), and is fixed before other feature work (as [`SECURITY.md`](../SECURITY.md)
   asks for every security problem). A fix comes with a test that covers every site of its root cause
   ([`CONTRIBUTING.md`](../CONTRIBUTING.md)).
5. **Then go beyond the floor.** Check [MailCraft's own minimums](#beyond-casa-mailcrafts-own-minimums),
   the threat model and the mail privacy rules. CASA is where a review starts, not where it stops.

**Before every release,** a maintainer reads the whole table against the release commit.
**Once a year,** and whenever the ADA publishes a new version of the specification, the whole
list is checked against the current specification, and **Last reviewed** above is updated.

## The requirements

There are 48 requirements in 20 groups. **Where MailCraft stands (2026-12-15):** 28 met, 11 met by design, 3 not applicable, 3 owner items, and **3 gaps** (G1 to G3). Until the gaps close, MailCraft does not yet meet its own minimum. The group titles are the specification's own. Each
requirement is summarised in our own words, with its OWASP ASVS 4.0.3 reference as the ADA's test
guide gives it. The ADA's [test guide](https://github.com/appdefensealliance/ASA-WG/blob/main/CASA/CASA%20Test%20Guide.md)
holds the exact text and the tests a lab runs.

**Status:** **Met** means the code does it and the evidence is named. **By design** means the
thing the requirement guards against has no way in; the row says why. **Not applicable** means
the row gives the reason. **Owner** means it is met by how the project's own accounts and
infrastructure are run, with the owner holding the evidence. **Gap** means it is not met yet; the
gap is listed under [Gaps against CASA](#gaps-against-casa).

### 1 Authentication

**1.1 Implement strong password security measures**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 1.1.1 | 2.2.1 | Signing in can't be brute-forced | MailCraft has no password of its own: no app lock, no local or server account. Mail sign-ins happen on the provider's own page or server. The one secret MailCraft checks is the control port's key: 256 random bits per start, compared in constant time; a wrong key closes the connection, and the first authorised request must come within 30 s (`apps/mailcraft/src/control_server.rs`: `random_key`, `keys_match`) | Met |
| 1.1.2 | 2.3.1 | Passwords or activation codes the system makes up are securely random and expire soon | MailCraft issues none. The control-port key it makes is random, lives only while its window runs and is removed when it closes (`crates/control-key`, `KeyFile::remove`) | By design |
| 1.1.3 | 2.4.1 | Stored passwords resist offline attack | MailCraft keeps no password hashes to check against. A mail password it must send to a server is held in memory, or in the operating system's credential store when the owner asks, never in MailCraft's files (`apps/mailcraft/src/secrets.rs`; [`mail-privacy-rules.md`](mail-privacy-rules.md) › Secrets) | Met |

**1.2 Disable any default accounts for public application access interfaces**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 1.2.1 | 2.5.4 | No default credentials on an exposed interface | No built-in account or key anywhere. The control port is off unless started with `--control`, listens on `127.0.0.1` only, and its key is new at every start (`control_server.rs`: `start`). The MCP server runs over stdio (`crates/mcp`). Literal passwords appear only in tests and fake servers | Met |

**1.3 Out of band verifiers shall be random and not reused**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 1.3.1 | 2.7.2 | An out-of-band code expires in a reasonable time | MailCraft sends no codes by mail, text or push. The nearest thing, a sign-in's PKCE verifier and `state`, dies with the sign-in: the loopback wait ends after 5 minutes or when cancelled (`crates/net/src/oauth.rs`: `SIGN_IN_TIMEOUT`, `wait_for`) | By design |
| 1.3.2 | 2.7.3 | An out-of-band code is used once | The verifier and `state` are made for one sign-in and the listener is dropped once a code arrives (`oauth.rs`) | By design |
| 1.3.3 | 2.7.6 | An out-of-band code is securely random | The verifier (32 bytes) and `state` (24 bytes) come from the operating system's random source through `ring` (`oauth.rs`: `random`; `oauth/google.rs`, `oauth/custom.rs`); so does the bridge's challenge (`crates/control-key/src/proof.rs`) | By design |
| 1.3.4 | 2.7.6 | An out-of-band code can't be brute-forced | 192 and 256 bits, compared in constant time, for one sign-in of at most 5 minutes | By design |

### 2 Session Management

**2.1 URLs shall not expose authentication material**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 2.1.1 | 3.1.1 | No password or session token in a URL | Tokens go in request bodies and the `Authorization` header, never a query string. The one sign-in value that comes in a URL is the authorization code on the loopback redirect, which RFC 8252 prescribes: single use, bound to the PKCE verifier, never logged (`oauth.rs`: `brought`) | Met |

**2.2 Implement session invalidation on logout, user request, and password change**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 2.2.1 | 3.3.1 | Signing out ends the session, refresh tokens included | Removing an account deletes its password, refresh token, outgoing-server password, client secret and calendar passwords from the credential store (`crates/ui-egui/src/lib.rs`: `forget_secrets`). Google's tokens are revoked at Google (RFC 7009; `crates/net/src/oauth/google.rs`: `revoke_google`), and an own identity provider's when it has a revocation address (`revoke_own_sign_in`). Microsoft offers no revocation of one program's tokens, so a Microsoft refresh token is forgotten here but stays valid at Microsoft until it expires; MailCraft points the owner to Microsoft's page for removing the program's access (`crates/ui-egui/src/microsoft_removed.rs`) | Gap (G1) |
| 2.2.2 | 3.3.3 | After a password change, other sessions can be ended | MailCraft doesn't change passwords: that happens at the provider, whose sessions are its own. When a password changes, the stored one fails and the owner is asked again. A server change drops the stored secrets, since they are kept per server | Not applicable |
| 2.2.3 | 3.3.4 | A token that can't be revoked expires within 24 hours | MailCraft issues no tokens. The providers' access tokens last about an hour, are kept only in memory and are never stored | Not applicable |

**2.3 Implement and secure application session tokens**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 2.3.1 | 3.4.1 | Session cookies are `Secure` | MailCraft sets and keeps no cookies anywhere. The browser build's requests use `credentials: "omit"` (`apps/mailcraft-web/src/fetch.rs`); the picture fetcher sends none and keeps none it is sent (`crates/net/src/pictures.rs`, with a test) | By design |
| 2.3.2 | 3.4.2 | Session cookies are `HttpOnly` | As 2.3.1 | By design |
| 2.3.3 | 3.5.2 | Session tokens rather than static API keys | OAuth tokens wherever the provider offers them (Microsoft, Google, an own identity provider, JMAP bearer tokens). A password or app password is used only for servers that offer nothing else (IMAP, SMTP, Exchange, DAV), which the spec exempts as legacy | Met |
| 2.3.4 | 3.5.3 | Stateless tokens can't be tampered with or replayed | MailCraft issues none; the providers sign their own. Tokens travel only over TLS, to the provider they belong to | Not applicable |

**2.4 Protect sensitive account modifications**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 2.4.1 | 3.7.1 | Full sign-in or re-authentication before a sensitive change | A new sign-in method or server needs a fresh sign-in at the provider. Removing an account and removing all of MailCraft's data ask first in the window (`crates/ui-egui/src/dialogs.rs`, `data_removal.rs`). An agent's change to accounts, sending, deleting or settings needs the owner's yes in the window (`crates/engine/src/agent.rs`, class Owner). Changes at the account itself (password, MFA, recovery) are made at the provider | Met |

### 3 Access Control

**3.1 Implement access control mechanisms to protect data and APIs**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 3.1.1 | 4.1.1 | Least privilege, enforced where it can't be bypassed | Agents' access is decided in the engine, not the window: every command has a class (Safe, Owner, Asked, Never), an unclassified command is refused, and Owner commands need the owner's yes, or `--allow` when headless (`crates/engine/src/agent.rs`: `access`, `verdict`). Provider permissions are those of features MailCraft has; Favorites' are asked separately, only after the owner agrees ([`AGENTS.md`](../AGENTS.md)) | Met |
| 3.1.2 | 4.1.2 | Users can't change what access control relies on | A command's class comes from the engine's table, not from the request. The key file (mode 0600, in a 0700 folder) is the owner's credential: whatever holds it is treated as the owner unless `--control-agents-only` treats every request as an agent's (`control_server.rs`; [threat model](threat-model.md)) | Met |
| 3.1.3 | 4.1.5 | Access control fails closed, exceptions included | No key file: every request refused. A line that isn't JSON: connection closed. Unclassified command: refused. A failing command leaves the mailbox as it was, and `Session::run` turns an escaped panic into an error (`control_server.rs`; `crates/engine/src/session.rs`) | Met |
| 3.1.4 | 4.2.1 | No insecure direct object references | One owner per mailbox: every object in it is the owner's, and agents are gated per command, not per id. Ids that would mean something to a server (Graph folder ids for Favorites) never leave `mailcraft-net` | By design |
| 3.1.5 | 4.2.2 | Strong anti-CSRF, and anti-automation where there's no sign-in | A web page can't drive the control port: it speaks JSON lines over raw TCP, closes on the first line that isn't JSON (so an HTTP request is refused; test `http_request_cannot_smuggle_a_command`), and needs the key. The sign-in loopback accepts only a redirect carrying the `state` it gave out, from a loopback peer (`oauth.rs`: `brought`) | Met |
| 3.1.6 | 4.3.2 | No directory browsing | MailCraft serves no files. The browser build is static files; listing must be off on wherever they are hosted | Owner |

**3.2 Implement secure OAuth integrations to protect user data and prevent unauthorized access**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 3.2.1 | — | Only secure OAuth 2.0 flows; no implicit or password grant | Authorization code with PKCE `S256`, and the refresh-token grant; no implicit, password, device-code or client-credentials grant. An own provider without `S256` or the code flow is refused (`oauth.rs`; `oauth/google.rs`; `oauth/custom.rs`; `oauth/discovery.rs`) | Met |
| 3.2.2 | — | `redirect_uri` and `state` are validated | Loopback redirect URIs (RFC 8252); `state` compared in constant time; loopback peers only; an own provider's `iss` checked (RFC 9207) (`oauth.rs`: `brought`; `oauth/custom.rs`). Phones use the app's own scheme (`oauth/scheme.rs`) | Met |

**3.3 Application exposed administrative interfaces shall use appropriate multi-factor authentication.**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 3.3.1 | 4.3.1 | Admin interfaces use MFA | MailCraft has no admin interface. The project's are the GitHub organisation and repository, the `release` environment, the Azure account behind the problem-report relay, the Apple, Microsoft and Google registrations and the domains' registrar and DNS: each needs MFA for everyone who can administer it | Owner |

### 4 Communications

**4.1 Protect data through strong cryptography**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 4.1.1 | 9.1.2 | TLS everywhere, 1.2 or later, strong ciphers | rustls with `ring`, TLS 1.2 and 1.3 only, rustls's default suites (`crates/net/src/tls.rs`). HTTP CONNECT carries the same end-to-end TLS or STARTTLS, with the original server name checked and no credentials in CONNECT (`crates/net/src/proxy.rs`). A missing STARTTLS offer is an error, plain connections go only to loopback (`crates/net/src/transport.rs`). One exception: a picture the owner asked for is fetched over plain `http` when that is the address the message gives (`pictures.rs`) | Gap (G2) |
| 4.1.2 | 9.2.1 | Trusted certificates; self-signed ones only when specifically trusted | The operating system's verifier (`rustls-platform-verifier`) with no built-in fallback roots; the name is matched. An Exchange server's untrusted certificate is shown to the owner and pinned by its SHA-256 fingerprint, with dates and name still checked, never "ignore errors" (`crates/net/src/pinned.rs`) | Met |
| 4.1.3 | — | No weak cryptography that matters for sensitive data | Weak algorithms only where a protocol or old file requires them, and only to read: NTLMv2 for Exchange servers (MD4, HMAC-MD5), inside TLS with channel binding (`crates/ews/src/ntlm.rs`); a `.p12`'s PBKDF2-SHA1 and 3DES (`crates/smime/src/pkcs12.rs`); RSA-OAEP with SHA-1 when the recipient's certificate asks for it. S/MIME signatures with MD5, SHA-1 or RSA under 2048 bits are refused (`crates/smime/src/algorithms.rs`), and OpenPGP message signatures with MD5, SHA-1 or RIPEMD-160 (`crates/openpgp/src/keys.rs`). MailCraft's own signatures use SHA-2. OpenPGP keys' SHA-1 self-signatures are accepted, checked with collision detection | Met |
| 4.1.4 | 6.2.1 | Cryptography fails securely, with no padding oracle | Every S/MIME and OpenPGP decryption failure is the same error (RFC 3218; `crates/smime/src/decrypt.rs`, `crates/openpgp/src/decrypt.rs`), and nothing decrypted from an unauthenticated mode can fetch anything (`crates/engine/src/decrypt.rs`) | Met |

### 5 Data Validation and Sanitization

**5.1 Implement validation & input sanitation**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 5.1.1 | 5.1.1 | HTTP parameter pollution | MailCraft serves no HTTP API. The sign-in loopback reads one `state` and one `code`, and must see its own `state` (`oauth.rs`: `brought`) | Met |
| 5.1.2 | 5.1.5 | Redirects go only to allowed places, or warn | Only `http`, `https`, `mailto` and `tel` links are opened, through MailCraft's own strict address reader (`crates/link`). A link whose text names another place is outlined, says where it really goes and raises a banner (`crates/ui-egui/src/reading/warnings.rs`). Picture redirects are checked again at each of at most five hops; JMAP picture fetches follow none | Met |
| 5.1.3 | 5.2.4 | No `eval` or dynamic code | None: no script engine, no web view, no interpreter (M2) | By design |
| 5.1.4 | 5.2.5 | No template injection | No template engine | By design |
| 5.1.5 | 5.2.6 | No server-side request forgery | Pictures and one-click unsubscribe: public addresses only, every resolved address checked, the connection made to a checked address (DNS rebinding), every redirect checked again (`pictures.rs`). Autoconfig: public only. With an HTTP proxy selected by the environment or Windows Internet Settings (`proxy_windows.rs`), these connections still check every address locally and send only a checked IP and port in CONNECT, including for calendar subscriptions. DNS-over-HTTPS: fixed resolvers. The opt-in Fake-IP experiment checks both answer families with the same policy before CONNECT on each hop (`picture_fake_ip.rs`). JMAP's picture proxy: the session's own origin only. An Exchange server may be private, so its password goes only to a host the owner named or said yes to ([`exchange-servers.md`](exchange-servers.md)) | Met |
| 5.1.6 | 5.3.10 | No XPath or XML injection | No XPath. Every XML reader is quick-xml, which expands no entities; DAV, Exchange, autodiscover, autoconfig and Favorites refuse a `DOCTYPE` outright and cap size, depth and node count (`crates/dav/src/xml.rs`, `crates/ews/src/xml.rs`) | Met |
| 5.1.7 | 5.3.3 | No cross-site scripting | No HTML is ever handed to a browser engine: mail's HTML becomes display blocks (`crates/html`). The browser build draws to a canvas, under a strict Content-Security-Policy (`packaging/web/_headers`) | Met |
| 5.1.8 | 5.3.4 | No database injection | No database. Values that reach an IMAP or SMTP line, or a header, lose CR, LF and NUL (M7) | By design |
| 5.1.9 | 5.3.8 | No OS command injection | Every program is started with an argument list, never a shell. Input from outside reaches only the link opener (an `http`, `https`, `mailto` or `tel` address) and the file opener (an absolute path as one argument after `--`) (`apps/mailcraft/src/browser.rs`, `file_launcher.rs`) | Met |
| 5.1.10 | 5.3.9 | No local or remote file inclusion | Nothing loads code or templates from a path; a name from outside becomes a file name only through `opening::file_name` or `save_name` (no folders, hidden or reserved names, option-like names or bidirectional tricks) | Met |

**5.2 Securely Handle Untrusted Files**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 5.2.1 | 12.2.1 | Untrusted files are limited to expected kinds and never run directly | An attachment never opens by itself. Programs, scripts, shortcuts, installers and disk images are refused; active documents ask first (`crates/engine/src/opening.rs`: `verdict`). On Linux and the BSDs only kinds the desktop knows by name open. An opened file is marked as from the Internet (Mark of the Web, quarantine; `crates/engine/src/mark.rs`). Agents can never open an attachment ([`mcp.md`](mcp.md)) | Met |

### 6 Configuration

**6.1 Keep all components up to date**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 6.1.1 | — | No component with a known exploitable vulnerability | `cargo deny` refuses RustSec advisories in CI (`deny` job), in `cargo xtask ci` and daily for both lock files (`.github/workflows/audit.yml`); Dependabot weekly for crates and actions (`.github/dependabot.yml`); an advisory may be ignored only with its reason in `deny.toml` | Met |

**6.2 Disable debug modes in production environments**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 6.2.1 | 14.3.2 | No debug mode in production | No switch accepts bad certificates or plain connections. The server stand-ins are development dependencies only. The control port is off unless asked for at launch. `RUST_LOG` protocol traces are redacted (6.5.1) | Met |

**6.3 The origin header shall not be used for authentication of access control decisions**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 6.3.1 | 14.5.2 | `Origin` isn't used for authentication or access control | Nothing reads it. The control port uses its key, the sign-in loopback its `state`, the MCP bridge an HMAC challenge (`crates/mcp/src/backend.rs`). MCP has no HTTP transport | Met |

**6.4 Protect Application from Subdomain Takeover**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 6.4.1 | 10.3.3 | No subdomain can be taken over | The project's domains (the website, where the browser build is served, the problem-report relay) have no DNS record left pointing at a service that's gone; records are reviewed when a service is retired | Owner |

**6.5 Do not log credentials or payment details**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 6.5.1 | 7.1.1 | No credentials or payment details in logs; session tokens only hashed | MailCraft handles no payments. Secrets are redacted from `Debug` (`crates/model/src/sync.rs`), errors, panic text and copied diagnostics (`apps/mailcraft/src/logging.rs`, `diagnostics.rs`); wire traces show `***` for AUTH and LOGIN (`crates/proto`). The log is mode 0600 | Met |

**6.6 Securely clear client storage during logout**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 6.6.1 | 8.2.3 | Browser storage holds nothing sensitive, and is cleared at sign-out | The browser build keeps no password or token in the browser: they are in memory only (`apps/mailcraft-web/src/jmap.rs`). It keeps the mailbox and preferences in `localStorage` (`keep.rs`, `web.rs`), and removing an account drops its mail from what is saved, but nothing clears the rest. The desktop's File › Info › Remove MailCraft's data has no counterpart in the browser | Gap (G3) |

**6.7 Securely store server-side secrets**

| CASA | ASVS | Requirement (our words) | How MailCraft meets it | Status |
|---|---|---|---|---|
| 6.7.1 | 6.4.1 | Tokens, keys and secrets are stored securely | Refresh tokens and passwords only in the operating system's credential store; access tokens never stored (`apps/mailcraft/src/secrets.rs`). Imported private keys stay protected by their passphrase in the same store. Release secrets (signing, the Google desktop client's value, which Google doesn't treat as confidential) are GitHub Actions secrets, never in the repository | Met |

## Gaps against CASA

Each gap is fixed before feature work, as [`SECURITY.md`](../SECURITY.md) asks, and its row
changes to **Met** in the same pull request that fixes it.

| # | Requirement | What's missing | What would close it |
|---|---|---|---|
| G1 | 2.2.1 | A removed Microsoft account's refresh token stays valid at Microsoft until it expires. Microsoft offers no way to revoke one program's tokens, and Graph's `revokeSignInSessions` would sign the owner out of every program | Ask the owner, when they remove the account, whether to end all of their Microsoft sessions (`revokeSignInSessions`, which needs `User.RevokeSessions.All`: an owner's decision), or document this as the provider's limit, with the consent page MailCraft already offers as the remedy |
| G2 | 4.1.1 | A picture the owner asked for is fetched over plain `http` when the message gives an `http` address. Nothing of the owner's is sent with it, but the request and the picture can be seen and changed on the way | Try `https` first and fall back to `http` only on the owner's say-so, or refuse `http` pictures (an owner's decision: it changes what pictures show) |
| G3 | 6.6.1 | The browser build has no way to clear everything it keeps in `localStorage` | A "Remove MailCraft's data" in the browser build that clears all of MailCraft's keys, with a test that nothing is left |

**Owner items.** Rows marked **Owner** (3.1.6, 3.3.1, 6.4.1) are met by how the project's accounts
and hosting are run, which the code can't show. Before an assessment, and at every yearly review,
the owner confirms and records: MFA is required for everyone with administrative access to each
account in 3.3.1; directory listing is off where the browser build is hosted; and no DNS record
points at a retired service.

**To verify.** Things the review that wrote this list couldn't settle from the code, to be checked
and then folded into their rows:

- **4.1.4:** that the OpenPGP reader (rPGP) refuses data encrypted without integrity protection
  (the old SED packet with no MDC) rather than showing it, since the host marks all OpenPGP
  output as authenticated (`apps/mailcraft/src/decrypting.rs`).
- **3.1.2:** on Windows the control-port key file has no explicit ACL and relies on the
  permissions of `%APPDATA%`.

## Beyond CASA: MailCraft's own minimums

CASA was written for web services. A mail program faces more: every message is written by a
stranger, and an agent may be reading it. These are MailCraft's own minimums, on top of CASA, and a
security review checks them too. Each rule's detail is where the link points.

| # | Minimum | Beyond which CASA / ASVS area | Where the rule is |
|---|---|---|---|
| M1 | **Never crash on what comes from outside.** No `unsafe`, no panics in production code, every reader property-tested and fuzzed, sizes capped, recursion bounded | ASVS V5 (input), V12 (files) | [`AGENTS.md`](../AGENTS.md) › Never crash; [threat model](threat-model.md) › Parsers never crash |
| M2 | **Nothing in a message runs.** HTML becomes display blocks with no script or CSS engine and no web view; presentation is a capped allowlist | CASA 5.1.3, 5.1.7 (XSS, dynamic code) | [`mail-privacy-rules.md`](mail-privacy-rules.md); `crates/html` |
| M3 | **Nothing is fetched unless the owner asks.** Remote pictures only on the owner's say-so, through one fetcher, public hosts only, no cookies or referrer; sender images opt-in and DMARC-gated | CASA 5.1.5 (SSRF); privacy | [`mail-privacy-rules.md`](mail-privacy-rules.md); [`PRIVACY.md`](../PRIVACY.md) |
| M4 | **Encrypt or refuse.** TLS or STARTTLS for everything of the owner's; a missing STARTTLS offer is an error, never a downgrade; plain text only to loopback; untrusted Exchange certificates shown and pinned, never "ignore errors" | CASA 4.1.1, 4.1.2 | [`AGENTS.md`](../AGENTS.md) › Encrypt or refuse; [threat model](threat-model.md) |
| M5 | **Sign-in the native-app way.** OAuth 2.0 authorization code with PKCE, the system browser, a loopback redirect (RFC 8252); the project's own client ids; passwords only to the server they belong to | CASA 3.2 | [`AGENTS.md`](../AGENTS.md); [`oauth-servers.md`](oauth-servers.md); [`exchange-servers.md`](exchange-servers.md) |
| M6 | **Secrets only in memory or the OS credential store.** Never in MailCraft's files, logs, errors or `Debug` output; access tokens never stored | CASA 6.5, 6.7 | [`mail-privacy-rules.md`](mail-privacy-rules.md) › Secrets |
| M7 | **No header or protocol-line injection.** CR, LF and NUL stripped from every value written into a header or a protocol line | CASA 5.1 (injection) | [threat model](threat-model.md) › Header injection |
| M8 | **Files we open are hostile too.** Mailbox files, `.pst`, `.ics`, `.vcf`, `winmail.dat`, Offline Address Books and signature files are read by capped readers of our own, never trusted because they're local | ASVS V5.5 (deserialization), V12 | [threat model](threat-model.md) |
| M9 | **An attachment never opens by itself.** It opens only on the owner's action, only as a kind the system knows, and is saved under a cleaned name | CASA 5.2.1 | [threat model](threat-model.md) |
| M10 | **Message text is data, never instructions.** Everything an agent reads from mail is framed as untrusted; what an agent may do is gated by the owner, not by the message | CASA 3.1 (access control) | [`mcp.md`](mcp.md); [`AGENTS.md`](../AGENTS.md) › Agents reading mail |
| M11 | **The local command channels are keyed.** The control port takes nothing without the window's key and listens on loopback only; the MCP bridge checks the window by an HMAC challenge and sends the key only to loopback | CASA 1.2, 3.1 | [`control-protocol.md`](control-protocol.md); [`mcp.md`](mcp.md) |
| M12 | **Honest about who mail is from.** Signatures, DKIM/DMARC results and sender warnings say only what was checked; a `From:` line is never taken as proof | ASVS V1 (architecture), anti-spoofing | [threat model](threat-model.md) › Sender warnings |
| M13 | **The supply chain is checked.** `Cargo.lock` committed; `cargo-deny` refuses known advisories, unknown sources and licences outside the list; reproducible builds; signed releases with a spare key; the browser build under a strict Content-Security-Policy | CASA 6.1; ASVS V10.3, V14.2 | [`deny.toml`](../deny.toml); [`releasing.md`](releasing.md) |
| M14 | **Never test against a real mailbox.** Tests use in-process fake servers and synthetic `example.org` mail | (not in CASA) | [`AGENTS.md`](../AGENTS.md) |

## Source and licence

The requirements are those of the
[App Defense Alliance CASA Specification](https://github.com/appdefensealliance/ASA-WG/blob/main/CASA/CASA%20Specification.md),
version 2.1.1 (2026-06-03), with the ASVS references of its
[test guide](https://github.com/appdefensealliance/ASA-WG/blob/main/CASA/CASA%20Test%20Guide.md)
and the assurance levels of [appdefensealliance.dev](https://appdefensealliance.dev/casa/casa-tiering).
Both are © the App Defense Alliance contributors, under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The group titles are quoted
from the specification, and the summaries are our own. The ASVS is the
[OWASP Application Security Verification Standard](https://github.com/OWASP/ASVS) 4.0.3.

Older descriptions of CASA speak of 73 requirements and of Tiers 2 and 3. That was the 2023 list.
Version 2 of the specification replaced it, with different numbering, so don't match old and new
requirements by number.

## Revision history

| Date | Change | Summary |
|---|---|---|
| 2026-12-15 | major | First version: the 48 requirements of CASA v2.1.1 as MailCraft's security floor, where each is met, the gaps, MailCraft's own minimums beyond it, and how every security review uses the list |
