# Security policy

Sicherheitslücken bitte vertraulich melden, nicht in einem öffentlichen Issue
oder Pull Request. Deutsch und Englisch sind beide in Ordnung.

## Reporting a vulnerability

Please report security problems privately, not in a public issue or pull request:

**[Report a vulnerability](https://github.com/unikinCK/mcp-sharepoint/security/advisories/new)** (GitHub account required)

Helpful details:

- the affected version or commit
- what an attacker can achieve and what they need for it (a crafted file, a user account, access to the network, ...)
- steps to reproduce it, if possible with a test tenant or the mocks in `tests/`

Please do not include real documents, access tokens, certificates or tenant IDs.

## Supported versions

Fixes are made on `main`. Older versions do not receive separate updates.

## Scope

Examples of what we want to know about:

- access to files, sites or lists beyond the permissions of the signed-in user
- access to the tokens or cached data of another user
- ways around the token validation, the sensitivity label blocklist or the app-only restrictions
- files that crash or block the server, or run code

The known remaining risks are listed in [docs/sicherheitsbewertung.md](docs/sicherheitsbewertung.md) (German). Instructions hidden in documents (prompt injection) can be contained but not ruled out; ways to get around the existing protections are in scope.
