# AGENTS.md

## Product contract

- The formats are shared with the c6s apps, CLI and server. Do not invent cryptographic
  formats or approval rules here.
- The relay never receives a command, item value, TOTP seed or a key that opens one.
  A change that needs one of these belongs elsewhere.
- `store.Grants` is everything the database account may do. Widen it only with a
  reason in the pull request.

## Consumers

- The private `c6s-server` carries an exact copy of one commit of this repository. Merge
  here first, then update the copy there.
- The database schema and the tests against a real MySQL are in `c6s-server`. Run its
  `make test-mysql` with the new copy for changes to `store`.

## Go and security

- Use Go 1.27 or newer and prefer the standard library.
- Treat headers, bodies, identities, ciphertext metadata and IP addresses as sensitive
  for logging.
- Run `make check` before committing.

## Git

- Commit messages must use `{type}: {message}` with a lowercase type and an imperative
  summary.
- This repository is public. Never add private hosts, account identifiers, tickets, logs or
  production configuration to files, commits or pull requests.
