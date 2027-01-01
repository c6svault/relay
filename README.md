# c6s request relay

Part of [c6s](https://c6svault.com), a password manager that lets agents use a secret
without seeing it. When the [c6s CLI](https://github.com/c6svault/cli) needs a secret, it
asks a trusted device. This relay carries that request and the answer:

- It stores the request, which it can't read, and checks the device's signature on the
  decision.
- It gives the sealed result to the CLI that asked, once. Only that CLI can open it.
- For one-time codes, it releases only the sealed code of the current time slot, until
  the approved session ends.

The relay never receives a command, an item value, a TOTP seed or a key that opens one.

## Packages

| Path | Contents |
| --- | --- |
| `.` | Requests, signed decisions, sealed results and the HTTP routes |
| `store` | MySQL storage and the exact database privileges |
| `cmd/c6s-relay` | The relay as its own process |

## Run

The relay uses the database of the hosted c6s service, whose schema isn't part of this
repository.

1. Create a database account and give it only what this prints:
   `c6s-relay mysql-grants DATABASE "'account'@'host'"`
2. Set the environment and start `c6s-relay`:

| Variable | Value |
| --- | --- |
| `C6S_RELAY_LISTEN_ADDR` | Address to listen on |
| `C6S_RELAY_DATABASE_URL_FILE` | File that holds `mysql://user:password@host:3306/database?ca_file=/path/ca.pem` |
| `C6S_HYBRID_DEVICE_KEYS_ENABLED` | `true` also requires the ML-DSA-65 signature of a device that has such a key. Never turn it off again once a device has enrolled |

It serves `/v1/action-requests` and everything below it, `/healthz` and `/readyz`, over
plain HTTP. Put a TLS proxy in front. The database connection needs TLS 1.3 unless it is
a loopback address.

The account can see an item's id, revision and deleted flag, but not its ciphertext, and
no wrapped keys. The relay refuses to start with an account that can read them.

## Develop

`make check` runs formatting, vet, tests, the build and the license check. Tests against
a real database are in the private `c6s-server` repository, which owns the schema.

## License

AGPL-3.0-only. See [LICENSE](LICENSE), [NOTICE](NOTICE) and
[CONTRIBUTING.md](CONTRIBUTING.md).
