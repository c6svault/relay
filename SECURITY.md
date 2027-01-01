# Security policy

## Supported versions

Security fixes are applied to the current default branch.

## Report a vulnerability privately

Do not open a public issue for a suspected vulnerability or include credentials,
vault material, personal data, exploit details, or production identifiers in an
issue or discussion.

Use GitHub's Report a vulnerability form in this repository's Security tab:

- https://github.com/c6svault/relay/security/advisories/new

Include the affected version, platform, prerequisites, impact, and the smallest safe
reproduction. Use synthetic data. Maintainers will acknowledge the report, establish
a private coordination channel when needed, and publish a remediation timeline only
after triage. No bounty or response-time guarantee is implied.

## Security boundary

This source is public and is not a secret or authorization boundary. Never embed a
shared OAuth client secret, service credential, signing key, notification-provider
key, recovery material, or production vault value. Authentication, resource-level
authorization, revision checks, signatures, expiry, replay protection, and rate
limits are enforced by the hosted service.

