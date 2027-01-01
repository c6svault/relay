# Contributing

Thanks for helping improve c6s. Small, focused pull requests with tests and a clear
security impact are easiest to review.

## Before opening a change

- Use a public issue for non-sensitive proposals. Follow SECURITY.md for vulnerabilities.
- Do not include real credentials, vault exports, account identifiers, screenshots
  containing private data, signing assets, or production configuration.
- Preserve protocol compatibility. Security-sensitive formats and state transitions
  require an accepted specification change in the c6s contract repository before
  implementation.
- Keep Cerberus names and brand assets within the permissions described by NOTICE and,
  where present, ASSET_LICENSE.md.

## Development

Run the repository commands documented in README.md. Add deterministic synthetic
fixtures and regression tests for behavior changes. Generated projects and release
artifacts must remain untracked.

## Commits and pull requests

Use imperative commit subjects in the form type: summary. Sign off every commit with
git commit -s to certify the Developer Certificate of Origin 1.1:
https://developercertificate.org/

The relay is licensed under AGPL-3.0-only, and its copyright holder also uses it in the
separately licensed c6s service. Code from outside contributors therefore needs a
contributor agreement before it can be merged. That agreement does not exist yet, so
please open an issue first instead of preparing a large change. Pull requests must explain user impact,
security/privacy impact, tests, and any migration or release consequence.

