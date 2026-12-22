## Summary

<!-- What changed and why? Link the issue or discussion when one exists. -->

Related issue:

## What changed

<!-- List the main code, test, and documentation changes. -->

## Security impact

<!-- Describe any effect on mediation, scanning, policy, approvals, evidence, defaults, compatibility, or documented limits. Write "No security impact" when that is true. -->

- [ ] This change affects network mediation, dialing, or a new egress path.
- [ ] This change affects detection, policy, enforcement, approvals, containment, or kill switch.
- [ ] This change affects MCP/A2A, evidence, signatures, admin API, process isolation, or configuration defaults.
- [ ] This change affects deployment, CI, dependencies, or release assets.
- [ ] This change only updates documentation, tests, or comments.

If any security-sensitive box is checked, explain the threat and trust-boundary impact above.

## Tests run

<!-- Check what you ran and add the command or result. State what you could not run. -->

- [ ] `make tidy-check`
- [ ] `make source-header-check`
- [ ] `make fmt-check`
- [ ] `make vet`
- [ ] `go test -count=1 ./...`
- [ ] `go test -race -count=1 ./...`
- [ ] `make staticcheck`
- [ ] Relevant focused tests
- [ ] `make security-assurance` (for security-sensitive changes)
- [ ] Relevant fuzz smoke target (for parser, verifier, or decoder changes)
- [ ] Documentation or demonstration check

Notes:

## Contributor checklist

- [ ] I read `CONTRIBUTING.md` and followed the contribution standards.
- [ ] I added or updated tests for behavior changes.
- [ ] I added a regression test for a bug or security fix when practical.
- [ ] I updated documentation, examples, and `CHANGELOG.md` where needed.
- [ ] New or changed `.go` and `.sh` files have a copyright statement and `SPDX-License-Identifier: Apache-2.0`.
- [ ] I did not add Elastic License 2.0 or other non-Apache code, and I kept `LICENSE` and `NOTICE` intact.
- [ ] I did not include secrets, private keys, real evidence, production data, built binaries, or coverage output.
- [ ] I did not weaken tests or hide known limitations.
- [ ] I did not describe internal testing as an independent audit or certification.
- [ ] For a security-sensitive change, I followed `SECURITY.md` for coordinated disclosure.
