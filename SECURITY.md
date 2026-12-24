# Security Policy

Watchman is an independent open-source project maintained on a best-effort
basis. We welcome reports about security vulnerabilities in Watchman. We also
welcome reports about gaps in this policy.

This policy does not promise a service-level agreement (SLA), a fixed response
time, a fixed fix time, or a bug bounty. It is not a legal contract or a formal
safe-harbor agreement.

For contribution rules, including security-sensitive code changes, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Reporting a vulnerability

Use GitHub private vulnerability reporting for this repository:

<https://github.com/Sourojitbanerjee/WatchmanAI/security/advisories/new>

On the repository **Security** tab, select **Report a vulnerability**.

**Project owner action required:** At the time this file was prepared, the
repository page did not show a working private reporting button. The project
owner must enable **Private vulnerability reporting** in GitHub repository
settings (**Settings → Code security and analysis → Private vulnerability
reporting**). The repository does not publish a dedicated security email
address. Do not add an unverified email address. If the project owner creates a
different private contact, add it here only after verifying that it works.

If the **Report a vulnerability** button is not available:

1. Do not open a public issue with exploit details, sensitive data, or
   reproduction steps.
2. Open a short public issue that asks the maintainer for a private reporting
   channel. Do not include technical details in that issue.
3. Wait for a private channel before you share details.

Do not use public issues, pull requests, discussions, or social media for the
first report of a vulnerability.

## What a report should include

Give enough detail for the maintainer to reproduce and understand the issue.
Remove real credentials, private keys, and production data first.

- Affected component, package, command, or feature.
- Watchman version, commit, or artifact. Include `watchman version` output when
  possible.
- Deployment context: operating system, container or Kubernetes setup, proxy
  or MCP transport, and relevant configuration. Redact secrets and hostnames.
- Preconditions and attacker model. State what an attacker must control or
  know.
- Clear reproduction steps or a minimal proof of concept.
- Expected behavior and observed behavior.
- Security impact, including what an attacker can read, change, block, or
  bypass.
- Relevant logs, block headers, receipt IDs, or evidence verification output.
  Remove secrets, tokens, private keys, and sensitive production data.
- For a release or supply-chain issue: artifact name, SHA-256 hash, failing
  verification command, and observed signature or attestation details.
- Your preferred credit name and whether you plan to disclose publicly. Do not
  include a disclosure date unless you want to propose one.

Use synthetic secrets and local test systems. Do not attach signing private
keys, real evidence files, or live credentials.

## Out of scope and good-faith research

Please:

- Test only systems you own or have clear permission to test.
- Use the local demonstration, fixtures, and temporary directories where
  possible.
- Avoid actions that damage systems, delete data, or disrupt other users.
- Do not access, store, or share real third-party data.
- Do not use social engineering, spam, or physical attacks.

The following are generally out of scope for this policy:

- Model safety, model alignment, jailbreak prompts that do not bypass a Watchman
  control, and factual accuracy of model output.
- Vulnerabilities in third-party tools, MCP servers, operating systems, or cloud
  services that are not caused by Watchman. Report those to the responsible
  vendor.
- Missing hardening with no security impact, unless it weakens a documented
  security control.
- Behavior that is already listed as a known limitation in
  [docs/known-limitations.md](docs/known-limitations.md), unless you find a new
  impact, a bypass of a stated mitigation, or a missing deployment guardrail.

The project will assess reports in good faith. We ask researchers to act in
good faith too.

## Acknowledgement process

The maintainer will acknowledge a report when available. There is no guaranteed
response time. Availability depends on the maintainer's schedule and the
complexity of the report.

When the maintainer opens or receives the private report, the expected flow is:

1. Confirm that the report was received.
2. Ask for missing details if the report cannot be reproduced.
3. Keep discussion in the private advisory thread.
4. Share a status update when triage has a result or when the plan changes.

If you receive no acknowledgement, add a polite follow-up in the same private
thread. Do not move the report to a public issue.

## Initial triage process

The maintainer triages reports on a best-effort basis. Triage includes:

1. **Scope check:** Decide whether the issue is in Watchman, a documented
   limitation, or a third-party component.
2. **Reproduction:** Try to reproduce the issue with the reported version or
   commit and a safe local setup.
3. **Duplicate check:** Look for an existing private report, advisory, or
   tracked issue.
4. **Affected versions:** Identify which commits, branches, or releases are
   affected.
5. **Provisional severity:** Assign a provisional rating using the method below.
6. **Decision:** Classify the report as valid, needs more information, duplicate,
   not applicable, out of scope, or informational.
7. **Next step:** Tell the reporter the decision and the proposed remediation or
   disclosure path.

Triage may be delayed or may stop if the report lacks enough detail to
reproduce the issue. Triage is not a commitment to ship a fix.

## Severity assessment

The maintainer assesses severity using CVSS when practical, together with the
project's own boundary and impact. CVSS alone does not decide priority.

| Severity | Examples for Watchman |
|---|---|
| **Critical** | A default or simple bypass of a core security boundary with direct secret exfiltration, evidence forgery or undetected tampering, arbitrary code execution, or full admin API takeover. |
| **High** | A realistic bypass of SSRF, DLP, prompt-injection, policy, approval, containment, or kill-switch controls; persistent exposure of credentials; or a release artifact or signing identity compromise. |
| **Medium** | A bypass that needs unusual preconditions or operator configuration; limited data exposure; bounded denial of service; or a weakness that weakens a defense-in-depth control. |
| **Low** | Minor information exposure, a hardening gap, a malformed input that causes limited failure, or an issue with small practical impact. |
| **Informational** | A documented limitation, a report with no demonstrated security impact, or a suggestion. |

Severity is a guide. It does not create a fix deadline. The project may change
the rating as it learns more. The project will explain a decision when it closes
a report as invalid, duplicated, out of scope, or already known.

Reports about documented architectural limits, such as direct child-process
network bypass (R-01) and opaque HTTPS without TLS interception (R-02), are
useful when they show a new bypass or a missing mitigation. They may be handled
as known risk rather than a new vulnerability. Phase 16 adds opt-in,
fail-closed `sandbox.network_mode: deny` for supervised children (macOS Seatbelt
`(deny network*)`, Linux `CLONE_NEWNET`; unsupported platforms fail closed) and
explicit `inspection_scope` / `payload_inspection` labels on CONNECT decisions,
headers, and evidence. The default remains `inherit` with opaque CONNECT, and
R-01/R-02 are not accepted on the project owner's behalf; see
[`docs/phase16-security-remediation-report.md`](docs/phase16-security-remediation-report.md).

## Remediation workflow

The maintainer handles valid reports with this workflow:

1. **Agree on the route.** Confirm the issue and the provisional severity with
   the reporter in the private thread.
2. **Protect the details.** Use a GitHub private security advisory and a
   temporary private fork when available. Do not publish exploit details while
   a fix is being prepared.
3. **Develop the fix.** Make the smallest safe change. Add a regression test
   that fails before the fix when possible.
4. **Validate.** Run the relevant checks: unit tests, race tests, fuzzing,
   security assurance checks, and deployment configuration checks. Use the
   pinned Go toolchain for release-related work.
5. **Review.** Review the change for security, compatibility, and policy impact.
   Update documentation and configuration examples when behavior changes.
6. **Prepare the release.** Add a `Security` entry to
   [CHANGELOG.md](CHANGELOG.md), update version metadata when a release is
   authorized, and build artifacts with the normal release process.
7. **Coordinate disclosure.** Agree on a disclosure date with the reporter.
   Publish the advisory and release the fix. If a fix needs major architectural
   work, discuss an interim mitigation or workaround with the reporter.
8. **Close and credit.** Credit the reporter in the advisory if they want
   credit. Record lessons learned in tests or documentation.

There is no guaranteed remediation time. Some issues need design changes,
external coordination, or a new release. If the project cannot fix an issue in
the near term, the maintainer will say so and will document the residual risk or
workaround in the advisory when appropriate.

## Coordinated disclosure principles

The project follows these principles:

- **Report privately first.** Do not publish exploit details before the project
  has a chance to respond.
- **Keep disclosure coordinated.** The maintainer and reporter should agree on a
  disclosure date. A common starting point is up to 90 days after
  acknowledgement, but this is not a fixed rule. The date should reflect fix
  readiness, user risk, and active exploitation.
- **Protect users first.** If a vulnerability is being exploited or a fix is
  delayed, the maintainer may publish a mitigation or warning earlier.
- **Share only what is needed.** Use private advisories for technical details.
  Remove secrets and personal data.
- **No retaliation.** The project will not ask for payment or take action
  against a researcher for a good-faith report under this policy.
- **Keep it realistic.** This is an independent project with limited capacity.
  We will communicate delays and limits honestly.

If the maintainer does not respond after reasonable follow-up attempts, the
reporter may disclose responsibly after considering user risk. The project
asks reporters to give reasonable notice and to avoid publishing live
exploitable details or third-party data.

## Public advisory process

Public advisories are published through GitHub repository security advisories:

<https://github.com/Sourojitbanerjee/WatchmanAI/security/advisories>

When the project publishes an advisory, it will include, when known:

- A clear description of the issue and its impact.
- Affected versions or commits.
- Fixed versions or commits, and required configuration changes.
- Severity and weakness classification.
- Workarounds or mitigations if a fix is not yet available.
- Credit to the reporter, if requested.
- Links to relevant tests, documentation, or release notes.

The project may request a CVE through GitHub when appropriate. It does not
guarantee a CVE assignment.

After a fix is released:

- Add a `Security` entry to `CHANGELOG.md`.
- Mention the security fix in the release notes.
- Publish the GitHub security advisory.
- Update the advisory if new affected or fixed versions are found.

Details stay private until the advisory is published or the reporter and
maintainer agree on another disclosure path. A public issue may be opened after
disclosure for follow-up that does not contain sensitive details.

## Supported versions and maintenance expectations

Watchman is pre-release at the time of this policy. The repository has no
versioned release tag yet. See [Versioning](docs/versioning.md) and
[Platform support](docs/platform-support.md).

| Version | Status | Security fixes |
|---|---|---|
| `main` branch | Maintained development branch | Fixes land on `main` on a best-effort basis. |
| Tagged releases | None yet | Once releases start, supported versions will be listed here. |
| Older versions and forks | Not supported by default | Backports are not promised unless the project states them in an advisory. |

Maintenance expectations:

- The project is maintained by an independent maintainer on a best-effort basis.
- There is no LTS branch, no fixed release cadence, and no guaranteed backport.
- Security fixes are made on the maintained branch and included in a release
  when release conditions are met.
- Users should run the latest supported version and subscribe to repository
  releases and security advisories.
- The project will document major architectural limitations rather than claim
  coverage it does not have.
- When the first versioned release is created, update this section with the
  supported version table and the maintenance policy in effect.

## Safe reporting checklist

Before you submit a report:

- [ ] I removed real credentials, tokens, private keys, and production data.
- [ ] I included the Watchman version or commit and the affected component.
- [ ] I described the preconditions and the security impact.
- [ ] I included clear reproduction steps or a minimal proof of concept.
- [ ] I am reporting through a private channel, not a public issue.
- [ ] I read the known limitations and checked whether this is a new issue or a
      new bypass.

Thank you for helping keep Watchman users safe.
