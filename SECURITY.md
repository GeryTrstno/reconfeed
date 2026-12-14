# Security policy

ReconFeed is a personal, single-user project, but security reports are welcome.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** (Security tab → *Report a vulnerability*) rather than a public issue. Include the affected file or endpoint, steps to reproduce, and the impact you expect. I aim to reply within 7 days.

The live instance sits behind Cloudflare Access and is not a target for testing; please test against a local deployment (`README.md` → *Run locally*).

## Scope

In scope: the code in this repository (fetchers, Worker API, PWA, GitHub workflows).
Out of scope: Cloudflare and GitHub platform issues, third-party feed content, and denial of service.

## Past assessments

See [docs/security-assessment.md](docs/security-assessment.md).
