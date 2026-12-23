# Dependency updates and audits

[Dependabot](dependabot.yml) checks the four SDKs, their examples, the Rust
WASM tools and GitHub Actions weekly. It groups minor and patch updates by
ecosystem, with a seven-day cooldown and up to five open version-update PRs
per ecosystem. Review major upgrades manually. The cooldown applies only
to version updates.

[Security Audit](workflows/security-audit.yml) runs on pull requests targeting
`main`, pushes to `main`, Mondays at 09:00 UTC and manual dispatch.

| SDK | Audit | Coverage |
| --- | --- | --- |
| TypeScript | `pnpm audit` | SDK and example lockfiles, including development dependencies |
| Python | `pip-audit` | Hashed uv exports for all groups, excluding local project entries |
| Rust | `cargo deny check advisories` | SDK, examples and both WASM tools with locked dependencies and all features |
| Go | `govulncheck ./...` | SDK and example modules |

**Audit findings and scanner errors are report-only.** Check the job summary
for each outcome and the step logs for details. Setup and export failures
still fail the job.
