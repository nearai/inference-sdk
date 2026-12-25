# Releasing

The **Publish packages** workflow releases all four SDKs from one commit
under a shared version, including patch releases.

| SDK | Registry package | Version source |
| --- | --- | --- |
| JavaScript | npm: `@nearai/inference-sdk` | `js/package.json` |
| Python | PyPI: `nearai-inference-sdk` | `py/pyproject.toml` |
| Rust | crates.io: `nearai-inference-sdk` | `rs/Cargo.toml` |
| Go | Go proxy: `github.com/nearai/inference-sdk/go` | Workflow input |

Enter SemVer without `v`. For prereleases, use `-alpha.N`, `-beta.N` or
`-rc.N`. Python maps these suffixes to `aN`, `bN` and `rcN`. For example,
`0.2.0-rc.1` becomes `0.2.0rc1` on PyPI.

The workflow validates the manifest versions without editing them. It creates
one GitHub Release at `v<version>` and a separate Go module tag at
`go/v<version>`. Go major versions 2 and above require a new module path.

## Prepare a release

1. Update the JavaScript, Python and Rust manifests and lockfiles in a PR.
2. Run the checks below for all four SDKs and inspect the packages.
3. Merge the version changes into `main`.

Start each command block in the repository root. Use the Node.js and pnpm
versions in [js/package.json](js/package.json), Python with uv, Go and Rust.

### JavaScript

```sh
cd js
pnpm install --frozen-lockfile
pnpm check
node pack.mjs
```

Install the tarball in a fresh project. Check the root, `/node` and `/browser`
imports, provider subpaths, types, license and links in the packaged guides.

### Python

```sh
cd py
make check
uv build --no-sources
uvx twine check dist/*
```

Install the wheel in a temporary project and check its public imports and
`py.typed`. Only the newly built version should be uploaded.

### Rust

```sh
cd rs
make check
cargo publish --dry-run --locked --registry crates-io
```

The dry run compiles the packaged crate. Use `--allow-dirty` during preparation
and repeat the check from a clean checkout before publishing.

### Go

```sh
make -C go check
CGO_ENABLED=0 go -C go test ./...
```

## Run the workflow

Open **Actions → Publish packages → Run workflow**, select `main` and enter
the shared version. You can also start a release from the CLI.

```sh
gh workflow run release.yml --repo nearai/inference-sdk --ref main \
  -f version=0.2.0-rc.1
```

1. The workflow validates the branch and versions, then runs CI and live E2E
   tests against staging and production for all four SDKs.
2. Once checks pass, it creates the shared tag and a draft GitHub Release.
   Existing tags must point to the same commit.
3. Package jobs publish in parallel through the `release` environment.
   Creating the Go module tag publishes the module. The Go job then checks
   the proxy's source commit and runs the embedded verifier in a fresh
   consumer with CGO disabled.
4. The GitHub Release becomes public when all four jobs succeed and both
   tags still point to the original commit. Check the run summary for
   individual results.

GitHub marks prereleases. npm uses `next` for prereleases and `latest` for
stable versions. The npm job stops if it cannot check the channel or if
publication would move a tag backward.

## Registry setup

Configure the `NEARAI_STG_API_KEY` and `NEARAI_PRD_API_KEY` repository secrets
for the live release checks. See [Live E2E tests](e2e/README.md).

Create a GitHub Actions environment named `release`, restrict deployments to
the default branch, and optionally add required reviewers. Add tag rulesets for
`v*` and `go/v*` that allow the workflow to create tags and block later updates
or deletions.

Use these trusted publishing settings for npm, PyPI and crates.io.

| Setting | Value |
| --- | --- |
| GitHub organization | `nearai` |
| Repository | `inference-sdk` |
| Workflow file | `release.yml` |
| Environment | `release` |

Configure [npm](https://docs.npmjs.com/trusted-publishers/) for direct
`npm publish` of `@nearai/inference-sdk` and configure
[PyPI](https://docs.pypi.org/trusted-publishers/adding-a-publisher/) and
[crates.io](https://crates.io/docs/trusted-publishing/) for
`nearai-inference-sdk`. The workflow uses short-lived OIDC credentials.

## Retry a failed release

Check what each registry accepted before retrying. Published packages
remain available even if the GitHub Release is still a draft. Keep the
existing tags and draft.

- **No upload, or only finalization failed.** Choose **Re-run failed jobs**
  in the original run. This preserves the source commit and inputs and
  avoids repeating successful uploads.
- **The registry accepted a failed job's upload, or PyPI received only some
  files.** Compare the registry artifacts with the original build and complete
  recovery manually. The workflow cannot skip or repair existing uploads.
- **Go proxy verification failed after tagging.** Leave the module tag in
  place. Rerun the failed job to retry verification against the same commit.

If a fix changes package contents, prepare a new shared version. Never move
a published tag.
