# Security

Report a vulnerability in private through GitHub: Security, then "Report a vulnerability". Please do not open a public issue, and never include a real secret.

[THREAT_MODEL.md](THREAT_MODEL.md) lists known limits. A way around something it says is protected is a vulnerability.

## Supported versions

There is no release yet. Fixes go to the `main` branch.

## Check a download

This works from the first release on.

```sh
gh attestation verify onceenv_0.1.0_darwin_arm64.tar.gz --repo Abhishek-Punhani/onceenv
```

Or build the same bytes yourself from the tag with the Go version in `go.mod`, and compare with `SHA256SUMS`:

```sh
go run ./tools/release -version 0.1.0
```
