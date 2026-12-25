# Contributing

Bug reports, questions and small fixes are welcome. For a larger change, please open an issue first, so that no work is wasted.

**Never put a real secret in an issue, a test or a pull request.** Invented values start with `FAKE` here.

## Set up

You need Go 1.27.5 or newer. Nothing else.

```sh
go build -o onceenv ./cmd/onceenv
go test ./...
```

Use a second vault while you work, so that your own stays as it is:

```sh
export ONCEENV_HOME=/tmp/onceenv-dev ONCEENV_PASSPHRASE=only-for-tests
```

| To test | Run | It needs |
|---|---|---|
| The SDKs | `ONCEENV_TEST_SDKS=1 go test ./sdk` | Node, and Python with `protobuf` |
| The installer from source | `examples/install/source.sh` | git and Python |
| A built release | `go run ./tools/release -version 0.0.0 -out /tmp/dist && examples/install/e2e.sh /tmp/dist` | Python, and Docker for the Linux part |
| The hub with real programs | `examples/remote/e2e.sh` | Node |
| Clusters | `examples/kubernetes/e2e.sh` | Docker, kubectl and kind 0.32 or newer |

After changing a file in `proto/`, run `tools/generate.sh`.

## Before you open a pull request

- `gofmt -l .` prints nothing, and `go vet ./...` and `go test -race ./...` pass.
- A fix comes with a test that fails without it.
- A change to what onceenv protects also changes [THREAT_MODEL.md](THREAT_MODEL.md).
- New dependencies need a good reason: this program holds people's secrets.
- Words people read are plain and short.

Found a weakness? Please do not open an issue. [SECURITY.md](SECURITY.md) says how to report it.
