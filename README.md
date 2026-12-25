<p align="center"><a href="https://abhishek-punhani.github.io/onceenv/"><img src="docs/preview.jpg" alt="onceenv: set a secret once, and every project and cluster has the new value" width="860"></a></p>

<h1 align="center">onceenv</h1>

<p align="center">Set a secret once and use it in every project, with your team, and in every cluster.<br>No more copies of <code>.env</code>. Free and open source, for <b>macOS</b> and <b>Linux</b>.</p>

<p align="center">
<a href="https://github.com/Abhishek-Punhani/onceenv/actions/workflows/ci.yml"><img src="https://github.com/Abhishek-Punhani/onceenv/actions/workflows/ci.yml/badge.svg" alt="Tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
<img src="https://img.shields.io/badge/status-preview-orange" alt="Status: preview">
</p>

<p align="center"><a href="https://abhishek-punhani.github.io/onceenv/">Website</a> · <a href="#install">Install</a> · <a href="#two-minutes">Two minutes</a> · <a href="#sharing">Sharing</a> · <a href="#kubernetes">Kubernetes</a> · <a href="#how-it-works">How it works</a> · <a href="THREAT_MODEL.md">Threat model</a></p>

> **A preview, for test secrets only.** No outside expert has reviewed the design or the code. Read the [threat model](THREAT_MODEL.md) before you trust it with anything real.

<p align="center"><img src="docs/project.jpg" alt="The app: the folders of a project on the left, and the secrets that one folder gets on the right, all as dots" width="760"><br><sub>The app, with invented secrets.</sub></p>

## What it does

- **One vault, many projects.** Values live in one encrypted file. A project lists the names it needs in a small committed file, and can have values of its own.
- **Any language.** `onceenv run -- npm start` puts the values in the process environment, with no `.env` file.
- **Monorepos.** Each folder keeps its own secrets and also gets those of the whole project.
- **Templates.** Build `DATABASE_URL` from its parts. When the password changes, the address follows.
- **Replace a key everywhere.** Every project, team and cluster, with undo, and a clear answer to "can I switch the old one off?"
- **Real sharing.** Roles per key: use, view, edit, manage. Changes are signed. People need no server and no account.
- **Kubernetes.** Change a secret once, and it becomes a normal Kubernetes Secret in every cluster you chose. The hub in the middle cannot read it.
- **A pre-commit hook** that knows your actual values, not only common token patterns.
- **One program**, with a command line and an app.

## Install

The same line works on macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/onceenv/main/install.sh | sh
```

It installs for your user only, adds an icon to your apps and never asks for a password. **There is no release yet, so it builds onceenv from the source.** If you do not have Go 1.27.5 or newer, it downloads Go (about 70 MB), checks it, and removes it afterwards. You can [read the script](install.sh) first.

To update, run the line again. To remove it (your vault stays, and the script says where):

```sh
curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/onceenv/main/install.sh | sh -s -- --uninstall
```

With Go, this works too: `go install github.com/Abhishek-Punhani/onceenv/cmd/onceenv@main`. onceenv is **not** on npm, PyPI or Homebrew yet, so a package with this name there is not ours.

## Two minutes

```sh
cd my-project
onceenv init                      # makes your vault, and onceenv.toml here
onceenv import --delete           # move an existing .env into the vault
onceenv run -- npm run dev
```

In the next project, keys you already have just work:

```sh
onceenv init
onceenv add stripe OPENAI_API_KEY # a starter set, or any name
onceenv run -- python app.py
```

Prefer clicking? `onceenv app` opens all of this in a window, and `onceenv app install` adds an icon for it. It starts with your recent projects. Add one by its folder: onceenv finds the `.env` files in it, also in the folders of a monorepo, and each folder keeps its own secrets. Values are only dots there. You can copy them, but not look at them.

Other useful commands: `onceenv status` shows where each value comes from, `onceenv discover ~/code` finds `.env` files and shows which values repeat, `onceenv hook install` blocks leaks in this repo, and `onceenv backup FILE` writes an encrypted copy. `onceenv help` lists everything.

`onceenv set KEY` asks for the value or reads it from a pipe. It refuses a value on the command line, because that ends up in your shell history and in the process list.

## The project file

`onceenv.toml` holds names, never values. Commit it.

```toml
project = "shop"

[env]
STRIPE_SECRET_KEY = { description = "Use a test key locally" }
PORT = { default = "3000" }
DB_USER = { inject = false }
DB_PASSWORD = { inject = false }
DATABASE_URL = { template = "postgres://${DB_USER}:${DB_PASSWORD|url}@localhost/shop" }

[services.api]                    # a monorepo service gets the keys above plus its own
path = "services/api"
[services.api.env]
REDIS_URL = {}
```

A value comes from the first place that has one: the service override, the project override, the team, your global default, then `default`. Set an override with `onceenv set KEY --project`, or in the UI.

A project gets only the keys it lists, and only after you allow that directory. So cloning a repo that asks for `AWS_SECRET_ACCESS_KEY` gives it nothing until you say yes. `.env.example` is written for you, with names only.

## Replace a key everywhere

```sh
onceenv rotate STRIPE_SECRET_KEY              # shows every place that has it, then asks for the new one
onceenv rotate DB_PASSWORD --generate password --first eu   # makes a new one, and starts with one cluster
onceenv rotate DB_PASSWORD --continue         # or --undo
onceenv rotate DB_PASSWORD --done             # after you switched the old one off
```

It finds the value under other names and inside addresses too. It says "keep the old key on" until every place has confirmed the new one. A place that someone else filled is left out unless you choose it, because its readers would get your new key. onceenv makes passwords and signing keys of your own; a provider's key you make on the provider's page, and you set a new database password in the database yourself.

## Build a value from others

```sh
onceenv set DATABASE_URL --template 'postgres://shop:${DB_PASSWORD|url}@db/shop'
onceenv render app.conf.tmpl | my-app --config -            # the same in any text file. It prints, and writes no file
```

When `DB_PASSWORD` changes, the address follows, also in clusters.

## Sharing

| Role | Gets the value? | Can do |
|---|---|---|
| `use` | **No.** Requests go through a broker that adds the key | Call the hosts, methods and paths you allow, until the grant expires |
| `view` | Yes, and can copy it | Read |
| `edit` | Yes, and can copy it | Change values |
| `manage` | Yes, and can copy it | Add and remove people, set broker rules |

**Can someone use a key and have no way to see it?** Only with `use`. Once a value reaches a computer, the person who controls that computer can read it, whatever encryption carried it there. So `view` never claims to hide anything. With `use`, the key stays on your machine and theirs gets a placeholder.

```sh
# you
onceenv team create
onceenv set STRIPE_SECRET_KEY --team
onceenv contact add sam.txt --name Sam     # asks for the fingerprint Sam reads out to you
onceenv member add Sam --role use --keys STRIPE_SECRET_KEY --expires 72h --rpm 60
onceenv policy set STRIPE_SECRET_KEY       # suggests hosts and paths for known providers
onceenv broker set 100.64.1.5:7443         # your VPN or LAN address
onceenv broker serve
git add onceenv.toml onceenv.team.json     # encrypted and signed, safe to commit

# Sam, after `onceenv id > sam.txt` and git pull
onceenv team trust                         # asks for your fingerprint
onceenv run -- npm start
```

Read fingerprints to each other by voice or in person. That step is what stops someone in the middle from swapping keys.

To send one value to one person without a team: `onceenv share KEY --to Sam`. The text it prints can go through WhatsApp, since only Sam can open it.

When you remove someone, every value they could read is encrypted again without them, and onceenv asks you to replace those keys at the provider. That second part matters: they may have a copy.

### What works with `use`

HTTPS APIs and Postgres. The broker must be reachable, so it stops when your laptop sleeps; it can run on a small server instead (`onceenv help broker`). Tools find it through `HTTPS_PROXY` and a CA file for that one run:

| Client | Tested through the broker |
|---|---|
| curl, Node `fetch`, Go, Python with OpenSSL | Works |
| Apple's built-in `/usr/bin/python3` | Certificate error: its TLS library ignores `SSL_CERT_FILE`. Use another Python, or set `--base-url-env` in the policy |
| WebSockets, gRPC over an upgrade, MySQL, Redis, SSH | Not supported |

AWS keys sign requests instead of travelling in a header, so they cannot be brokered here. Use AWS's own short-lived credentials.

## Deployed programs

A program in production has no vault and no git repo. `onceenv-server` gives it the values it was granted. The server stores the same signed, encrypted file as your repo, so it cannot read a value or change who gets one.

```sh
onceenv-server -config onceenv-server.toml            # see packaging/server
onceenv server set https://secrets.example.com
onceenv server push --create
onceenv machine add api --keys DATABASE_URL --out api.token

# where the program runs
ONCEENV_TOKEN_FILE=api.token onceenv run --remote -- node app.js
```

The token is a private key: whoever has it is that machine. The program does receive its values, so give each machine only the keys it needs. `examples/remote/e2e.sh` runs all of this with two real processes.

## Kubernetes

You run one hub (`onceenv-server`). Each cluster gets a small agent that makes normal Kubernetes Secrets, so your apps stay as they are.

```sh
onceenv env create prod                               # its own people, values and clusters
onceenv server push --create --env prod
onceenv set DATABASE_URL --env prod

onceenv cluster add eu --env prod --context my-eu --namespaces shop --image REGISTRY/onceenv-agent@sha256:...
onceenv target set api --env prod --cluster eu --namespace shop --secret api-env --keys DATABASE_URL
```

From then on, `onceenv set DATABASE_URL --env prod` returns when every cluster has confirmed the new value.

| To | Run |
|---|---|
| See all clusters | `onceenv cluster status --env prod` |
| Try a value in one cluster first | `onceenv set KEY --env prod --first eu`, then `onceenv release KEY --env prod` |
| Go back | `onceenv undo KEY --env prod` |
| Restart apps after a change | `cluster add --allow-restart`, and `target set --restart DEPLOYMENT` |
| Take in a Secret you already have | `onceenv target import NAME ...` |
| Install with Helm | `helm install onceenv charts/onceenv-agent -n onceenv --create-namespace --set 'namespaces={shop}'`, then `onceenv cluster add eu --installed --env prod` |
| Run the hub in Kubernetes | [charts/onceenv-hub](charts/onceenv-hub/values.yaml) |
| Install through git | `onceenv cluster manifest ...` prints the YAML, which holds no secret |

- **If the hub or the agent is down, apps keep running** and new pods start. Only changes wait.
- **The hub cannot read or change a value.** The agent checks every signature.
- **The agent writes only in the namespaces you name**, and only Secrets that it made.
- **Turn on encryption of Secrets in your cluster.** Kubernetes stores them in plain text unless told otherwise. Whoever is admin there can read them in any case.

Agents connect over HTTPS, gRPC or our own small protocol: `--connect https`, `grpc://hub:9443` or `wire://hub:9444`. [PROTOCOL.md](PROTOCOL.md) says when to use which. `examples/kubernetes/e2e.sh` tests all three with two real clusters on your computer.

## SDKs

`onceenv run` is enough for most programs. An SDK is for a program that wants to use a new value without a restart. The token comes from `ONCEENV_TOKEN_FILE`, and the connection from the token or `ONCEENV_CONNECT`.

```python
import onceenv_sdk                       # sdk/python
with onceenv_sdk.watch() as changes:     # now, and after every change
    for values in changes:
        reconnect(values["DATABASE_URL"])
```
```js
const { watch } = require("@onceenv/sdk"); // sdk/node
for await (const values of watch()) reconnect(values.get("DATABASE_URL"));
```
```go
err := onceenv.Watch(ctx, onceenv.Options{}, func(v map[string]string) error {
	return reconnect(v["DATABASE_URL"])
})
```

The Python and Node SDKs need the `onceenv` program next to them: it does the cryptography.

## If you lose something

- **The computer or the keychain:** `onceenv restore FILE` on a new machine, with the backup passphrase. Without a backup the vault is gone.
- **A teammate's laptop:** `onceenv member rm NAME`, then replace the keys it names.
- **`vault.onceenv` was replaced by an older copy** (a sync tool, a restore): onceenv refuses to open it. If you did that yourself, run `onceenv vault accept-rollback`.

## How it works

```mermaid
flowchart LR
  V["Your vault<br>(encrypted file)"] --> R["onceenv run"]
  K["System keychain<br>(the key)"] --> R
  R -->|environment| P["Your program"]
  V -->|locked for each reader, signed| H["Your hub<br>(cannot open anything)"]
  H --> A["Agent in each cluster"]
  A --> S["Kubernetes Secret"]
```

1. `onceenv run` finds the nearest `onceenv.toml`. It has the names your project needs, never the values.
2. It opens the vault with the key from your system's keychain.
3. For each name it takes the nearest value: this folder's, the project's, the team's, then the one for every project.
4. It puts the values in the environment of your program, in memory, and starts it. That is why a program sees a new value after a restart.

Values for other people and for clusters are locked for each reader on your computer, with X25519 and ML-KEM-768 (a lattice method) together, and every change is signed. Your program, and other programs that run as you, can read what your program received. onceenv protects against files that leak, not against bad software on your own account.

## Development

It needs Go 1.27.5 or newer and no C compiler.

```sh
go build -o onceenv ./cmd/onceenv
go test ./...                                                  # -race works too
ONCEENV_TEST_PG=postgres://... go test -run Postgres ./internal/broker
go run ./tools/release -version 0.1.0                          # every package, into dist/
```

| Folder | What is in it |
|---|---|
| `internal/vault`, `internal/project` | The encrypted file, and which value a project gets |
| `internal/identity`, `internal/team` | Keys of people, locking for many readers, the signed history |
| `internal/server`, `internal/remote`, `internal/agent` | The hub, the three connections to it, and the cluster agent |
| `internal/ui`, `internal/cli` | The app and the command line |
| `sdk/`, `charts/`, `examples/` | Libraries, Helm charts, and tests with real servers and clusters |
| `notebook/` | The ideas behind it in plain words, one chapter per phase |
| `docs/` | The website |

[DESIGN.md](DESIGN.md) explains the choices, [PRODUCTION_DESIGN.md](PRODUCTION_DESIGN.md) the cluster side, [PROTOCOL.md](PROTOCOL.md) the connections, and [ROADMAP.md](ROADMAP.md) what comes next. See [CONTRIBUTING.md](CONTRIBUTING.md) to help, and [SECURITY.md](SECURITY.md) to report a weakness in private.

**Not tested yet:** a real Linux desktop, real cloud clusters, a screen reader, and weeks of use. Reports are welcome.

[MIT License](LICENSE)
