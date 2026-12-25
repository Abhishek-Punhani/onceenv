# onceenv platform: end-to-end design

24 December 2026. **Set a secret once. It appears as a normal Kubernetes Secret in every cluster you choose.**

Most of this is built. Section 9 says what exists, and section 10 what is left. The needs in section 1 come from reading and thinking, **not yet from teams that use it**.

## 1. What people need, and what we deliver

| Who | "I need …" | We deliver |
|---|---|---|
| **Developer** | to start a project without hunting for keys | `onceenv run -- npm start`, defaults for all projects, `.env.example` made automatically |
| | no surprise: which value am I using? | `onceenv status` shows where each value comes from |
| **DevOps engineer** | to change a secret once, not in five clusters | One change, sent to all chosen clusters |
| | to **know** that it arrived | A screen: cluster, version, time, error |
| | apps and Helm charts to stay as they are | Normal Kubernetes Secrets |
| | to go back fast after a bad value | `onceenv undo KEY` |
| | production to run when our tool is down | Apps never talk to our tool |
| **Team lead** | to give a new person exactly what they need | Roles per person and secret: use, view, edit, manage |
| | to remove someone completely | One command, and a list of the keys to replace |
| | development and production kept apart | Separate environments with separate people |
| **Security or auditor** | who changed what, and when | A signed history that nobody can edit |
| | no leak when the central server is hacked | The server holds only locked values |
| **CI pipeline** | secrets without a stored password | Login with the short-lived identity that CI already has |
| **Owner of the company** | no lock-in | Open source, runs on your own server, export at any time |

**The platform is six parts:**

| Part | What it is |
|---|---|
| **CLI** | One program for every laptop |
| **App screen** | The same program, opened in the browser on your own laptop |
| **Hub** | One small server you host. The meeting point for laptops and clusters |
| **Cluster agent** | One small program per cluster. Creates the Kubernetes Secrets |
| **Leak guard** | The pre-commit hook that stops secrets from entering git |
| **Helpers** | Small libraries for Node, Python and Go, for programs outside Kubernetes |

## 2. The picture

```
 YOUR LAPTOP                    HUB (your server)              EACH CLUSTER
┌───────────────────┐  HTTPS   ┌─────────────────────┐  TLS   ┌──────────────────────────┐
│ onceenv set KEY   │ ───────► │ locked values       │ ◄───── │ agent asks "what's new?" │
│  1. locks value   │          │ signed history      │ ─────► │  1. checks the signature │
│  2. signs change  │          │ status of clusters  │        │  2. unlocks              │
│                   │ ◄─────── │                     │ ◄───── │  3. writes a K8s Secret  │
│ sees all clusters │  status  │ NO key to unlock    │ signed │  4. reports back         │
└───────────────────┘          └─────────────────────┘ report └────────────┬─────────────┘
                                                                           ▼
                                                               your app, unchanged
```

## 3. Five rules

1. **Values are locked on a laptop, for named clusters only.** The hub cannot open them.
2. **Every change is signed.** A cluster accepts nothing that the hub made up.
3. **Apps never wait for us.** A Kubernetes Secret stays when the agent or the hub is down.
4. **All or nothing.** If one value is missing or broken, the agent keeps the old Secret and reports an error.
5. **Production never borrows.** A missing production value is an error. It is never filled from development or from someone's laptop.

## 4. How things are organised

```
company ─┬─ project "shop" ─┬─ environment "dev"  ── people, secrets, clusters
         │                  └─ environment "prod" ── people, secrets, clusters
         └─ project "blog" ── …
```

**Each environment is separate:** its own signed history, people, secrets and clusters. So someone who may only see `dev` learns nothing about `prod`, not even the names of its secrets.

Inside an environment, a **target** says where secrets go:

```
target "api":  cluster prod-eu · namespace shop · Secret "api-env"
               keys DATABASE_URL, STRIPE_SECRET_KEY · restart Deployment "api"
```

A monorepo has one target per service, so each service gets only its own keys. Targets are part of the signed history: the hub cannot send a secret somewhere else. Only someone with the `manage` role can change them, and the agent can still write only in the namespaces it was allowed at the start.

## 5. The five journeys

### Add a cluster (goal: under 10 minutes)

`onceenv cluster add prod-eu --env prod --namespaces shop`

1. The CLI uses **your own** Kubernetes login to install the agent and to allow it to work in the namespace `shop`, and nowhere else.
2. The agent makes its key pair **inside the cluster**. The private key never leaves it.
3. The CLI reads the public key directly from the cluster, not through the hub, so the hub cannot slip in its own.
4. The CLI also tells the agent which hub, which environment and which point in the history to trust.
5. You choose what the cluster gets. By default it gets nothing.

`onceenv target import` brings in Secrets that you already have. The agent never overwrites a Secret that it did not create, unless you say "take it over".

### Change a secret

1. `onceenv set STRIPE_SECRET_KEY --env prod`. The CLI shows which version it replaces, and who set that.
2. Your laptop locks and signs. The hub passes it on at once.
3. Each agent checks, unlocks and updates the Secret, then sends a signed report.
4. Optional: the agent restarts the named app gently, one pod after the other. Kubernetes does not give new environment variables to a running app.
5. You see: `prod-eu ✓ version 7 · prod-us ✓ version 7`. With `--first prod-eu`, the others wait until you continue. That order is part of what you sign, so the hub cannot skip it.

`onceenv undo STRIPE_SECRET_KEY --env prod` sets the previous value again, as a new version. It cannot help if the provider has already switched off the old key.

### Add and remove a person

- **Add:** the new person reads a short code to you. This stops anyone from swapping keys on the way.
- **Remove:** the command waits until every cluster has sent a signed confirmation, and names those that have not. From then on they can open nothing new and change nothing. onceenv lists every value they could read, and you replace those at the provider. No tool can make someone forget.

### Local work

Nothing changes: `onceenv run -- npm start`. Laptops use `dev`. Production values come to a laptop only for people with that right.

### CI and servers without Kubernetes

`onceenv run --remote -- command` fetches the values at start. In GitHub Actions the job proves who it is with GitHub's own short-lived identity.

## 6. The agent in the cluster

| Topic | Decision |
|---|---|
| Runs as | One small pod. If it stops, apps do not notice; only updates wait |
| Its private key | In a Kubernetes Secret in its own namespace, together with the last point in the history it has seen. So after a restart it still refuses old data. Leave this Secret out of cluster backups |
| Rights | Read and write Secrets **only in the namespaces you name**. No rights over the whole cluster |
| Restarting apps | Off by default. It needs the right to change Deployments in that namespace, and that is a powerful right |
| Connection | It calls out to the hub. Your cluster opens no door |
| Marks its Secrets | With a label. It changes and deletes only what has its label |
| Someone edits a Secret by hand | It is put back, within a minute |
| Kinds of Secrets | Normal, TLS certificate, and image registry login |
| Argo CD and Flux | They install the agent and your apps as usual. No secret goes into git |

**Turn on encryption of Secrets in the cluster.** Kubernetes [stores them unencrypted by default](https://kubernetes.io/docs/concepts/security/secrets-good-practices/). Some cloud services do it for you; [k3s does not](https://docs.k3s.io/security/secrets-encryption). `cluster add` reminds you, because it cannot always check.

## 7. The hub

- **One program, one folder of data**, on a small server outside the clusters it serves.
- **Encrypted connection:** TLS 1.3 with X25519 and ML-KEM (lattice) together. Laptops and agents check the hub's certificate, and every signature inside, so a false hub gets nowhere.
- **No passwords.** People and clusters prove who they are with their keys.
- **Only what is new is sent**, over one open connection per cluster. If it breaks, the agent continues where it stopped.
- **Its web page shows no secrets and changes nothing.** You work in the screen on your own laptop, because a hacked hub could serve a false page.
- **Backup:** copy its folder. Everything in it is locked and signed. Laptops and agents refuse a hub that is older than what they have seen, and a laptop sends it the missing changes.
- **History:** the last versions stay on the hub, locked, so that `undo` works.

### Three ways to connect

HTTPS, gRPC and our own small protocol carry the same messages, and one piece of code in the hub answers all three. [PROTOCOL.md](PROTOCOL.md) has the details.

- **Our own protocol is only the messages.** The encryption is TLS 1.3 with X25519 and ML-KEM, for all of them. We do not invent encryption.
- **The first message is a signed Hello.** It proves who the agent is, and works once, at one hub, on one kind of connection.
- **HTTPS is the default**, because it passes through every company network. gRPC and our own protocol have ports of their own, and are off until you turn them on.
- **People write changes over HTTPS only.** One door for changes is easier to guard than three.
- **The price of three:** more code to keep and to review, and gRPC brings its own library. Every test of the connection runs over all three.

## 8. What if …?

This table is our meaning of foolproof: **every line has an answer, and every line should have an automatic test.** Most have one now; the lost hub, the lost laptop and 20 clusters do not. It does not mean that nothing bad can happen.

### Something breaks

| What | Your apps | Changes | What you do |
|---|---|---|---|
| Hub down | Keep running, and can restart | Wait | Start it again |
| Hub lost for good | Same | Wait | New server, restore the copy, then `server push` from the laptop with the latest changes, **before anyone makes a new change**. A guided way is still to build (section 10) |
| Agent down | Same | Wait for that cluster | Kubernetes restarts it |
| Internet down at a cluster | Same | Wait, then catch up | Nothing |
| Cluster lost | – | – | `cluster add` for a new one, same targets |
| Agent's key deleted | Keep running | Wait for that cluster | `cluster add` again |
| Bad value sent | Break when restarted | – | `undo`; use `--first` to try one cluster |
| Two different histories exist anyway | Fine | That cluster refuses and says so | Choose one, `cluster add` again |
| A value is missing | Keep the old Secret | Refused, with the name | Set it |
| Two people change the same secret | Fine | The second is told and must look again | Decide |
| Your laptop lost | Fine | – | Another manager removes it. Your vault comes back from its backup |
| The owner is gone for good | Fine | Others can still change values | A second owner takes over: `member set NAME --role owner`, done before it is needed |

### Someone attacks

| They have | They can | They cannot |
|---|---|---|
| The network | See that you use it | Read or change anything |
| The hub | See names of people, clusters and secrets; block or delay | Read a value, change a value, send it elsewhere |
| The hub **and** a removed person's laptop | Act as if the removal never happened, towards everyone who has not heard of it: read new values, and change values if that person could | Fool a cluster or colleague who already knows. **So a removal counts as done only when every cluster has confirmed it, and you tell your team** |
| A developer's laptop (`dev` only) | Read and change `dev` | Reach `prod` |
| **A laptop with production rights, unlocked** | **Read and change what that person can** | Hide it: the history shows who did it, once the others receive it |
| An app in the cluster | Read its own secrets | Read others, unless its Kubernetes rights are too wide |
| Someone who may start pods in a namespace | Read **all** Secrets of that namespace. Use one namespace per level of trust | Read other namespaces |
| Admin rights in a cluster | Read all secrets of that cluster | Reach environments that this cluster does not have |
| Our release process | Everything, in time | – |

Three of these stay open on purpose:

- **An unlocked production laptop.** Give few people production rights, and lock the key with a passphrase. A stricter version, in which two people sign, is possible later.
- **A cluster admin.** True for every tool that makes Kubernetes Secrets.
- **Our own releases.** Signed builds, fixed versions, and an outside review before anyone uses real secrets.

**Blocking is visible.** Agents sign their reports with the version and the time, so a hacked hub cannot pretend that a cluster is up to date. The screen shows "last heard from prod-eu: 2 hours ago".

## 9. What exists today

| Part | State |
|---|---|
| CLI, local screen, roles, removing people, leak guard, `run` | Built and tested |
| Locking for many readers, signed history, refusing old data | Built and attacked |
| Hub with three connections, sending only what is new, signed reports | Built and attacked |
| Cluster agent, targets, import, status, restart, order of clusters | Built. Tested in two real clusters on one computer, over all three connections |
| Separate environments, `undo`, second owner | Built and tested |
| Replacing a key in all projects and clusters, values built from others | Built and attacked |
| App for Mac and Linux, one-line installer, Helm charts | Built and tested. Not on a real Linux desktop |
| SDKs for Go, Python and Node | Built and tested against a real hub |
| CI login with short-lived identity | Built, tested only with a pretend provider |
| **Outside review** | **Not done.** Until then, test secrets only |

## 10. What is left

| # | What | Why it matters |
|---|---|---|
| 1 | **Outside review** of the encryption, the hub and the agent | Nobody but its maker has looked at it |
| 2 | **More than 600 changes** in one environment | Today only the operator can raise the limit, and then writing gets slower with every change |
| 3 | **Bringing back a lost hub, guided.** Today you restore its folder by hand; agents refuse one that is too old | The table below promises more than exists |
| 4 | **Weeks on real servers**: real cloud clusters, a real network, 20 or more clusters | So far everything ran on one computer, for minutes |
| 5 | **A first release**: published images and packages | The charts and the installer are ready, but there is nothing to download yet |
| 6 | **Alerts and metrics**: tell someone when a cluster falls behind | Today you have to look |
| 7 | **CI login with the real GitHub and cloud providers** | Tested only with a pretend one |
| 8 | **A security review by someone else.** The author's own check of 25 December 2026 found and fixed ten faults | It was written, tested and checked by the same hands |

**Not now:** hosting it for customers, company login, phone app, passwords that are made fresh for each app, approvals by several people.

## 11. When is it good enough?

| Check | Target |
|---|---|
| A new person adds their first cluster from the guide | Under 10 minutes |
| A change reaches connected clusters | Under 10 seconds |
| Hub off for a day, all apps restarted | All start |
| Known test values searched on the hub's disk and in all logs | None found |
| Every line of section 8 | Has a test that fails when its protection is removed |
