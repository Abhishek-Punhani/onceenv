# onceenv: roadmap

Plan of 24 December 2026; the cluster code was attacked and repaired on 25 December. Most phases have code already. What remains there is to check it, attack it, fix it, and write the chapter that explains it. **A phase with code is not a finished phase.**

Each phase goes the same way: explain the idea without code, build, attack with real tests, write the [notebook](notebook/) chapter, then say what was built and why.

| Phase | What | State | Done when |
|---|---|---|---|
| 1 | **The vault and lattice encryption**, explained | Code and [chapter 1](notebook/phase1.tex) done. Real keychains are not in the test suite | Chapter 1 is read. A repeatable test kills the program during vault writes. One run on a real macOS and a real Linux keychain |
| 2 | **Runtime server**: review it, then attack it | Reviewed, attacked, fixed, [chapter 2](notebook/phase2.tex) | An outsider cannot stop it from one computer, an insider cannot block their own removal, a kill loses no confirmed push |
| 3 | **Projects**: global defaults, overrides, monorepo services, templates, `.env.example` | Code and tests exist | In a sample monorepo with three services, each gets exactly its keys, and a cloned repo gets nothing before you allow it |
| 4 | **Sharing and roles**: use, view, edit, manage; inviting and removing people | Code and tests exist | Every cell of the role table has a test with a *modified* client. Two people did an invitation on two computers |
| 5 | **The `use` broker**: use without seeing | Code and tests exist, for HTTPS and Postgres | A hostile member with a real identity gets no key out of HTTP or Postgres. The leaks that remain are listed with an example each |
| 6 | **Pre-commit hook** | Code exists, one test with real git; the rules have no tests of their own | A set of planted leaks is caught, and the false alarms on real open-source repos are counted |
| 7 | **The app**: a window for Mac and Linux, replacing a key everywhere, values built from others | Built, attacked, [chapter 4](notebook/phase4.tex). Rebuilt around projects after the first person used it. Not used with a screen reader or on a real Linux desktop | All daily tasks work with keyboard only, and the browser attacks of the threat model fail |
| 8 | **SDKs** for Node, Python and Go | `load` and `watch`, over protobuf, tested against a real hub on all three connections. The npm and pip packages keep the older one-line helper too | A program reads its secrets with one line in each language, with the same error texts and the same test cases |
| 9 | **Packaging**: one-line installer, Helm charts, npm, pip, Go, server image | Installer tested on a Mac and in Linux containers, Debian 13 included, charts in a real test cluster. Never used for a release: until then, the installer builds from source | A clean Mac, Linux and Windows machine installs each package offline from local files |
| 10 | **Release preparation** | The tests run on GitHub. No release yet | An outside expert reviewed the cryptography and the server. The names on npm and PyPI are ours |

The order puts the largest risk first: the server is the only part that strangers can reach over the network. After that it follows what a new user meets.

## The platform for clusters

The design is in [PRODUCTION_DESIGN.md](PRODUCTION_DESIGN.md): set a secret once, and it becomes a normal Kubernetes Secret in every chosen cluster. **It is built**, with three connections (HTTPS, gRPC and our own protocol, see [PROTOCOL.md](PROTOCOL.md)), and runs in two test clusters. Section 10 there lists what is left. [Chapter 3](notebook/phase3.tex) explains it.

A stricter version, where several people approve a change, is set aside until a team needs it.

## What V0 needs

V0 is a **public preview for test secrets only**. In this order:

1. **Five strangers** try it: install and import in 5 minutes, use a secret in a second project in 2, replace a key in three projects in 3, say correctly whether an old key can be switched off, undo a wrong value. Four of five must manage without help.
2. **One run on a real Linux desktop** and one on a second Mac. So far: installed and used on Debian 13 in a container ([debian.sh](examples/install/debian.sh)), and the app opened in Chromium and Firefox on Ubuntu with a virtual screen, all on ARM. Still open: Intel/AMD hardware (the emulator here crashes plain Go programs too), the desktop's password store, the folder dialog and clicking the icon.
3. **The names on npm and PyPI**, and published images of the hub and the agent.

Before anyone may use it for **real** secrets: a review by an outside expert, a guided way to bring back a lost hub, more than 600 changes in an environment, alerts, and weeks on real servers.

## Ideas that shape the plan

- **"Use without seeing" holds only if the key never reaches the other computer.** Whoever controls a computer can read everything on it: the environment of a process, its memory, the program itself. Encryption protects the way there, not the arrival. So `use` sends the *request* to a broker that you control, and the broker adds the key. Lattice encryption does not change this.
- **The runtime server never holds a value it can read.** It stores what is also in the git repo. That is why a break-in there costs availability, and not secrets.
- **A machine is not a `use` member.** A deployed program receives its values, so whoever controls that machine has them. Give each machine only the keys it needs.

## Next for the runtime server

In this order, and none is needed before phase 3:

1. Shorten a full log. A project stops at 600 changes, and only the operator can raise the limit. Clusters and programs now receive only what is new. People who write still send the whole file, so that comes next. A checkpoint signed by the owner alone would go around approvals by several people.
2. Test it on a real Linux host with a proxy in front, for days and not seconds.
3. Delete a project. Today the operator deletes a file by hand.
4. A paid plan would need accounts, usage counts and separation between customers. The limits per project are the base for that; nothing else is built.

## Rules

- Tests use invented secrets only.
- A test must be seen to fail once, with the fix taken out. Otherwise it proves nothing.
