# Design

Contents: [problem](#the-problem) · [what exists](#what-already-exists) · [use without seeing](#can-someone-use-a-key-and-never-see-it) · [architecture](#architecture) · [cryptography](#cryptography) · [permissions](#permission-model) · [challenges](#challenges-and-what-we-did) · [left out](#left-out-on-purpose) · [sources](#sources)

## The problem

| Pain | What we do |
|---|---|
| The same API key is pasted into ten `.env` files. Rotating it means finding all ten | Store it once as a global default. Projects refer to it by name |
| Setting a project up again means hunting for keys | The vault remembers them. A new checkout asks once for permission, then runs |
| Keys travel over WhatsApp and stay there forever | `share` makes text only one person can open; `team` shares through the repo |
| "Can I let a freelancer use my key without giving it to them?" | The `use` role, through a broker |
| A key gets committed | A hook that looks for the real values in your vault |
| Tools want an account, a server or an SDK | None of these. One binary, any language |

Two habits shaped the rest. People do what is quickest, so the safe way has to be as short as pasting. And they believe labels, so the product must not say "hidden" about something it handed over.

## What already exists

We read the repositories and docs on 24 December 2026. "Not found" means we did not find it there, which is weaker than "does not exist".

| Tool | Has | We did not find |
|---|---|---|
| [fnox](https://github.com/jdx/fnox) | Global config, config layers, profiles, many providers, age recipients including post-quantum, TUI, short-lived leases, a scan of real values with a git hook, and a **local credential proxy** with host, path and method rules and response redaction | Web UI. Signed changes or roles: whoever is a recipient can read everything for that provider. A proxy that works between two people's machines |
| [varlock](https://github.com/dmno-dev/varlock) | A schema in `.env.schema`, validation, plugins, monorepo imports, scan and hooks, Secure Enclave encryption for one machine, a **local credential proxy** in preview | A global file ([issue #572](https://github.com/dmno-dev/varlock/issues/572) is open). Sharing between people without another provider. Its docs say compressed, partial and very large responses pass the proxy uncleaned |
| [dotenvx](https://github.com/dotenvx/dotenvx) | Encrypted `.env` files in git, any language; a separate service, Armor, for the private keys | Roles in the open source tool: whoever has a file's private key reads the whole file. Post-quantum encryption (it uses secp256k1) |
| [SOPS](https://github.com/getsops/sops) | Solid file encryption for age, PGP and cloud KMS recipients | A manager: no global defaults, UI or roles |
| [Infisical](https://github.com/Infisical/infisical) | The fullest team product: roles, audit, rotation, scanning, a broker for AI agents | A mode without a server. Some role features are paid |
| [enseal](https://github.com/FlerAlex/enseal) | One-time sharing with a short code (SPAKE2), `.env` tools | A vault or roles. It is small and was last changed in March 2026 |
| [LocalKeys](https://github.com/gpdir16/LocalKeys) | Local vault, GUI, approval prompts | Team sharing. Its README sets values as arguments, which puts them in shell history |
| [tokenizer](https://github.com/superfly/tokenizer) | A proxy that opens sealed secrets for allowed hosts | It is server infrastructure, not a tool for a project |

**So what is new here?** Less than we expected at the start. Global defaults, hooks that know real values and local proxies already exist, and fnox is very good. What we did not find together anywhere: a broker *between people* that needs no server, where each person's right to use each key is a signed entry in the repo, next to a vault with global defaults and a web UI. If you work alone and like the terminal, fnox may suit you better.

## Can someone use a key and never see it?

**If the key reaches their computer: no.** They own the machine, so they can read the environment (`/proc/PID/environ`), attach a debugger, or replace the program you expected to run. Encryption protects the key on the way and at rest, and at some point the program needs the plain value. Lattice encryption changes nothing here.

**If the key never reaches their computer: yes, within limits.** Something you control makes the request for them.

| Idea | Feasible? | Why |
|---|---|---|
| Encrypted sharing with a "view: no" switch in the client | **No** | The client has the value; a changed client shows it |
| Hide it in memory, obfuscate the binary, block copy | **No** | It slows someone down for minutes |
| Put the key in their Secure Enclave or TPM | **No**, for API keys | Those chips use their own keys to sign. A bearer token must leave the chip to be sent |
| Proxy re-encryption | **No** | It changes who can decrypt. The receiver still decrypts |
| Homomorphic encryption, MPC | **No**, for today's APIs | The provider would have to take part. It expects the plain token |
| Confidential computing (TEE) with attestation | Partly | A provable remote broker. Needs special servers, and it is still a broker |
| **A broker on the owner's machine** | **Yes** | Built. See the [remaining leaks](THREAT_MODEL.md#what-can-still-leak-through-the-broker) |
| **Short-lived, narrow credentials from the provider** | **Yes**, a good alternative | They see it, but it expires and can do little. Best for AWS, GCP and GitHub Apps. Not built here |

We tested this instead of assuming it. The test provider echoes the key back in every encoding we could think of; the test member holds a real identity and a modified client. Nothing of 12 characters or more got through in a known encoding. The limits that remain do not depend on our code quality: a provider with an endpoint that *creates* keys will give the member a new one, unless the path rules exclude it.

## Architecture

```
 owner's machine                                   teammate's machine
 ┌───────────────────────────────┐                 ┌──────────────────────────────┐
 │ vault.onceenv  ← key in the   │                 │ own vault, own identity      │
 │   OS keychain                 │                 │                              │
 │ CLI ─┬─ run → your process    │   git repo      │ onceenv run -- npm start     │
 │ UI  ─┘                        │ onceenv.toml    │   STRIPE_KEY = placeholder   │
 │                               │ onceenv.team.json        │ HTTPS_PROXY         │
 │ broker ◄──────────────────────┼─── TLS 1.3, both keys ───┤ local agent         │
 │   checks the signed grant,    │    pinned, X25519+ML-KEM │                     │
 │   adds the key, cleans the    │                 └──────────────────────────────┘
 │   response, writes a log      │
 └──────────────┬────────────────┘
                ▼  api.stripe.com, or Postgres
```

One Go binary. With no broker key in play, `run` replaces itself with your command, so signals, exit codes and the terminal behave as usual.

| Package | Job |
|---|---|
| `vault` | The encrypted file, keychain, rollback check, backup |
| `project` | `onceenv.toml`, `.env` import, templates, deciding which value wins |
| `identity` | Key pairs, fingerprints, sign, seal |
| `team` | The signed log, roles, policies, merge |
| `broker` | Server, teammate's agent, response cleaning, address checks, Postgres |
| `scan` | Leak rules and the hook |
| `ui`, `cli`, `app` | The two front ends and what they share |
| `remote` | Machine tokens, signed requests, and the checks on a server's answer |
| `server`, `oidc` | `onceenv-server`: stores team files for deployed programs, and checks workload identities |

### Files

**`vault.onceenv`**: three lines. A magic string, a JSON header (`vault_id`, `seq`, `suite`, `mode`), and the ciphertext. The first two lines are authenticated with the ciphertext, so changing any of them breaks it. `seq` goes up on every write. The highest one seen is stored in the keychain.

**`onceenv.toml`**: names, defaults, templates, services, the team ID. Unknown fields are an error, so a typo does not silently drop a key.

**`onceenv.team.json`**: a list of entries, each with the hash of the one before and two signatures, plus one ciphertext per key and version. The team ID is the hash of the first entry, so a team cannot be swapped for another. Every client replays the list from the start and applies the rules itself. An unknown operation is an error: an old client must not skip a rule it does not know. Post-quantum signatures are large. Two people, two keys and seven changes came to 50 KB, and each change adds about 5 KB, or 10 KB when it adds or changes a person.

## Cryptography

No primitive is written here. Each comes from Go's standard library, `golang.org/x/crypto` or [`filippo.io/age`](https://github.com/C2SP/C2SP/blob/main/age.md).

| Purpose | Choice | Reason |
|---|---|---|
| Vault | XChaCha20-Poly1305, random 256-bit key in the keychain | Random nonces are safe at this size |
| Passphrase mode, backups | scrypt through age | Memory-hard, already in a dependency |
| Values for teammates, one-off shares | age with hybrid X25519 + ML-KEM-768 recipients | Safe while either holds. Ciphertext in git can be kept for years, which is exactly the "record now, decrypt later" risk |
| Signatures | Ed25519 **and** ML-DSA-65, both required | A forgery needs both to break |
| Broker connection | TLS 1.3, only `X25519MLKEM768`, pinned Ed25519 keys both ways | Recorded traffic stays safe. The pinning is classical, which matters only to an attacker with a quantum computer while you are connected |
| Fingerprint | 125 bits of the hash over all public keys, 25 characters | See below |

### What recent research gives this product

| Work | Gives us | Does not give us |
|---|---|---|
| [ML-KEM, FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [X-Wing-style hybrids](https://eprint.iacr.org/2024/039) | Values in git stay secret even if X25519 falls to a quantum computer | Use without viewing |
| [ML-DSA, FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | History that cannot be forged later | Small files |
| [HPKE, RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) | The construction inside age's hybrid recipients | Sender authentication the way we use it, so we sign as well |
| [SPAKE2, RFC 9382](https://www.rfc-editor.org/rfc/rfc9382) and [CPace](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/) | Safe pairing with a short code | It needs both people online and a meeting point. Our exchange happens over chat, hours apart |
| [MLS, RFC 9420](https://www.rfc-editor.org/rfc/rfc9420) | Efficient keys for large, changing groups, with forward secrecy | Little for ten people and stored values: a new member must read *old* values, which works against forward secrecy. It also needs a delivery service |
| [Key transparency](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/) | Detects a server that shows different keys to different people | We have no server. Fingerprints do that job for small teams |
| [Proxy re-encryption](https://doi.org/10.1007/978-3-642-27739-9_1453-1) | Lets a server pass on ciphertext without reading it | We have no server, and the receiver still decrypts |
| [Password managers under a malicious server, 2026](https://eprint.iacr.org/2026/058) | The main lesson: vendors promising zero knowledge fell mostly to missing authentication, of public keys among others | So here every key exchange has a typed fingerprint, and every change a signature |

**Are lattices still safe?** On 30 November 2026 Anthropic published [four papers](https://github.com/anthropics/formal-math/tree/main/lattices) with, among other results, a quasi-polynomial *quantum* algorithm for problems on module lattices, the family behind ML-KEM and ML-DSA. The authors say it is not practical for the standard parameter sets. [CIRG's assessment](https://cirg.org/statements/1/) is to continue the move to post-quantum algorithms, prefer hybrids and stay able to switch. [Later work](https://eprint.iacr.org/2026/2386) gives a subexponential result with no concrete reduction in security. We drew three conclusions:

1. Never use a lattice algorithm alone. Today X25519 and Ed25519 carry the security against ordinary computers.
2. Be honest that this hybrid is weak against *one* case: a quantum computer that breaks both halves. Code-based HQC would cover that, once it is standardised and in Go or age.
3. The vault and identities name their algorithm suite, and the team file its format version, so they can change.


### Why the fingerprint is 25 characters

A 6-digit code would be nicer. But the identity text travels alone over a chat, so an attacker can generate key pairs offline until one matches a short code. At 6 digits that takes a second. At 125 bits it cannot be done. Short codes are safe only when both sides commit first, live, which is what PAKE does. You type the fingerprint rather than press "looks right", because people press it.

## Permission model

| | use | view | edit | manage | owner | Enforced by |
|---|---|---|---|---|---|---|
| Send requests through the broker | ✓ | ✓ | ✓ | ✓ | ✓ | The broker |
| Decrypt values | | ✓ | ✓ | ✓ | ✓ | **Encryption**: the others are not recipients |
| Change values | | | ✓ | ✓ | ✓ | **Signatures**, checked by each client |
| Set broker rules, add and remove people | | | | ✓ | ✓ | **Signatures** |
| Appoint or remove managers | | | | | ✓ | **Signatures** |

- Grants can be limited to keys by pattern (`STRIPE_*`). Expiry, rate, methods and paths exist only for `use`. The other roles reject them, because an expiry on a value someone already has would be a false promise.
- An editor cannot change where the broker sends a key. Otherwise they could send it to themselves.
- Lowering or removing access encrypts the affected keys again and marks them "replace at the provider". A normal edit does not clear the mark. Only `--rotated` does.
- There is one owner, who cannot be removed. Losing the owner's vault without a backup means making a new team.

[THREAT_MODEL.md](THREAT_MODEL.md#only-advisory) lists what is only advisory.

## Challenges, and what we did

| Challenge | Solution |
|---|---|
| **Providers that echo the key** | Search responses for any 12 characters of it, in each encoding, across packet borders. Text that cannot be the start of a match is sent on at once, so streaming still works. Compressed bodies are unpacked first; encodings we cannot read are refused |
| **Asking for the key bit by bit** with `Range` | `Range` is removed from requests, and partial responses are refused |
| **Redirects that carry the key** | The broker never follows one. The app does, with its placeholder |
| **Member-chosen hosts, SSRF, DNS rebinding** | Exact host names from the signed policy, no wildcards. The IP is checked at connect time, after DNS |
| **`/v1/../admin`, `%2e`, `%2f`, `//`, `;`** | Refused, not normalised, since servers disagree on what they mean |
| **Session cookies that outlive a grant** | `Set-Cookie` and `Cookie` are removed |
| **Postgres does not use HTTP** | The broker logs in itself, then relays. The member's client logs in to a local port with a password for that run |
| **SDKs that ignore proxy settings** | `run` can also set a base URL variable, such as `OPENAI_BASE_URL`, that points at the local agent |
| **A cloned repo that asks for every key** | Permission per directory, asked again when the list grows |
| **Two people change the team file at once** | `onceenv team merge` puts your changes on top of theirs, signed again. If they removed you, it refuses |
| **Reading the vault while another process writes it** | A lock around the file and its counter. The first version took it only for writes, which could look like a false rollback; found while testing |
| **Power loss** | Write to a new file, sync, rename. We killed the process 25 times during writes and the vault opened every time. That was a manual run; it is not in the test suite |
| **Changing someone's access quietly gave them more** | The first UI form opened empty, so pressing Save removed the expiry and key limits. Found by using it. The form now starts from the current grant, and both UI and CLI refuse to go from some keys to all keys unless you write `*` |
| **The hook** | Reads what is staged, not what is on disk. Works next to a hook you already have. `onceenv:allow` silences patterns, never a real vault value. If the vault is locked or onceenv is missing, the commit stops with a reason |
| **Secrets in history, `ps` and logs** | `set KEY=value` is refused. Errors name a key or line, never a value. The broker log leaves out headers, bodies and query strings |
| **Installers** | The binary ships inside the npm and pip packages. No postinstall script, no download |

## Left out on purpose

- **Hosted sync.** Git moves the team file between people. `onceenv-server` is for deployed programs, you run it yourself, and it can read nothing.
- **Profiles** (dev, staging, prod). For now, use separate names. This is the most likely next feature.
- **Issuing short-lived cloud credentials.** fnox does this well.
- **Redis, MySQL, SSH, WebSockets through the broker.** Each needs its own careful work.
- **Cleaning the output of your own app.** It would break often and hide little.

## Sources

Standards: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180), [RFC 9382 SPAKE2](https://www.rfc-editor.org/rfc/rfc9382), [RFC 9420 MLS](https://www.rfc-editor.org/rfc/rfc9420), [age](https://github.com/C2SP/C2SP/blob/main/age.md), [X-Wing draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), [CPace draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/), [key transparency draft](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/).

Papers: [X-Wing](https://eprint.iacr.org/2024/039), [password managers under a malicious server](https://eprint.iacr.org/2026/058), [lattice papers of November 2026](https://github.com/anthropics/formal-math/tree/main/lattices) with [CIRG's assessment](https://cirg.org/statements/1/) and [a follow-up](https://eprint.iacr.org/2026/2386), [proxy re-encryption](https://doi.org/10.1007/978-3-642-27739-9_1453-1).

Tools: linked in the table above.
