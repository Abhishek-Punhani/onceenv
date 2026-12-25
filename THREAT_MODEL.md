# Threat model

What onceenv protects, what it does not, and how each claim was tested. Test names are functions in the `*_test.go` files.

## What is protected

| Attacker | What they try | Result | Tested by |
|---|---|---|---|
| Reads your disk, backup or git repo | Read values | They see ciphertext. Key names, member names and dates in the team file are **not** hidden | `TestRoundTripAndPermissions`, `TestSoloWorkflow`, `TestWhoCanRead` |
| Changes the vault file | Alter or truncate it | Refused | `TestTamperedVault` |
| Puts back an old vault | Bring back an old value | Refused in keychain mode. In passphrase mode this is only a warning system (see below) | `TestRollback` |
| `use` member with a modified client and their real identity | Get the key from files, environment, team file, responses, errors or the log | Not found in any of them | `TestUseOnlyNeverSeesTheKey`, `TestTeamWorkflow`, `TestBrokerWithRealProcesses` |
| The same member | Send the key to another host, port, path or method; path tricks; header tricks; act after expiry or removal | Refused before the provider is contacted. Open streams are cut within about 2 seconds | `TestRefusals`, `TestExpiryAndRate`, `TestRevocationCutsStreams` |
| The same member | Reach your private network or cloud metadata (SSRF, DNS rebinding) | The address is checked at connect time. Metadata addresses are never allowed | `TestGuard` |
| `view` member with a modified client | Sign an edit, or give themselves a role | Everyone else's client rejects the file | `TestModifiedClientIsRejectedByEveryoneElse` |
| Editor | Point the broker at their own host | Rejected, since that needs manage | the same test |
| Removed member | Read values saved after the removal | Cannot decrypt | `TestRemovedMember` |
| Someone with push access to the repo | Roll back, fork, reorder or edit the team file; replace the team | Refused by anyone who has seen a newer version | `TestTampering`, `TestTeamWorkflow` |
| Someone in the chat where you swap identities | Replace the identity text | The fingerprint you type does not match | `TestShareAndContacts`, `TestIdentity` |
| Someone on the network to the broker | Read or impersonate | TLS 1.3 with both keys pinned; only the hybrid post-quantum key exchange is accepted | `TestImpostorBroker`, `TestHybridHandshakeOnly` |
| A website you visit while the UI is open | CSRF, DNS rebinding, reading data, framing | Refused | `TestBrowserAttacks`, `TestLogin` |
| A repo you clone | Ask for keys it should not have | Gets nothing until you allow that directory | `TestResolve`, `TestSoloWorkflow` |

## What is not protected

**Programs running as you.** Malware under your account can read the environment of your processes, attach to them, or ask the keychain. On macOS any program of yours can read onceenv's keychain item through `/usr/bin/security` without a prompt; we checked. Encryption at rest protects a stolen disk or a leaked file, not a compromised session. A passphrase vault is somewhat better here, because the key is not stored, but malware can still wait for you to type it.

**A value you gave someone.** `view`, `edit` and `manage` deliver the value. Taking the role away stops new values only. Old ciphertext also stays in git history, and someone who could open it then can open it now. Only replacing the key at the provider ends their access.

**Your own app.** Once `onceenv run` starts a process, that process and its children have the values. onceenv does not filter their output, crash reports or logs.

### What can still leak through the broker

The person never receives the key, but the provider answers them, and a provider can be talked into helping. The broker removes the key from responses in plain, URL, hex, JSON, HTML, upper- or lower-case and base64 form, in any run of 12 characters or more, even when it is split over packets. These remain:

1. **An endpoint that creates, lists or exchanges keys.** It returns a *new* credential, which the broker has no way to recognise. This is the most serious one, and the reason for path rules. The built-in provider policies leave out the paths of this kind that we know of; that is a list to review, not a guarantee.
2. **A provider that echoes the key changed in an unknown way:** reversed, spaced out, encrypted, compressed inside a field, or fewer than 12 characters at a time. An API that returns a chosen slice of the request headers would allow this. Mainstream APIs do not echo credentials at all. `TestScrubber` records this limit.
3. **A provider that forwards the request** to an address the member picks, with the headers on it.
4. **Override parameters inside an allowed request**, such as `?_method=DELETE`, if the provider honours them. The header forms are removed.
5. **Use itself.** They can do anything the rules allow, spend your quota and read what the API returns. `use` hides the key, not the data.
6. **Postgres:** the broker logs in and then passes SQL through unread. Any role can run `ALTER ROLE current_user PASSWORD '…'` and choose a password of its own; we checked this on Postgres 16. That does not reveal your password, but it gives them one that works, if they can also reach the database directly, and locks you out. Block it with a database that only the broker can reach, or a login method that does not use role passwords. Roles that can create other logins are refused unless you pass `--allow-superuser`.

### Only advisory

| Rule | Why it is not enforced by cryptography |
|---|---|
| Expiry, rate, host, path and method limits | The broker enforces them. They hold as long as the broker machine does what its owner wants |
| `edit` compared with `view` | Both can decrypt. An invalid edit is rejected by every honest client; a modified client can show its own user whatever it likes |
| Rollback check in passphrase mode | The counter is a file next to the vault, and whoever replaces the vault can replace it too. In keychain mode it is in the keychain |
| First look at a team file | You pin what you see. If someone shows you an old but valid file the first time, you cannot tell until you see a newer one |
| Two versions of the truth | A manager can sign two different next entries and show each to different people. Whoever sees both notices the fork; nobody is told automatically. Key transparency solves this with a public log, which needs a server |
| Removal reaching a broker | A broker on another machine acts on a removal when it gets the new file, for example after `git pull` |
| The `.env` and pattern checks in the hook | `git commit --no-verify` skips any hook. Run `onceenv scan` in CI as well |

## Runtime server

`onceenv-server` is the only part that strangers can reach over the network. We assume that it will be broken into, so it holds nothing worth stealing: signed logs and ciphertexts, the same as in the git repo. The reviews of 24 and 25 December 2026 were done by the author's own tools and not by an outside expert.

| Attacker | What they try | Result | Tested by |
|---|---|---|---|
| Controls the server | Read values, add a member, swap projects, change history | They have no key, and clients check every signature | `TestServerDiskHasNoSecrets`, `TestHostileServer` |
| Has one machine's token | Get other keys, or write | Receives only the ciphertexts of its keys; cannot push | `TestMachineGetsOnlyItsKeys` |
| Recorded a request | Send it again, also after a restart or a crash | Each request works once | `TestReplay`, `TestKilledServer`, `TestHalfALineInTheNonceFile` |
| Stranger | Change a signed request; find out which projects exist | Refused, always with the same words | `FuzzRequest`, `TestEveryRefusalLooksTheSame` |
| Stranger, one computer | Stop the server with idle connections, unfinished uploads, a flood, or long log lines | Refused before the body is read. Limits per address, and for the log | `TestIdleConnections`, `TestUnfinishedUploadsFromAStranger`, `TestManyAddressesStayCheap`, `TestStrangersCannotFillTheDiskOrTheRecord` |
| A member of one project | Use up memory, uploads or processor time for all projects | Limits per member, project and address | `TestUnfinishedUploadsFromAMember`, `TestUnreadAnswersDoNotFillMemory`, `TestSlowPatterns` |
| Editor who expects to be removed | Fill the project so that no change fits | Removals fit even in a full project | `TestFullProjectCanStillRemovePeople` |
| Member without a name | Read without leaving a record | Always recorded. If the record cannot be written, nothing is given out | `TestNamelessMemberIsLogged`, `TestNoRecordNoFile` |

### Clusters, agents and the three connections

The hub answers HTTPS, gRPC and our own protocol with the same code, and each test named here runs over all three unless it says otherwise.

| Attacker | What they try | Result | Tested by |
|---|---|---|---|
| Recorded a Hello | Use it again, at another hub, or on another kind of connection | Refused | `TestHelloAttacks` |
| Stranger on the wire port | A length of 4 GB, unknown types, silence, one byte at a time, TLS without ML-KEM | The connection ends, and no memory is reserved | `TestWireReader`, `FuzzFrame` |
| Controls the hub | Change, leave out or invent a change | The agent keeps the Secrets it has | `FuzzApply`, `TestTampering` |
| Controls the hub | Show an agent an old state after it restarts | Refused: the agent keeps a note in its own cluster | `TestAgentDoesNotGoBack` |
| Controls the hub | Claim that a cluster is up to date | Reports are signed by the agent | `TestReports` |
| Controls the hub | Send a Secret to another place | Targets are signed. The agent also writes only in the namespaces of its installation | `TestAgentKeepsToItsSecrets` |
| Removed cluster | Keep an open connection | It ends with the removal | `TestRemovedWhileConnected` |
| Editor | Encrypt a value again and change it on the way, without a new version | Refused by everyone | tests in `internal/team` |
| Stranger with one IPv6 line | Take all places for connections from thousands of addresses | Limits also count a whole /48. Strangers wait in another room than clusters | `TestOneIPv6CustomerCannotTakeAllPlaces` |
| Stranger | Send large messages before anyone knows who they are | Over HTTPS and our own protocol, only a Hello of at most 64 KB is received first. gRPC cannot tell in advance, so there it is 576 KB for each of 64 places | `TestStrangersSendOnlyAHello` |
| A member's clusters | Ask for everything and never read the answer, or send huge reports | A limit in bytes for each project and address. The largest report goes first | `TestUnreadSyncsDoNotFillMemory`, `TestReportsOfOneProjectAreBounded` |
| A cluster with a wrong clock | Hide its later reports behind one from next year | Reports from the future are not kept | `TestReportFromTheFuture` |
| Controls the hub | Answer without pause, so that the agent floods its own Kubernetes | The agent sets the pace | `TestHubCannotMakeTheAgentBusy` |
| Manager | Overwrite the agent's own key with a target | Refused by the agent and the installer | `TestTargetCannotReplaceTheAgentsKey` |
| Repo you clone | Get production values from your laptop | Another environment never takes a value from your vault | `TestClusters` |

What remains there:

1. **Whoever is admin of a cluster, or may start pods in a namespace, can read its Secrets.** Use one namespace for each level of trust.
2. **`--allow-restart` is a powerful right.** With it, whoever takes over the agent can change what runs in that namespace. It is off unless you ask.
3. **A hub can hold back news.** `cluster status` shows when a cluster was last heard from, but nobody is told by themselves.
4. **A take-over by accident.** `--take-over` replaces a Secret that something else made.
5. **The SDKs keep the token in the memory of your program** to start again later. The variable is removed, so children do not inherit it.
6. **A load balancer that hides addresses.** If it replaces the caller's address by its own, all clusters on gRPC and our own protocol share one limit, and one stranger can use it up. Set it to keep the address (in Kubernetes: `externalTrafficPolicy: Local`).
7. **Whoever takes over the agent can make new Secrets in its namespaces**, and so also a login token for any service account there. Kubernetes has no finer right for this.
8. **While a cluster waits for its turn in a rollout,** an edit by hand is not put back, because the old value is no longer sent.
9. **On Windows** the SDKs are not tested. There, a program may also be found in the current folder before the PATH, so set `ONCEENV_BIN` to a full path.
10. **More code.** gRPC and protobuf are large libraries that now run in the hub and the agent.

### What remains for the server

1. **Availability.** Whoever controls the server can stop it. Many computers together can still flood it; that is a job for the network in front of it.
2. **An old answer.** A hostile server can hold back changes and show a version that was true once. A machine with `--cache` notices when an answer is older than its last one. A machine without it accepts everything newer than its token. `TestFrozenServer` records this.
3. **Workload identity is a check by the server, not encryption.** A thief with the token *and* the team file from git needs no server. `TestWorkloadIdentityIsOnlyTheServersCheck` records this.
4. **A removed machine keeps what it had.** Replace the keys at the provider.
5. **Names are visible.** The server, its operator and every machine can see key names, member names and policies.
6. **A full project** takes only removals until the operator raises its limit.
7. **`anyone_can_create`** lets a stranger fill the server's project limit with new identities. Leave it off unless something in front decides who may come in.

## Localhost UI

It listens on `127.0.0.1` on a random port, only while you use it (30 minutes idle at most). It checks the exact `Host` header, `Origin`, fetch metadata and JSON content type. The link has a one-time code after `#`, valid for 2 minutes, which browsers do not send to servers and which works once. The session token is held by the tab, not in a cookie, so other local ports cannot use it. The policy blocks inline scripts and all outside connections, and values are written as text, never as HTML. Another user of the same computer can connect to the port but has no token.

The app's window is a browser profile of its own, so extensions of your usual browser cannot read the page. A second start asks the running one for a window with a word from a private file. The page cannot name a folder to read: the system's own dialog asks you, or it is a project you already have.

Values are shown as dots, and only Copy fetches one. That helps against someone who looks at your screen. It does not help against someone who sits at your unlocked computer: they can copy too. Looking for `.env` files does not follow links and does not enter other repositories. `recent.json`, the order of your projects, is not encrypted, so it holds hashes and no folder names. `TestAttackFolders` and `TestImportMonorepo` cover this.

## Replacing a value everywhere

| Attacker | What they try | Result | Tested by |
|---|---|---|---|
| Member who has the leaked key | Store it in a project you share, and wait for you to replace it | Left out unless you choose it. You see who set it and how many can read it | `TestAttackPlantedValue` |
| Repo you clone | Point a service at another project through a link | Refused | `TestAttackLinkedService` |
| Member | Build values from values until memory is full | Refused above 4 MB | `TestAttackGrowingValues` |

What remains: onceenv cannot see whether a program still uses the old key, and it finds only places it knows. Until a replacement is finished, the vault holds both values; earlier values stay there for undo.

## Installing it

A secrets manager is a good target, so: one binary, few direct dependencies (gRPC and protobuf brought the most code), checksums in `go.sum`, no install scripts, CI actions pinned by commit, `govulncheck` in CI, publishing by short-lived identity with no stored tokens, a person approving each release, build provenance, and builds anyone can repeat. The one-line installer holds the checksum of the program, but whoever can change the script itself can do anything. This does not help against a malicious change that gets through review, or a compromised Go toolchain.

## Assumptions

Your OS and its random numbers are sound; Go's standard library, `age` and `x/crypto` are correct; at least one of X25519 and ML-KEM-768 holds (confidentiality), and at least one of Ed25519 and ML-DSA-65 holds (signatures); and people do compare fingerprints.
