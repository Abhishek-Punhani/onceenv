# How clusters and programs talk to the hub

There are three ways to connect. They carry the same messages ([hub.proto](proto/onceenv/v1/hub.proto)) and the hub treats them the same.

| | Address | Use it when |
|---|---|---|
| `https` | the hub's own address | Always works, also through a proxy or in a network that allows only web traffic. The default |
| `grpc` | `grpc://host:9443` | Your company already runs gRPC and has tools for it |
| `wire` | `wire://host:9444` | You want the smallest one. Our own messages inside TLS 1.3 |

**You lose no protection with any of them.** Values are encrypted on a laptop for the cluster that may read them, and every change is signed, before a connection is involved. The connection adds a second layer against someone on the network.

Turn the last two on in the hub's settings with `grpc_listen` and `wire_listen`. They need the hub's own certificate. A load balancer in front must pass them through without opening them.

## What is said

```
agent                                   hub
  │  TLS 1.3, X25519 + ML-KEM-768        │
  │ ───────────────────────────────────► │
  │  Hello: who I am, what I have (412)  │   checks the signature, the time, and
  │ ───────────────────────────────────► │   that this Hello was never used before
  │  Changes: entries 413 to 415         │
  │ ◄─────────────────────────────────── │
  │  Report: "I have 415, app is fine"   │   signed by the agent, kept as it is
  │ ───────────────────────────────────► │
  │  Ping, when nothing else is said     │
  │ ◄──────────────────────────────────► │
```

- **Hello** is signed with the member's key. The signature covers the hub's address, the kind of connection, the project, the time and a number that is used once. So it cannot be used again, at another hub, or on another connection.
- **Changes** has the signed entries that the client lacks, and only those ciphertexts that this member may open. The client checks every signature itself, and refuses a history that is older than the one it has.
- **Report** is signed by the agent. A person's laptop checks that signature, so a hacked hub cannot claim that a cluster is up to date.
- **Error** has a code. When the hub refuses, it does not say why; the reason is in its own log.

People *write* changes over HTTPS only (`PUT /v1/projects/…`). One door for changes is easier to guard than three.

## The wire protocol

One message is a frame:

| Bytes | Content |
|---|---|
| 4 | Length of the content, most significant byte first |
| 1 | Type: 1 Hello, 2 Changes, 3 Report, 4 Ping, 5 Error |
| length | The message as protobuf. Empty for Ping |

Rules:

1. TLS 1.3 only, with X25519MLKEM768 only, and the ALPN name `onceenv/1`. We did not invent any encryption.
2. The client speaks first, with one Hello, within 10 seconds. The hub receives nothing else, and no larger message, before it has accepted the Hello.
3. A client may send types 1, 3 and 4. A hub may send types 2, 4 and 5. Any other type ends the connection.
4. The length is checked before the content is read, and a large length reserves no memory. Limits: Hello 64 KB, Report 512 KB, Changes 32 MB, Error 1 KB, Ping 0.
5. The hub pings every 25 seconds. After 75 seconds of silence, either side gives up.
6. A connection lives for at most one hour. Then the agent connects again and proves anew who it is.

## gRPC

The service is `onceenv.v1.Hub`, with one method, `Sync`, a stream in both directions. TLS is as above.

## HTTPS

`POST /v2/sync` with a `Poll` message (`application/x-protobuf`). The Hello must come first in it, because the hub checks it before it receives the rest. The hub waits up to 20 seconds for something new, then answers with `Changes`. Every request has its own signed Hello. Here TLS 1.3 also prefers the hybrid key exchange, but accepts one without ML-KEM, because a proxy or an older program may not have it. Values are protected by the lattice encryption inside in any case.

## The SDKs

The Python and Node SDKs do not speak to the hub. They start the `onceenv` program and talk to it over a pipe, with protobuf messages ([sdk.proto](proto/onceenv/v1/sdk.proto)), each with its length in front as a varint. So there is one implementation of the cryptography to review and to fix, and no port on the computer that another program could reach.

After a change to a `.proto` file, run `tools/generate.sh`.
