# LanChat wire protocol (v1)

All clients (`windows/chat.ps1`, `windows-python/LanChat.pyw` and `macos/` Rust) implement exactly this spec.

## Ports
- UDP **47800** – discovery (broadcast + unicast replies)
- TCP **47801** – links between peers (falls back to 47802…47820 if busy)

## Crypto (shared passphrase)
- `dk = PBKDF2-HMAC-SHA256(password = UTF-8 passphrase, salt = "LanChat/v1", iterations = 100000, length = 64)`
- `encKey = dk[0..32]`, `macKey = dk[32..64]`
- **seal(plaintext)** = `base64( IV(16 random) ‖ AES-256-CBC-PKCS7(encKey, IV, plaintext) ‖ HMAC-SHA256(macKey, IV ‖ ciphertext) )`
  (standard base64 with padding)
- **open** rejects anything whose HMAC does not verify. Wrong passphrase ⇒ silently ignored.
- Plaintext is always UTF-8 JSON.

## Framing
- UDP datagram: ASCII `LC1:` + seal(json)
- TCP: one `seal(json)` per line, terminated by `\n`

## Common frame fields
| field | meaning |
|---|---|
| `v` | 1 |
| `t` | frame type |
| `mid` | 32 hex chars random, unique per frame (dedupe) |
| `from` | sender node id (32 lowercase hex, persistent per install) |
| `fname` | sender display name |
| `ts` | unix ms |
| `to` | (routed frames only) destination node id |
| `ttl` | (routed frames only) hop budget, starts at 8 |

## Discovery (UDP)
`HELLO {port, reply}` – `port` = TCP listen port or 0 if not listening.
Every 3 s each node broadcasts `HELLO reply=true` to 255.255.255.255 and every interface's
subnet broadcast. A receiver answers with a unicast `HELLO reply=false` to the sender's
address/port (≤ 1 per second per source). Unicast replies to a broadcast pass the Windows
firewall even when inbound connections are blocked.

## Links (TCP)
- After connecting, **both** sides immediately send `LINK {port}`. A connection whose first
  line can't be opened (wrong passphrase) is closed. Self-links are closed.
- `ROSTER {peers:[{id,name,ip,port,age}]}` is sent on every link every 3 s and right after LINK.
  It lists peers the sender can currently reach (direct link or fresh roster entry) except the
  recipient. `age` = ms since the sender last had evidence of that peer. A peer is *reachable*
  if directly linked or seen in a roster within 12 s.
- Links with no traffic for 20 s are dropped.
- Dial rule: dial a discovered peer (port>0) if not linked and (myId < peerId, or I am not
  listening, or the peer has been known > 6 s without a link). Back-off 5 s doubling to 60 s.
  Duplicate links are allowed; the lowest connection is used for sending.

## Routing / relay
Frames with `to`: if a direct link to `to` exists send there, otherwise flood to all links.
A node receiving a frame for someone else drops it if `mid` was seen, else decrements `ttl`
and forwards the same way (excluding the incoming link). All received `mid`s are remembered
10 min. This is what lets a node that can't accept connections talk through one that can.

## Chats (all routed, sent to each member individually; never broadcast/listed)
Chat object: `{id, name, members:[{id,name}], mver}` – `mver` = ms timestamp of last
membership/name change. Message object: `{id, from, name, ts, text}`.

| type | fields | handling |
|---|---|---|
| `CHAT` | `chat` | invite / membership or name change. Adopt if unknown (and I'm a member) or `mver` newer. |
| `MSG` | `chat` (id), `msg` | store + display if new. Unknown chat ⇒ create placeholder (mver 0) and send `SYNC` to sender. |
| `SYNC` | `chat` (object), `have` (msg ids, ≤500 newest) | merge meta; reply `SYNC_DATA` with messages not in `have` (≤500 newest, chunks of 200) if any, or if own `mver` is newer. |
| `SYNC_DATA` | `chat` (object), `msgs` | merge meta and messages. |

When a peer becomes reachable, each node sends `SYNC` for every chat that peer is a member
of — this delivers messages written while someone was offline and invites they missed.
Leaving: remove self, bump `mver`, send `CHAT` to remaining members, keep a tombstone
`{id, mver}` so stale syncs don't re-add you (a newer invite does).

## Local storage
Profile dir: Windows `%APPDATA%\LanChat`, macOS `~/Library/Application Support/LanChat`.
- `profile.json` (plain): `{"id": "...", "name": "..."}`
- `history.dat`: `seal(json)` of `{"v":1,"chats":[{id,name,members,mver,msgs:[...]}],"left":[{id,mver}]}`
- `/export` files use the same format as `history.dat` (portable between OSes); keep ≤2000 msgs per chat.
