# LanChat

Private peer-to-peer terminal chat for a single local network. No server, no install, no admin rights.

- On start it asks for your **username** and a shared **passphrase**, then finds other LanChat devices on the network.
- `/peers` lists them. `/chat 1 2` opens a private chat with one or more of them. `/add` brings more people into the current chat.
- Chats are private. Only members see them, and they never appear on any public list.
- Everything on the wire is encrypted with the passphrase (AES-256-CBC + HMAC-SHA256, PBKDF2 key). Devices with a different passphrase can't see you.
- If two devices can't connect directly, for example because of a firewall, messages are **relayed** through any device both can reach.
- **History** is saved encrypted on each device. Every chat member acts as a backup: when someone comes back online, missed messages sync automatically. IP changes don't matter, because each install has a permanent random ID.
- `/export` and `/import` give you a manual backup file.

The Windows (PowerShell) and macOS (Rust) versions speak the same protocol ([protocol.md](protocol.md)) and can be mixed freely.

## Windows (restricted laptop)

Download the repo (**Code → Download ZIP** on GitHub), extract it, open the `windows` folder and double-click **`chat.cmd`**.

`chat.cmd` reads `chat.ps1` into memory and runs it. This works even when running script files is blocked by execution policy, including when IT sets that policy (where `-ExecutionPolicy Bypass` is ignored). It needs no admin rights and no `Unblock-File`.

**If double-clicking `.cmd` files is blocked too,** open PowerShell (Start menu → type *PowerShell*), and paste these two lines:

```
cd "$HOME\Downloads\NoPermissionsCommunication-main\windows"   # adjust to where you extracted it
& ([scriptblock]::Create((Get-Content .\chat.ps1 -Raw)))
```

Use the same lines with `diagnostics.ps1` to run the diagnostics. You can add options after it, for example `-Name bob`.

If Windows Firewall shows a prompt and you have no admin rights, press **Cancel**. LanChat still works by making outgoing connections.

History is stored in `%APPDATA%\LanChat`. If that folder isn't writable, use `chat.cmd -ProfileDir C:\some\writable\folder`.

### Windows with a window instead of a terminal (HTML page)

A plain `.html` file opened in a browser can't do this on its own: browsers don't let web pages open the network sockets needed to find other devices and connect to them. So the HTML page is a front end for the same PowerShell engine. PowerShell runs a tiny web server on `127.0.0.1` (this computer only, never visible on the network) and the page talks to it. The chat itself and the protocol are unchanged, so the page chats with Windows terminal users and Mac users.

Two ways to open it, both from the `windows` folder:

- **`LanChat.hta`**: double-click it. It opens its own window (no console, no browser). It uses `mshta.exe`, built into Windows, and the old Internet Explorer engine. Some IT departments block `mshta`; if nothing happens, or you see an error, use the next option.
- **`chat-web.cmd`**: double-click it. It starts LanChat and opens the chat page in your normal browser (Edge or Chrome). Keep its console window open while chatting; closing it stops LanChat. If the browser doesn't open, copy the `http://127.0.0.1:...` address it prints into the browser.

If `.cmd` files are blocked too, paste these lines into PowerShell:

```
cd "$HOME\Downloads\NoPermissionsCommunication-main\windows"
& ([scriptblock]::Create((Get-Content .\chat.ps1 -Raw))) -Web
```

On the page:
- Enter your username and the shared passphrase.
- Tick devices under **Devices on this network** and press **Start chat** (tick several for a group chat).
- Click a chat on the left to open it, and type at the bottom.
- The grey box shows status messages. You can type any `/command` there as well.
- **Quit LanChat** stops it. Closing the browser tab also stops it, after about 3 minutes.

## macOS

```
cd macos
cargo build --release
./target/release/lanchat
```

On first run, macOS may ask whether to allow incoming network connections. Choose **Allow**. History is stored in `~/Library/Application Support/LanChat`.

## Commands

| Command | |
|---|---|
| `/peers` | list devices on the network (numbered) |
| `/chat <n\|name> ...` | start a private chat with one or more peers |
| `/add <n\|name> ...` | add peers to the current chat |
| `/chats`, `/open <n>` | list your saved chats / switch to one |
| `/history [n]` | show the last n messages |
| `/rename <name>` | rename the current chat (for everyone) |
| `/leave` | leave the current chat |
| `/close` | deselect the current chat |
| `/connect <ip[:port]>` | connect manually if discovery is blocked |
| `/export <file> [plain]` | back up the current chat (encrypted, or readable text) |
| `/import <file>` | restore chats from an encrypted backup (same passphrase) |
| `/whoami`, `/quit` | |

Anything else you type is sent to the current chat.

Options (both versions; Windows uses `-Name`-style flags, macOS uses `--name`-style flags):
- name: skip the username prompt
- profile dir: use a different history folder
- port: change the TCP port (default 47801)
- UDP port: change the discovery port (default 47800)
- no-listen: outgoing connections only
- connect: connect to an `ip[:port]` at start

Set the `LANCHAT_PASS` environment variable to skip the passphrase prompt.

## Ports

- UDP 47800: discovery broadcast.
- TCP 47801: chat connections. If that port is busy, LanChat tries the next ones up to 47820.

All devices must be on the same subnet. Guest Wi-Fi with "client isolation" blocks device-to-device traffic entirely.

## Tests to run on the restricted Windows laptop

Run these in order and note the output. Steps 1 and 2 need only the laptop.

1. **Diagnostics.** Double-click `diagnostics.cmd`. It saves `lanchat-diagnostics.txt`; send me its contents. These lines matter most:
   - `Language mode` must be `FullLanguage`. If it says `ConstrainedLanguage`, scripts are locked down and LanChat cannot run.
   - `.NET Framework`
   - `UDP 47800 bind`, `UDP broadcast loopback` and `TCP 47801 listen`
   - `Profile folder`
2. **Start-up check.** Run `chat.cmd`. Enter a name and a passphrase, type `/whoami`, then `/quit`. Check that it starts without red errors and prints "History saved. Bye!".
3. **Discovery, Mac → Windows.** Start `lanchat` on the Mac. Then on the laptop, in a cmd window in the `windows` folder, run:
   ```
   diagnostics.cmd -Listen -Target <mac-ip>
   ```
   Find `<mac-ip>` with `/whoami` on the Mac. This shows whether broadcasts reach the laptop and whether the laptop can open a connection to the Mac.
4. **Chat.** Run LanChat on both machines with the same passphrase:
   - Each side should list the other within about 10 seconds.
   - Start `/chat 1` from the laptop and send messages both ways.
   - Repeat, starting the chat from the Mac.
5. **If they don't see each other:** on the laptop, type `/connect <mac-ip>`. If that works, discovery is blocked but direct connections are fine.
6. **Group and relay.** Do this if you have a third device or a second Mac terminal (`--port 47802 --profile /tmp/x`):
   - Make a 3-person chat with `/chat 1 2`.
   - Try `/add`.
7. **History and sync.**
   - Close LanChat on the laptop.
   - Send a few messages from the Mac to that chat.
   - Reopen LanChat on the laptop. The missed messages should arrive and `/chats` should show them as unread.
8. **Backup.**
   - On the laptop, `/open 1`, then `/export backup.dat` (saved in the folder you started from).
   - Copy the file to the Mac and `/import` it there.
9. **HTML page.**
   - Double-click `LanChat.hta`. Does a LanChat window appear with the username/passphrase form? If it shows an error or nothing happens, tell me what you see.
   - Then try `chat-web.cmd`. Does the page open in your browser, and can you chat with the Mac from it?

## Tested

`.github/workflows/windows-test.yml` (run manually from the Actions tab) runs the Windows version on real Windows PowerShell 5.1. It blocks scripts with a Group Policy setting first, to check that the launchers still work.
