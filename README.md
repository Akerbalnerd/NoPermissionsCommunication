# LanChat

Private peer-to-peer terminal chat for a single local network. No server, no install, no admin rights.

- On start it asks for your **username** and a shared **passphrase**, then finds other LanChat devices on the network.
- `/peers` lists them. `/chat 1 2` opens a private chat with one or more of them. `/add` brings more people into the current chat.
- Chats are private. Only members see them, and they never appear on any public list.
- Everything on the wire is encrypted with the passphrase (AES-256-CBC + HMAC-SHA256, PBKDF2 key). Devices with a different passphrase can't see you.
- If two devices can't connect directly, for example because of a firewall, messages are **relayed** through any device both can reach.
- **History** is saved encrypted on each device. Every chat member acts as a backup: when someone comes back online, missed messages sync automatically. IP changes don't matter, because each install has a permanent random ID.
- `/export` and `/import` give you a manual backup file.

The Windows (PowerShell), Windows (Python) and macOS (Rust) versions speak the same protocol ([protocol.md](protocol.md)) and can be mixed freely.

## Windows (restricted laptop): HTML app, no terminal

Download the repo (**Code → Download ZIP** on GitHub), extract it, open the `windows` folder and double-click **`LanChat.hta`**.

A LanChat window opens: enter a username and the shared passphrase, then:
- Tick devices under **Devices on this network** and press **Start chat** (tick several for a group chat).
- Click a chat on the left to open it, and type at the bottom. **Add to this chat**, **Rename** and **Leave** manage the chat.
- **Quit LanChat** (or closing the window) stops it.

No terminal or console window is used, and no admin rights are needed.

**How it works.** A plain `.html` file in a browser can't do this alone, because browsers don't let pages open the network sockets needed to find and connect to other devices. So the HTML app is a front end for a small engine (`chat.ps1`) that `LanChat.hta` starts invisibly in the background. The engine shows the page through a private web server on `127.0.0.1`. Only this computer can reach that server, and every request must carry a random key. The engine reads `chat.ps1` into memory, so it works even when IT blocks script files. The protocol is the same, so the HTML app chats with Mac users.

**If `LanChat.hta` is blocked** (nothing happens, or a "blocked by your administrator" message), double-click **`LanChat.vbs`** instead. It starts the same engine invisibly and opens LanChat in your normal browser (Edge or Chrome). `chat-web.cmd` does the same thing, with only a brief flash of a window. In the browser, use **Quit LanChat** to stop it. If you just close the tab, it stops by itself after about 3 minutes.

If something goes wrong at start-up, LanChat shows an error dialog. Send me its text.

If Windows Firewall shows a prompt and you have no admin rights, press **Cancel**. LanChat still works by making outgoing connections.

History is stored in `%APPDATA%\LanChat`.

<details><summary>Terminal version (optional)</summary>

`chat.cmd` runs the same app as a text chat in a console window, using the commands below.

</details>

## Windows (restricted laptop): Python version (recommended)

Use this version if Group Policy blocks PowerShell, `cmd` or other terminal programs. `windows-python/LanChat.pyw` is a single file that only uses Python's standard library (tkinter for the window, a built-in AES implementation). It needs no pip, no install, no terminal and no admin rights, and it speaks the same protocol as the macOS app. `.pyw` files run with `pythonw.exe`, which is a normal windowed program, not a console.

1. Copy `windows-python/LanChat.pyw` onto the laptop.
2. Double-click it. A LanChat window opens. `.pyw` files run without a console window.
3. **If double-clicking does nothing or opens a text editor:** open **IDLE** (it comes with Python and is in the Start menu), use **File → Open** to open `LanChat.pyw`, then press **F5**.
4. Enter a username and the shared passphrase, then:
   - Click devices under **Devices on this network**, then press **Start chat**. Select several for a group chat.
   - Click a chat in the **Chats** list to open it, then type at the bottom and press Enter.
   - **Add to this chat**, **Rename**, **Leave** and **Export…** manage the current chat. **Import…** restores a backup.
   - If the Mac isn't found, type its IP (from `/whoami` on the Mac) in **IP (if not found)** and press **Connect**.
   - You can also type any of the `/commands` below into the message box.

**No firewall prompt.** On Windows, LanChat runs in *outgoing-only* mode by default. It never opens a listening port, so Windows never shows the "Allow access on public and private networks" prompt that needs an administrator password. It finds other devices by sending them HELLO packets and reading their replies, which the firewall always allows, and then it connects out to them. This has one limit: two outgoing-only laptops can't connect to each other directly. They can still chat as long as one device that accepts connections, such as the Mac, is online, because it relays their messages. If you have admin rights, tick **Accept incoming connections** on the sign-in screen, or start it with `--listen`.

If LanChat crashes, it shows the error and saves it to `%APPDATA%\LanChat\lanchat-error.txt`.

History is stored encrypted in `%APPDATA%\LanChat`. `python LanChat.pyw --cli` gives a text version that works like the macOS app.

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

Everything is done by double-clicking files in the `windows` folder. No terminal is needed. Note what you see at each step.

1. **Start.** Double-click `LanChat.hta`.
   - Does a LanChat window appear with *Username* and *Passphrase* boxes?
   - If you see an error message, or nothing happens within 30 seconds, send me exactly what you see. Then try `LanChat.vbs`, which should open LanChat in your browser.
2. **Sign in.** Enter a name and a passphrase. The grey box should show "Hi <name>! Your IP(s): ...". Send me that line.
3. **Find the Mac.** Start `lanchat` on the Mac with the same passphrase.
   - Within about 10 seconds the Mac should appear under **Devices on this network** in the HTML app.
   - The laptop should appear in the Mac's `/peers`.
4. **If they don't see each other:** in the app, type the Mac's IP (from `/whoami` on the Mac) in the *IP (if not found)* box under the device list, then press **Connect**. If that works, discovery broadcasts are blocked but direct connections are fine.
5. **Chat.**
   - Tick the Mac, press **Start chat**, and send messages both ways. Try emoji and accented letters too.
   - Then start a chat from the Mac with `/chat 1`. It should appear in the app's chat list.
6. **Group.** If you have a third device, tick two devices and press **Start chat**, or use **Add to this chat**.
7. **History and sync.**
   - Press **Quit LanChat**.
   - Send a few messages from the Mac to that chat.
   - Start `LanChat.hta` again, using the same passphrase. The missed messages should appear, with an unread count on the chat.
8. **If something fails,** double-click `diagnostics.cmd` (it briefly uses a console window). It saves `lanchat-diagnostics.txt` next to it; send me its contents.

## Tested

`.github/workflows/windows-test.yml` (run manually from the Actions tab) runs the Windows version on real Windows PowerShell 5.1. It blocks scripts with a Group Policy setting first, to check that the launchers still work. It also tests the HTML app's engine (`chat-web.cmd`, hidden) by chatting with a terminal node, and checks that `LanChat.hta` starts it.
