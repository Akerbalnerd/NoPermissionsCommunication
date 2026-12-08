# LanChat

LanChat is a private chat app for people on the same local network: the same Wi-Fi or office network. There's no server, no account and no internet connection involved. Devices find each other on the network and talk directly.

It was built to work on **locked-down computers**, such as school or work laptops where you can't install anything, can't open a terminal and don't have admin rights.

- **Private:** everything sent over the network is encrypted with a passphrase your group shares. Devices with a different passphrase can't see you at all.
- **Group chats:** chat with one person or several. Only the people in a chat ever see it.
- **Works around firewalls:** if two devices can't connect directly, messages are relayed through a device that both of them can reach.
- **History that catches up:** chats are saved, encrypted, on each device. When you come back online, messages you missed are synced from the other people in the chat.

There are three versions. They all speak the same [protocol](protocol.md), so you can mix them freely in one group:

| Version | Use it on | Folder |
|---|---|---|
| **Python** (window app) | Windows laptops, including locked-down ones. Also runs on macOS and Linux. | [`windows-python/`](windows-python/) |
| **Rust** (terminal app) | macOS | [`macos/`](macos/) |
| PowerShell (HTML or terminal app) | Windows PCs where PowerShell scripts are allowed | [`windows/`](windows/) |

---

## 1. Before you start

- **Everyone must be on the same network**, for example the same Wi-Fi.
- **Agree on a passphrase** with your friends. Everyone types the same one. It's the key that encrypts everything, so pick something that can't be guessed.
- **Guest Wi-Fi often won't work.** Networks with "client isolation" (common on guest and public Wi-Fi) stop devices from talking to each other, and no app can get around that.

---

## 2. Set up on Windows (Python version)

This version needs nothing but Python, which most managed Windows laptops already have. It doesn't need pip, an installer, a terminal or admin rights.

### Get the file

You only need one file: **`windows-python/LanChat.pyw`**.

- **Easiest:** open [`windows-python/LanChat.pyw`](windows-python/LanChat.pyw) on GitHub and click the **Download raw file** button (the download arrow at the top right of the file view).
- **Or:** on the repository's main page, click **Code → Download ZIP**, then extract it.

Save it somewhere easy to find, such as your Documents folder.

### Start it

**Option A: open it in IDLE.** This works even on locked-down laptops.
1. Open the **Start menu** and search for **IDLE**. It's installed with Python, and may be listed as *"IDLE (Python 3.13)"*.
2. In IDLE, choose **File → Open…** and select `LanChat.pyw`. The code opens in an editor window.
3. Press **F5**, or choose **Run → Run Module**. The LanChat window opens.

Leave the IDLE windows open while you chat; you can minimise them. Closing IDLE also closes LanChat.

**Option B: double-click `LanChat.pyw`.** On computers that allow it, this opens LanChat directly with no console window. If it does nothing, opens a text editor, or shows a "blocked" message, use IDLE instead.

### Sign in

Enter a **username**, which is what others will see, and the group's **passphrase**, then press **Start**.

Leave **Accept incoming connections** unticked unless you have admin rights. Section 5 explains why.

---

## 3. Set up on macOS (Rust version)

You need to build it once, using a terminal.

1. Install Rust if you don't have it (see [rustup.rs](https://rustup.rs)):

   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```

2. Download this repository, then build the app from the `macos` folder:

   ```bash
   cd macos
   ```

   ```bash
   cargo build --release
   ```

3. Start it:

   ```bash
   ./target/release/lanchat
   ```

It asks for a username and the passphrase. The passphrase isn't shown as you type. The first time, macOS may ask whether to allow incoming network connections: choose **Allow**. That lets the Mac relay messages for locked-down laptops.

**Prefer a window?** The Python version also runs on a Mac:

```bash
python3 windows-python/LanChat.pyw
```

---

## 4. Using LanChat

### In the Python window

| To… | Do this |
|---|---|
| See who's around | Look at **Devices on this network**. Devices show up within about 10 seconds. *"via relay"* means a device is reached through another device. |
| Start a chat | Click one or more devices (click several for a group), then press **Start chat**. |
| Open a chat | Click it in the **Chats** list. *"(3 new)"* shows unread messages, and ● means someone in the chat is online. If no chat is open when a message or invite arrives, its chat opens automatically. |
| Send a message | Type in the box at the bottom and press **Enter**. |
| Add people | Open the chat, click the devices, then press **Add to this chat**. New members also receive the earlier messages. |
| Rename or leave a chat | Use **Rename** or **Leave** at the top right. A rename changes it for everyone. |
| Back up a chat | **Export…**. Save as `.lanchat` for an encrypted backup, or `.txt` for readable text. |
| Restore a backup | **Import…**. You need the passphrase the backup was made with. |
| Change the passphrase | **Change passphrase…** (see below) |
| Device not showing up | Type its IP address in **IP (if not found)** and press **Connect**. Find the IP with `/whoami` on that device. |
| Quit | **Quit LanChat**, or close the window. History is saved automatically. |

The **Activity** box shows what's happening: people coming online or going offline, and messages arriving in other chats. You can also type any of the commands below into the message box.

### In the Mac terminal app

Type commands that start with `/`. Anything else you type is sent to the open chat.

**Press Tab to complete:** command names, device names after `/chat` and `/add`, chat names after `/open`, and file paths after `/export` and `/import`. A grey hint shows the rest of a command as you type.

A typical session:

```text
/peers            → 1. Alice (connected)   2. Bob (via relay)
/chat 1 2         → starts a group chat with Alice and Bob
hello everyone!   → sends a message
/chats            → lists your chats with unread counts
/open 2           → switches to chat 2
/r                → jumps to the chat of the last message you received
```

**What you type always goes to the chat named in the prompt**, for example `[Alice, Bob] >`.
- **No chat open:** a message or invite that arrives opens its chat for you, so you can reply straight away.
- **A different chat open:** LanChat shows `(you are typing in '…'; type /r to reply in '…')`. Type `/r` to switch to the chat the message came from.

### Commands

| Command | What it does |
|---|---|
| `/peers` | List devices on the network, numbered |
| `/chat <n or name> …` | Start a private chat with one or more devices |
| `/add <n or name> …` | Add devices to the current chat |
| `/chats` | List your saved chats |
| `/open <n or name>` | Switch to a chat and show recent messages |
| `/reply` or `/r` | Switch to the chat of the last message you received |
| `/history [n]` | Show the last *n* messages (default 50) |
| `/rename <name>` | Rename the current chat for everyone |
| `/leave` | Leave the current chat and remove it from this device |
| `/close` | Close the current chat |
| `/connect <ip[:port]>` | Connect to a device by IP if it isn't found automatically |
| `/export <file> [plain]` | Back up the current chat: encrypted, or readable text with `plain` |
| `/import <file>` | Restore chats from an encrypted backup |
| `/passphrase` | Change the shared passphrase (Mac and Python versions) |
| `/whoami` | Show your name, ID, IP addresses and history folder |
| `/help` | Show the command list |
| `/quit` | Save and exit |

### Changing the passphrase

Use **Change passphrase…** in the Python window, or type `/passphrase` in the Mac app. You'll be asked for the current passphrase, then the new one twice. Your saved history is re-encrypted with the new passphrase straight away.

Everyone in the group needs to change to the same new passphrase. Until they do, devices with the old passphrase and devices with the new one can't see each other.

---

## 5. How it works

### Finding each other

Every 3 seconds, each device sends a small encrypted "hello" to the whole network (UDP port 47800). Devices with the same passphrase answer, then connect to each other over TCP port 47801. Devices with a different passphrase can't decrypt the hellos, so they ignore them.

### Locked-down laptops and the firewall

Normally Windows asks for an **administrator password** the first time a program wants to accept incoming connections. To avoid that, the Python version on Windows runs in **outgoing-only mode**:

- It never opens a port that waits for connections, so Windows never shows that prompt.
- It sends its hellos from a temporary port, and other devices reply straight to it. The firewall lets those replies in, because they answer something the laptop sent.
- It then connects out to the devices that answered. A connection works both ways once it's open, no matter who started it.

**One limit:** two outgoing-only laptops can't connect to each other directly, because neither accepts connections. They can still chat as long as at least one device that accepts connections is online, such as a Mac or a laptop with **Accept incoming connections** ticked. That device relays their messages automatically:

```text
Laptop A ──connects out──►  Mac  ◄──connects out── Laptop B
```

### Relaying and catching up

- **Relaying:** if a device has no direct connection to the person a message is for, it passes the message to the devices it is connected to. They forward it on (up to 8 hops), and duplicates are dropped.
- **Catching up:** every chat member keeps the full history. When two members reconnect, they compare notes and send each other anything that's missing. This is why it helps to include an always-on device, like the Mac, in group chats: it can fill in messages for laptops that were never online at the same time.

### Security

- **Encryption:** AES-256-CBC with HMAC-SHA256. The key is made from the passphrase with PBKDF2 (100,000 rounds).
- **Who can read what:** messages are protected from anyone without the passphrase. But everyone with the passphrase can technically decrypt anything they relay. The apps only show you chats you're in, but don't treat a chat as secret from the other people in your group.
- **On your device:** history is stored encrypted with the same passphrase.

---

## 6. Troubleshooting

| Problem | Try this |
|---|---|
| Devices don't show up | Check that everyone uses exactly the same passphrase and is on the same network. Then use **Connect** or `/connect <ip>` with the other device's IP. |
| "Ignoring LanChat device at … (different passphrase?)" | That device uses a different passphrase. Passphrases are case-sensitive. |
| Two Windows laptops can't reach each other | They're both outgoing-only. Start the Mac app, or any device that accepts connections, and keep it running. |
| "That passphrase doesn't unlock your saved history" | You typed a different passphrase from last time. Use the old one, or start fresh: the old history is kept as `history.dat.bak`. |
| Double-clicking `LanChat.pyw` does nothing | Open it in IDLE and press F5 (see section 2). |
| The Python app crashes | It shows the error and saves it to `%APPDATA%\LanChat\lanchat-error.txt`. Include that text when you report it. |
| Nothing works at all on a guest or public network | The network probably blocks devices from talking to each other. Use a different network. |

### Where history is stored

- **Windows:** `%APPDATA%\LanChat`
- **macOS:** `~/Library/Application Support/LanChat`
- **Linux:** `~/.local/share/lanchat`

Each device has a permanent random ID, so changing IP address doesn't matter.

---

## 7. Advanced options

Both the Mac and Python versions accept these options. The PowerShell version uses `-Name`-style spelling.

| Option | Meaning |
|---|---|
| `--name <name>` | Skip the username prompt |
| `--profile <folder>` | Use a different history folder |
| `--port <n>` | TCP port (default 47801; if it's busy, the next free one up to 47820 is used) |
| `--udp-port <n>` | Discovery port (default 47800) |
| `--no-listen` | Outgoing connections only (the default for the Python version on Windows) |
| `--listen` | Python only: accept incoming connections, even on Windows |
| `--connect <ip[:port]>` | Connect to a device at start |
| `--cli` | Python only: run the text version instead of the window |

Setting the `LANCHAT_PASS` environment variable skips the passphrase prompt.

---

## 8. The PowerShell version

The [`windows/`](windows/) folder has an earlier Windows version written in PowerShell, for PCs where PowerShell is allowed:

- **`LanChat.hta`:** an HTML window app.
- **`LanChat.vbs`:** opens the same app in your browser if `LanChat.hta` is blocked.
- **`chat.cmd`:** a terminal version.
- **`diagnostics.cmd`:** collects network details into `lanchat-diagnostics.txt` when something goes wrong.

It doesn't work where Group Policy blocks PowerShell or terminal programs, and it doesn't have the Python version's no-prompt outgoing-only mode or passphrase changing. Use the Python version on those machines.

`.github/workflows/windows-test.yml` tests the PowerShell version on real Windows PowerShell 5.1. You run it by hand from the Actions tab.
