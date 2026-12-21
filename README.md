<p align="center">
  <img src="docs/images/icon.png" width="96" alt="">
</p>

<h1 align="center">Token Vault</h1>

<p align="center">A Minecraft launcher for Windows that keeps your account away from the mods you run.</p>

<p align="center">
  <img src="docs/screenshots/15-home.png" width="820" alt="The home page: the last played instance, who is on your servers and every instance as a card">
</p>

Most stolen Minecraft accounts go the same way. Someone installs a mod that looks fine, the mod reads the sign-in
token the game keeps in memory (or the files other launchers save), and sends it off. Whoever receives it can play
as you, and with the right token, take the Microsoft account too.

Token Vault runs Minecraft and every mod inside a Windows sandbox and never hands the game your real sign-in. It
keeps that itself, encrypted, and does the parts of signing in that need it. You install mods the way you're used
to, press Play, and join servers from the normal multiplayer list.

It's an early release. Vanilla and Fabric are tested end to end on Windows, including online-mode servers. Quilt,
Forge and NeoForge work but are less tested.

## Getting started

1. Download [**TokenVault-Setup.exe**](../../releases/latest/download/TokenVault-Setup.exe) and open it. Windows
   SmartScreen may say it doesn't recognise the app. Choose **More info**, then **Run anyway**.
2. Press **Install**. It needs no administrator, adds Token Vault to the Start menu, and keeps itself up to date.
3. One page of setup: a one-time Windows approval for the sandbox, signing in with Microsoft in your browser, and
   whether to share anonymous statistics. Skip anything; it's all under **Settings** later.

After that you land on the home page, with all your instances in one place. Press Play on any of them. Minecraft, Java
and the mod loader download from Mojang and the loader's own servers the first time, and every file is checked against
the hash its publisher lists.

To add mods, open **Find mods**: it searches Modrinth for mods that fit that instance's Minecraft version and
loader, and installs what they need (Fabric API, for example) along with them. You can also drop `.jar` files or a
whole modpack onto the window. Modrinth (`.mrpack`), CurseForge, Prism and MultiMC exports and ordinary archives
all work, and each pack becomes its own instance with the right version and loader.

To play on a server, add it in Minecraft as usual (**Multiplayer → Add Server**) and join it. A small notification shows
where you joined, and Token Vault remembers the server. It shows up on the **Servers** tab and the home page with who's
online, and **Join** there starts the game straight into it ([details](docs/SERVERS.md)).

Handy extras: right-click an instance (or use **⋯** next to Play) to edit, duplicate, open its folder or delete it;
`Ctrl+H` goes home, `Ctrl+1`–`Ctrl+5` switch tabs, `Ctrl+N` makes a new instance, `Ctrl+F` searches, `F2` edits and
`Ctrl+,` opens the settings, `Ctrl+L` the log. Token Vault is dark by default; pick Light or Match Windows under **Settings → General**.

<p align="center">
  <img src="docs/screenshots/03-find-mods.png" width="410" alt="Find mods: popular Modrinth mods for the instance's version and loader">
  <img src="docs/screenshots/08-launching.png" width="410" alt="Launch progress while game files download">
</p>

## Share your mods with a friend

**To give them your mods:** select the instance, open the **Share** tab and press **Get a code**. Send the code to your
friend and keep Token Vault open until it says **Sent!**

**To get a friend's mods:** choose **Have a friend's code?** on the home page (or press Ctrl+V anywhere in Token Vault), look at what's
inside, press **Install**, then **Play now**. You get a new instance with the same mods, Minecraft version and loader.

- Sharing includes the mods you have turned on. You can add resource packs, shaders and mod settings with the switches on
  the **Share** tab; settings files that look private are left out, but check yours if you're unsure. Worlds, saved
  servers, launcher accounts and game controls are never included. Only share files you may redistribute.
- One code works for several friends and stays the same. After changing your mods, share again; friends select their
  instance and press **Check for update** while you're sharing. Their worlds, controls, edited settings and the mods they
  added carry over, and the old version stays in their list.
- Treat the code as private: anyone who has it can get your mods while you're sharing. **Stop sharing** ends it, and so
  does closing Token Vault.
- Transfers go through the public [Piping Server relay](https://github.com/nwtgck/piping-server) at ppng.io, encrypted
  and signed on your PC first. The relay sees connection addresses, timing and sizes, but not the code or the files. If
  the relay is down, sharing waits and reconnects. Mods that [Modrinth](https://modrinth.com) has are recognised by
  fingerprint, and your friend downloads those from there. Other mods come from your PC. Only accept codes from people
  you trust: mods are programs.

## Check a mod before you run it

Open the **Scan** tab and drop in a `.jar`, a modpack or a folder, or press **Scan everything installed** to check
every Token Vault instance plus the mod folders of other launchers on this PC (official launcher, Prism, MultiMC,
Modrinth App, CurseForge, ATLauncher, GDLauncher and others). Nothing is installed or run while scanning.

- Each file is read as data, never loaded. Token Vault looks for known Minecraft malware (such as fractureiser),
  code that reads your sign-in, browser or Discord data, Discord webhooks, downloaded or hidden code, persistence
  tricks and heavy obfuscation, and explains each finding in plain English with what to do about it.
- With Modrinth comparison on, files are matched against the releases their authors published. A file that claims
  to be a Modrinth mod but differs from the real release is flagged as a modified copy. Only file fingerprints and
  mod ids are sent.
- Every report lists files that need attention first, then changed, unknown and verified files. A clean scan
  can't guarantee a mod is safe.
- Token Vault remembers each instance's mods. If a mod file changes outside Token Vault, it warns you, and it
  checks again before every launch. Known malware blocks the launch. Suspicious files can be quarantined and
  restored later.

## How it protects you

**The game gets a stand-in.** Minecraft starts with a random token that only works against Token Vault itself.
If a mod steals it, it's useless. When the game needs your profile, skin or chat key, it asks Token Vault, which
answers a short fixed list of requests and refuses the rest, including name and skin changes.

**Token Vault does the server sign-in.** The game connects to Token Vault, which signs in to the real server and
passes the game traffic through. The secret that ties a sign-in to one connection is made and kept by Token Vault,
so a mod never gets a sign-in it can keep and use later. Only the game's own process can use these connections, one at
a time. Every join shows a notification and is kept under **Settings → Activity**.

**The sandbox.** Minecraft runs in an AppContainer, the same kind of Windows sandbox browsers and Store apps use.
It can't open your documents, your browser's data or other launchers' saved sign-ins, can't read Token Vault's
memory, and by default can't read your clipboard.

**Your saved sign-in** is encrypted with a key held by your PC's TPM chip and Windows. A copy of the file is useless
on another computer, and signing out destroys the key. On a PC without a TPM, Windows' own encryption (DPAPI) is
used instead, which someone with your Windows password could open.

The details, including the threat model and the cryptography, are in [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md).

## What it can't do

Be clear about these before trusting it with an account you care about.

- **A bad mod can join a server as you while you play.** Joins aren't confirmed, so watch for a notification you didn't
  expect and press **Disconnect**. That also stops further joins until you restart the game.
- **While you're on a server, a bad mod is in control of that connection.** It can chat, trade, give items away or
  quietly hand the connection to someone else, who plays as you there until you disconnect. Anything done in that
  time can stick. If something looks wrong, press **Disconnect** at the top of Token Vault. What a mod can't do is
  sign in as you later.
- **Signed chat.** On Minecraft 1.19 and newer, the game needs a chat-signing key, and a mod can copy it and sign
  chat as you for about two days. Turn signed chat off under **Settings → Advanced** if your servers don't require it.
- **Servers you join** are trusted to be what they say. A malicious one can pass your sign-in on to a different server.
- **Malware already on your PC** that runs as you (outside the sandbox) can read whatever you can.
- **Other launchers** don't protect you. Play these mods in Token Vault.
- **Realms and server transfers** don't work, since both need the game to sign in by itself.
- **Signing out doesn't cancel the sign-in at Microsoft.** To do that, remove the app at
  [account.live.com/consent/Manage](https://account.live.com/consent/Manage).

## Updates and privacy

Token Vault checks this repository's releases when it starts and every few hours. A new version downloads in the
background and is installed only if it carries Token Vault's release signature. It runs the next time you open the
app. You can turn this off in **Settings**.

Usage statistics are off unless you say yes during setup or in **Settings**. If you do, Token Vault sends anonymous
events to PostHog: app and Windows version, which Minecraft version and loader you launch, and whether launches and
joins work. Never your account, servers, mods or files. Searching Modrinth sends what you type, plus the instance's
Minecraft version and loader, to Modrinth.

Your settings and saved sign-in live in `%LOCALAPPDATA%\TokenVault\Data`. Games, instances and mods live in
`C:\TokenVault`. To uninstall, use Windows **Settings → Apps → Installed apps**; it asks whether to delete your worlds
and saved sign-in too, and keeps them unless you say yes. To also remove the sandbox's network exemption,
run `CheckNetIsolation LoopbackExempt -d -n=TokenVault.MinecraftSandbox` as administrator.

## Building

You need the .NET 8 SDK on Windows.

```powershell
dotnet build TokenVault.sln -c Release
dotnet run --project tests/TokenVault.Tests -c Release
./scripts/Build.ps1        # tests, then a single-file exe in artifacts/TokenVault and its installer
```

| Project | What's in it |
|---|---|
| `TokenVault.App` | The window: instances, play, mods, servers, protection and settings, first-run setup |
| `TokenVault.Vault` | Microsoft sign-in, encrypted storage, the local API, the server login broker, updates |
| `TokenVault.Launcher` | Game installer, sandbox, folder permissions |
| `TokenVault.Packs` | Modpack and archive import, Modrinth search and install |
| `TokenVault.Core` | Settings, Minecraft protocol and crypto, envelope encryption |

Screenshots in `docs/screenshots` are taken by CI, which runs the real app on Windows and clicks through it.

## More

- [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md): design, threat model and analysis
- [docs/SCANNER.md](docs/SCANNER.md): how the mod scanner works and what it can miss
- [docs/ALLOWLIST.md](docs/ALLOWLIST.md): exactly which account requests the game may make
- [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md): manual checks before a release
- [docs/VALIDATION.md](docs/VALIDATION.md): what has been tested, and how

MIT licensed. Not affiliated with Mojang or Microsoft. No Mojang, Microsoft, Fabric or Java files are included;
they're downloaded from their publishers.
