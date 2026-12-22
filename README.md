<p align="center">
  <img src="docs/images/icon.png" width="96" alt="">
</p>

<h1 align="center">Token Vault</h1>

<p align="center"><b>The unrattable Minecraft launcher.</b><br>Mods never get your login, so they can't steal it.</p>

<p align="center">
  <a href="../../releases/latest/download/TokenVault-Setup.exe"><b>Download for Windows</b></a>
</p>

<p align="center">
  <img src="docs/screenshots/15-home.png" width="820" alt="Token Vault's home page with instances and servers">
</p>

## How it works

A normal launcher gives Minecraft your login token. Every mod can read it, and a rat sends it to someone who logs in as
you. Token Vault does this instead:

- **Fake token.** Minecraft gets a made-up token. Mojang doesn't know it, so it's useless to whoever steals it.
- **Token Vault logs in for you.** When you join a server, Token Vault does the login itself and tells you where you
  joined. The real token never enters the game.
- **Sandbox.** Minecraft and its mods can't open your documents, browser passwords or other launchers' logins.
- **Mod scanner.** Mods are checked before every launch, and known malware is blocked. Kind of overkill, since a mod
  can't get your token anyway, but it's there nonetheless.

## Install

1. Run [TokenVault-Setup.exe](../../releases/latest/download/TokenVault-Setup.exe). If SmartScreen appears, choose
   **More info → Run anyway**.
2. Approve the sandbox (once) and sign in with Microsoft.
3. Press **Play**.

Vanilla and Fabric are the best tested. Quilt, Forge and NeoForge work too.

## Features

- Install mods from Modrinth, with the other mods they need
- Drop in `.jar` files or modpacks from Modrinth, CurseForge, Prism and MultiMC
- Send your mods and configs to your friends easily with just a code
- See who's online on your servers and join in one click
- Scan any mod, or every launcher on your PC

## What it can't stop

A bad mod can't take your login, but **while the game is open** it can:

- join servers, chat and trade as you (on the open minecraft window on your pc). Press **Disconnect** in Token
  Vault to end it and block new joins until you restart the game.
- copy your chat-signing key (1.19+), which works for about two days. You can turn signed chat off in
  **Settings → Advanced**.
- change files in the instances you've played, including worlds and mods.

Token Vault also can't help with malware that runs outside it. Never double-click a mod's `.jar` or run a mod's
"installer". A clean scan doesn't prove a mod is safe.

Realms and server transfers don't work.

## Privacy

- Your login is stored encrypted on your PC.
- Anonymous statistics are off unless you turn them on. They never include your account, servers, mods or files.
- The scanner sends file fingerprints and mod IDs to Modrinth, never the files. You can turn this off.
- Shared mods are encrypted on your PC, then sent through the public relay ppng.io.
- Updates install automatically, and only if they're signed by Token Vault. You can turn this off.

## Build it yourself

Needs Windows and the .NET 8 SDK.

```powershell
dotnet build TokenVault.sln -c Release
dotnet run --project tests/TokenVault.Tests -c Release
```

`./scripts/Build.ps1` runs the tests and builds the installer.

## Docs

[Security design](docs/CRYPTOGRAPHY.md) · [Scanner](docs/SCANNER.md) · [Servers](docs/SERVERS.md) ·
[What the game may ask for](docs/ALLOWLIST.md) · [What's been tested](docs/VALIDATION.md)

MIT licensed. Not affiliated with Mojang or Microsoft.
