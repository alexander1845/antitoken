# Mod scanner

The scanner checks `.jar` files, modpacks (`.mrpack`, CurseForge zips) and mod folders before they run. The code is
in `src/TokenVault.Packs/Scanner/` and the screen is `src/TokenVault.App/ScannerView.xaml`.

## What happens to a file

1. **Read, never run.** The jar is opened as a zip and each class file's constant pool is parsed
   (`ClassFile.cs`). Nothing is loaded into a JVM, and nothing is extracted to disk. Nested jars are followed
   up to three levels. Every read has a limit: 768 MiB in total, 80,000 entries, 8 MiB per class and
   128 MiB per nested jar. A file that goes over a limit is reported as incomplete rather than clean.
2. **Signals.** `JarAnalyzer.cs` records what the code can do: open connections, upload, start processes,
   load or decode code, read the session token (Mojang, intermediary and SRG names), read browser, Discord,
   launcher or wallet files, take screenshots, log keys, use native code, and so on. It also records
   suspicious strings (webhooks, paste and file-drop hosts, tunnels, bare IP addresses, shell commands,
   persistence names) and signs of obfuscation (short names, invokedynamic bootstraps, missing source files,
   encrypted blobs, classes disguised as resources).
3. **Rules.** `ScanRules.cs` combines signals into findings. A single ability, like going online, is only a note;
   a combination, like reading the sign-in token *and* going online, is a high-severity finding. Generic
   abilities inside well-known libraries (Netty, OkHttp, Gson and others) are ignored, but specific indicators
   still count there.
4. **Known malware.** `ThreatIntel.cs` holds published indicators for fractureiser (file hashes, hosts, the
   `dev/neko` packages, persistence names and the injected `_` + 32 hex loader method), checked against every
   level of nested jars.
5. **Provenance.** With Modrinth comparison on, the SHA-512 of each file is looked up on Modrinth. A match is
   *Verified*. If a file says it is a Modrinth project but doesn't match any release, the published file is
   downloaded from `cdn.modrinth.com` (hash-checked) and compared class by class, to report added, changed and
   removed classes. Only fingerprints and mod ids are sent to Modrinth.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| Verified | Identical to a release on Modrinth, nothing suspicious inside |
| Trusted by you | You marked this exact file as trusted; any change ends that |
| Unknown | Not on Modrinth and nothing suspicious found |
| Suspicious | Unusual code for a mod; read the findings |
| Dangerous | Matches how stealers and other malware work |
| Known malware | Matches published indicators; launches are blocked |
| Couldn't check | Damaged, encrypted or over the size limits |

## Change alerts

Baselines, the trust list, quarantine and the last 25 reports are kept in Token Vault's private data folder
(`Scanner/`), never in the game folder the sandboxed game can write to. A file watcher notices mod folder changes
while Token Vault is open. Every launch also runs a quick check, which only re-reads files whose fingerprint
changed. Changes Token Vault made itself (installs, removals, enable or disable) are recorded and never reported.
Known malware blocks the launch. Other new findings ask before playing.

## Limits

A clean scan can't guarantee a mod is safe. Static analysis can miss new malware, code fetched at runtime,
well-built obfuscation and native libraries. It can also flag legitimate mods, such as account switchers or Discord
integrations. The scanner is a second opinion: it doesn't replace getting mods from authors you trust. Token Vault's
stand-in sign-in still protects your account while you play in Token Vault, whatever the scanner says.
