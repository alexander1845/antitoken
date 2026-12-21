# Servers

## Joining from Minecraft

Add a server in Minecraft with **Multiplayer → Add Server** or use **Direct Connection**, then join it. Token Vault asks in
its own window before it signs you in. The window shows the full address it will connect to.

- **Join** joins and saves the server in Token Vault, so it's there next time and in your other instances.
- **Block** does nothing else. So does closing the window or not answering in time.
- **Don't ask again for this server** joins it without asking from then on. To undo it, press **Ask me again** on the
  Servers tab, or **Disconnect** while you're connected.

Only join if you just picked the server yourself. Any mod can add servers to Minecraft's list or try to connect
to one, so Token Vault always asks about a server you haven't joined before, even if you turned off **Ask me before
joining a server**. After three blocked joins in a row it stops asking for a minute.

The Join button works after a moment, once you've stopped clicking and typing. This keeps a click meant for the game
from landing on it.

**Servers at home.** The window warns you when an address leads to your own PC or home network. Minecraft's list shows no
status for such a server until you've joined it once.

Addresses are names like `play.example.net` or IPv4 addresses, with an optional port. IPv6 addresses don't work.

## The Servers tab

You can also add servers on the **Servers** tab, but you don't have to. All instances share the list. **Join** starts the
selected instance and goes straight to that server. Pressing it is your approval, so Token Vault doesn't ask again for
that join.

The two lists are matched each time you press Play. Servers saved in Token Vault are added to Minecraft's list, and ones
you removed from Token Vault are removed there. If you delete one in Minecraft, it stays deleted in that instance.
Servers you added in Minecraft but never joined are only in Minecraft's list.

## Reading the list

The launcher contacts saved servers directly when the tab opens, when the list changes and after each 30-second
refresh interval while the tab stays open and enabled. Press **Refresh** to check sooner. The launcher checks up
to four servers at a time and cancels pending checks when you leave the tab or start a game.

- **Online** means the server replied with a usable status. The server supplies its message, icon, reported version
  and player count. Those details can be inaccurate. A server can answer a status request and still refuse a login.
- **Offline** means the launcher could not get a usable reply. A server can hide its status, so **Join** remains available.
- Ping measures the round trip for a separate echo packet. If the server skips the echo or returns the wrong value,
  the launcher leaves the ping blank.

The status check uses [Minecraft's Server List Ping](https://minecraft.wiki/w/Java_Edition_protocol/Server_List_Ping).
Servers see your IP address and the requested host and port. Status requests use protocol `-1` for version discovery
and carry no account or login information. Token Vault displays plain text, ignores interactive message components,
and accepts only embedded 64 × 64 PNG icons. It never fetches icons from URLs in a server response.

## How it works

The game's server connections all go to one port on your PC where Token Vault listens. For each launch, Token Vault makes
a copy of Netty, Minecraft's network library, with one changed method that connects there instead. Your installed files
stay as they are. The game says which address it wants, and Token Vault looks it up, asks you, connects to it and signs
in. The game never gets your sign-in, so a mod that goes around this can reach a server but can't log in to it.

Minecraft looks up some addresses itself. If you use **Direct Connection** with such a server, the window may show the
name of the machine behind it, for example `node7.host.example:25611`.

**Join** in Token Vault uses [the multiplayer Quick Play argument](https://www.minecraft.net/en-us/article/minecraft-snapshot-23w14a)
on Minecraft 1.20 and later and the [server and port arguments](https://minecraft.wiki/w/Java_Edition_client_command_line_arguments) before that.

## Windows acceptance checks

1. Add a server you control by host and port. Also try a default-port address with a DNS SRV record. Verify the
   player count, message, icon and latency. Close and reopen the app to check persistence.
2. Change the server message and use **Refresh**. Disable server status and verify the row shows **Offline**.
   Switch tabs during a slow check and remove a server during a refresh. Removed entries must stay gone.
3. Use **Join**. The game goes straight to the server without a question. Verify the connection bar and **Disconnect**,
   then join again from Minecraft: Token Vault asks. Repeat with a pre-1.20 instance and a compatible server. Plain
   **Play** should still open the game's main menu.
4. Save a settings change, add a server, then reopen the app. Check that both changes persisted.

Servers added in Minecraft: see items 13 to 16 in [ACCEPTANCE.md](ACCEPTANCE.md).
