# Servers

## Joining from Minecraft

Add a server in Minecraft with **Multiplayer → Add Server** or use **Direct Connection**, then join it. That's all. A small
notification shows the address you joined for a few seconds. In exclusive fullscreen Windows may not draw it over the
game. Every join is also under **Settings → Activity** and in the log.

Once you've joined a server, Token Vault saves it, so it's there next time and in your other instances.

Joins aren't confirmed, so a bad mod could join a server as you while you play. If you see one you didn't expect, press
**Disconnect** in Token Vault. Nothing can join again until you restart the game.

**Servers at home.** A server on your own PC or home network has to be added on the Servers tab first. Without that,
mods could use Token Vault to reach the devices in your home, which the sandbox prevents.

Addresses are names like `play.example.net` or IPv4 addresses, with an optional port. IPv6 addresses don't work.

## The Servers tab

You can also add servers on the **Servers** tab, but you don't have to. All instances share the list. **Join** starts the
selected instance and goes straight to that server.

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
stay as they are. The game says which address it wants, and Token Vault looks it up, connects to it and signs in.
The game never gets your sign-in, so a mod that goes around this can reach a server but can't log in to it.

Minecraft looks up some addresses itself. If you use **Direct Connection** with such a server, the notification may show the
name of the machine behind it, for example `node7.host.example:25611`.

**Join** in Token Vault uses [the multiplayer Quick Play argument](https://www.minecraft.net/en-us/article/minecraft-snapshot-23w14a)
on Minecraft 1.20 and later and the [server and port arguments](https://minecraft.wiki/w/Java_Edition_client_command_line_arguments) before that.

## Windows acceptance checks

1. Add a server you control by host and port. Also try a default-port address with a DNS SRV record. Verify the
   player count, message, icon and latency. Close and reopen the app to check persistence.
2. Change the server message and use **Refresh**. Disable server status and verify the row shows **Offline**.
   Switch tabs during a slow check and remove a server during a refresh. Removed entries must stay gone.
3. Use **Join**. The game goes straight to the server. Verify the notification, the connection bar and **Disconnect**. After
   that, joins are refused until the game is restarted. Repeat with a pre-1.20 instance and a compatible server. Plain
   **Play** should still open the game's main menu.
4. Save a settings change, add a server, then reopen the app. Check that both changes persisted.

Servers added in Minecraft: see items 13 to 15 in [ACCEPTANCE.md](ACCEPTANCE.md).
