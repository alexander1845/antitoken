# Live server list and Join

Open **Servers** and enter a trusted Java Edition server address such as `play.example.net` or `play.example.net:25566`.
Press **Add server** or Enter. All instances share the list. The selected instance determines which game and mods launch.

**Join** starts the selected instance's Minecraft and asks it to connect through Token Vault's local broker. The normal join approval
setting still applies. Check the server name in the approval window before joining. Use **Disconnect** to end a
live connection. As with any server you add, only use destinations you trust.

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

For Minecraft 1.20 and later, Token Vault passes the local address to
[the multiplayer Quick Play argument](https://www.minecraft.net/en-us/article/minecraft-snapshot-23w14a).
Earlier releases use the [legacy server and port arguments](https://minecraft.wiki/w/Java_Edition_client_command_line_arguments).
The local port comes from the same session that generates Minecraft's multiplayer list.

## Windows acceptance checks

1. Add a server you control by host and port. Also try a default-port address with a DNS SRV record. Verify the
   player count, message, icon and latency. Close and reopen the app to check persistence.
2. Change the server message and use **Refresh**. Disable server status and verify the row shows **Offline**.
   Switch tabs during a slow check and remove a server during a refresh. Removed entries must stay gone.
3. With join approval enabled, use **Join**. Reject the first join, then try again and approve it.
   Verify the destination, the connection bar and **Disconnect**. Repeat with a pre-1.20 instance and a compatible
   server. Plain **Play** should still open the game's main menu.
4. Save a settings change, add a server, then reopen the app. Check that both changes persisted.
