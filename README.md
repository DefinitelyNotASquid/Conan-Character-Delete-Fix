# Account rescue fix for Conan Exiles dedicated servers

A single drop-in file, `winmm.dll`, that protects players' accounts and characters on their first login after the
December 2026 account conversion. On build 27294868 it stops the game from deleting them, and on build 27317456 it
stops players from being dropped onto an empty account. It needs no installer, service, website or config.
Self-hosted Windows servers only (you need access to the server's files).

**Supported game builds:** Steam build **27294868** (11 December 2026) and **27317456** (12 December 2026). On any
other build the file does nothing and the server runs as normal.

## Build 27317456: Funcom's change

Funcom's 12 December patch stops the deletion: a new console variable, `dw.Account.DeleteBrokenAccounts`, is
off by default. But the race that caused it is still there, and the game now resolves it the other way. It picks
the newest account for the player's Steam ID, which is the empty one the join just made. So a player who hits the
race isn't deleted any more: **they're sent to character creation, and their real characters stay in the database,
hidden on their old account.** Stock 27317456 logs nothing unusual for this. It just looks like a new player.

With this fix installed, the player is converted onto their old account instead, sees the same "Account updated"
message, and is kicked so they rejoin onto their character. A player who was already stranded before you
installed the fix is rescued on their next login too, as long as they haven't created a new character in the
meantime.

## What's going on

Build 27294868 moves every player account from its old ID (`A-…` in the `account` table) to a new Funcom
master account ID. This happens on each player's first login after the update. Two parts of the login run at
the same time:

- **The join** looks the player up by their new ID. It finds nothing yet, so it creates a new, empty account.
- **Funcom's identity check** (`VerifyIdentity`) comes back and finds two accounts: the player's real one, by
  their Steam ID, and the empty one the join just made. The game treats the real one as a "broken account"
  and **deletes it, together with every character on it**: inventory, stats, followers and position.

It only happens when the join beats the identity check, which is a matter of milliseconds. On the first
server we saw, it hit 1 of the first 3 logins. In `ConanSandbox.log` it looks like this:

```
LogNet: Join succeeded: <player>
LogFuncomLiveServices: Display: VerifyIdentity Completed: ...
LogNet: Warning: Deleting broken account: D10BCC6C0F8D0DE8 dbId: 35
Login: Display: [...] Telling client to start Character Creation.
```

A good login logs `Account swap from <steam id> to <new id> dbId: <n>` instead. Each account takes that risk
once, on its first login. Once it has converted, the order no longer matters.

**Check your logs now** for `Deleting broken account`. The `dbId` is the account that was deleted. To get it
back you need a database backup from before that login. Restoring a player from the game's own
`game_0_backup_*.db` files is possible, but it's a manual job.

## What this fix does

When the game is about to delete an account, the fix checks whether the other account is exactly that empty
one from the race: it holds the player's new ID and has no characters.

- **If it is:** the fix deletes the empty account instead, and the game then converts the real account the
  normal way. The player sees a message box: **"Account updated: … your characters are safe … Please rejoin"**.
  They're disconnected about 4 seconds later, and when they rejoin they load their old character where they
  left it.
- **In any other case** (the second account has characters, the database is busy, anything unexpected): nothing
  is deleted. The player lands on the new account (character creation) and the fix logs both account numbers,
  so an admin can sort it out by hand. The fix never lets the game delete an account.

Logins without the race, and accounts that have already converted, aren't touched at all.

### Is it safe?

- Every game address the fix uses is found at startup from the game's own code and checked byte for byte.
  The fix also checks that the server executable is exactly build 27294868 or 27317456. If anything doesn't
  match, for example after Funcom patches the game again, the fix writes why to its log and does nothing.
- On 27317456 it only steps in when the player's account has no characters and exactly one older account with
  their Steam ID and an old-style ID (`A-…`) has characters. For any other login it reads the database once and
  changes nothing.
- The empty account is removed with one guarded SQL statement in a transaction. It only deletes a row that
  holds the new ID and has no characters, and it must change exactly one row, or nothing is committed. The
  conversion itself is the game's own SQL. It uses Windows' built-in SQLite (`System32\winsqlite3.dll`).
- `winmm.dll` is a standard Windows library that the server loads from its own folder first. This file passes
  every call through to the real Windows `winmm.dll` in `System32` unchanged, and adds the fix on top.
- Tested on a build 27294868 server with the race forced (a player's old ID put back and the empty account
  inserted, which is exactly what the race leaves behind):
  - **Rescue:** the character kept every row, the player saw the message, was kicked and rejoined onto it.
  - **Conflict** (the empty account given a character first): nothing was deleted.
- Tested the same way on a build 27317456 server: the player loaded their old character with every inventory
  row, saw the message, was kicked, and rejoined normally.

## Install

1. **Stop the server.**
2. Copy `winmm.dll` into the server's `ConanSandbox\Binaries\Win64\` folder, the one that contains
   `ConanSandboxServer-Win64-Shipping.exe`.
   - If a `winmm.dll` is already there, another tool is using the same method, for example an older BattlEye
     kick fix or a plugin loader. Only one can be installed. Don't overwrite it without checking what it is.
3. **Start the server.**

The fix finds the database at `ConanSandbox\Saved\game_0.db` (or `game.db`). If your server uses another path,
put that full path on the first line of a text file named `AccountRescueFix.database` next to `winmm.dll`.

## Check it's working

About 30 seconds after the server starts, `AccountRescueFix.log` appears next to `winmm.dll`. Look for:

```
Fix armed: a player joining before VerifyIdentity can no longer lose their account (decision function 0x44bca90, database ...\game_0.db)
Kick armed: a rescued player is told why, then kicked so they rejoin onto their character
```

A rescue is logged like this:

```
Rescued: kept account 35 (1 characters), removed the empty new account 298, uid D10BCC6C0F8D0DE8, platform 7656119...
Kick done: uid D10BCC6C0F8D0DE8 (they rejoin onto their old character)
```

If you see `Fix off, server runs unchanged: ...` instead, the fix found something it didn't expect and isn't
active. The most common cause is a different game build.

The decision function is `0x44bca90` on 27317456 and `0x44bc9f0` on 27294868.

If you see `Delete BLOCKED, nothing deleted: ...` (27294868) or `Stranded login NOT rescued, nothing changed: ...`
(27317456), the player's two accounts need an admin. Stop the server.
Then either delete the new account, if its characters don't matter, or move its characters. Finally set the old
account's `user` to the new ID shown in the log line.

## Options

Create an empty file next to `winmm.dll` with one of these names:

| File | Effect |
|---|---|
| `AccountRescueFix.off` | The game behaves as stock again, **bug included**. Takes effect within a second; delete the file to turn the fix back on. |
| `AccountRescueFix.disabled` | Turns the fix off completely at the next server start. |
| `AccountRescueFix.database` | Not empty: the full path of the game database, if it isn't `ConanSandbox\Saved\game_0.db` or `game.db`. |

## Uninstall

Stop the server, delete `winmm.dll` (and `AccountRescueFix.log` if you like), then start the server.

## When Funcom fixes it

Funcom's 27317456 patch stops the deletion but not the race (see above), so the fix is still worth running on
it. Leave `dw.Account.DeleteBrokenAccounts` off. After any later game update, this file switches itself off
because the build no longer matches. Remove it when convenient. A workaround that doesn't need this fix is also going around the forums: put each player's new
ID into `account.user` before they log in. But you can only do that once you know the new IDs.

## Building from source

| Path | What it is |
|---|---|
| `src/AccountRescueFix.cpp` | The whole fix and the `winmm.dll` pass-through |
| `src/AccountRescueFix.def` | The `winmm.dll` exports the server uses |
| `src/Engine.h`, `src/Common.h` | Memory-read and logging helpers |
| `third_party/minhook/` | [MinHook](https://github.com/TsudaKageyu/minhook) 1.3.4, BSD 2-clause (see its `LICENSE.txt`) |

Build with [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) (the `ucrt-x86_64` release):

```powershell
.\build.ps1 -Toolchain C:\path\to\llvm-mingw-<version>-ucrt-x86_64
```

The DLL is written to `out\winmm.dll`, and the script prints its SHA-256.

Not affiliated with Funcom.
