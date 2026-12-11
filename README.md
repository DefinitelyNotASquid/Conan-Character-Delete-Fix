# Account rescue fix for Conan Exiles dedicated servers

A single drop-in file, `winmm.dll`, that stops build 27294868 from deleting players' accounts and characters
on their first login after the update. It needs no installer, service, website or config. Self-hosted Windows
servers only (you need access to the server's files).

**Supported game build:** Steam build **27294868** (11 December 2026). On any other build the file does nothing
and the server runs as normal.

See reports from here: https://forums.funcom.com/t/character-loss-after-todays-patch-servers-1050-1014-1051/304571/10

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

This is what an effected player will see:
<img width="1121" height="444" alt="image" src="https://github.com/user-attachments/assets/8df866c0-4698-4011-9279-4ed9e67cd098" />

And then kicked:
<img width="936" height="478" alt="image" src="https://github.com/user-attachments/assets/42049aef-0c27-497a-87da-70910f23d8b7" />

Account is then restored.

### Is it safe?

- Every game address the fix uses is found at startup from the game's own code and checked byte for byte.
  The fix also checks that the server executable is exactly build 27294868. If anything doesn't match, for
  example after Funcom patches the game, the fix writes why to its log and does nothing.
- The empty account is removed with one guarded SQL statement in a transaction. It only deletes a row that
  holds the new ID and has no characters, and it must change exactly one row, or nothing is committed. The
  conversion itself is the game's own SQL. It uses Windows' built-in SQLite (`System32\winsqlite3.dll`).
- `winmm.dll` is a standard Windows library that the server loads from its own folder first. This file passes
  every call through to the real Windows `winmm.dll` in `System32` unchanged, and adds the fix on top.
- Tested on a build 27294868 server with the race forced (a player's old ID put back and the empty account
  inserted, which is exactly what the race leaves behind):
  - **Rescue:** the character kept every row, the player saw the message, was kicked and rejoined onto it.
  - **Conflict** (the empty account given a character first): nothing was deleted.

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
Fix armed: a player joining before VerifyIdentity can no longer lose their account (decision function 0x44bc9f0, database ...\game_0.db)
Kick armed: a rescued player is told why, then kicked so they rejoin onto their character
```

A rescue is logged like this:

```
Rescued: kept account 35 (1 characters), removed the empty new account 298, uid D10BCC6C0F8D0DE8, platform 7656119...
Kick done: uid D10BCC6C0F8D0DE8 (they rejoin onto their old character)
```

If you see `Fix off, server runs unchanged: ...` instead, the fix found something it didn't expect and isn't
active. The most common cause is a different game build.

If you see `Delete BLOCKED, nothing deleted: ...`, the player's two accounts need an admin. Stop the server.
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

Once Funcom ships a game update, this file switches itself off because the build no longer matches. Remove it
when convenient. A workaround that doesn't need this fix is also going around the forums: put each player's new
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
