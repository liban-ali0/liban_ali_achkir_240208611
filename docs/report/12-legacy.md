# Legacy DigiBank: Observation and Real-Time E-Mail Export (Bonus)

Bonus requirement of the brief: run the legacy DigiBank application, export its txt file with
today's time stamp, save a few users, and use the Observer pattern to e-mail the exported txt
file to yourself in real time by monitoring the program's txt path; show it with screenshots
of the program, the txt file and the e-mail, each with a visible time.

Status: the watcher, the SMTP client and their tests are written and pass. **The legacy
program has not been executed** and no real e-mail has been sent: both need the student
(sections 4 to 7). Everything in section 1 comes from reading the file without running it.
Section 8 is empty until the first run.

## 1. What the legacy program is (static evidence only)

`digibank.exe`, 109 827 bytes, SHA-256
`c7a4a7fd47a2034271fca4a2599988b8467764573598769c87e8d2b517f88aea`. Read with `file`,
`strings` and `objdump -p`; never started.

| Observation | Evidence |
|---|---|
| 32-bit Windows console program | `PE32 executable (console) Intel 80386`, subsystem "Windows CUI", OS version 4.0 |
| Written in Pascal, built with Free Pascal 3.2.2 | debug strings `C:/FPC/3.2.2/bin/i386-win32/`, `digibank.pas`; the banner text says `COMPUTER SOFTWARE COPYRIGHT 2005`, so the source is from 2005 and this binary is a later rebuild |
| A bank customer register ("BANKA TAKİP PROGRAMI") | menu `1->>KAYIT EKLEME [E]`, `2->>KAYIT LİSTELEME [L]`, `3->>KAYIT ARAMA [A]`, `4->>KAYIT SİLME [S]`, `5->>KAYIT DÜZELTME [D]`, `6->>PROGRAMI SO...` (exit, `[ESC]`), `PROGRAM HAKKINDA [H]`: add, list, search, delete, edit, quit, about |
| Fields asked for a record | `ADI`, `SOYADI`, `BANKADAKİ PARA`, `BANKA KODU`, `ADRES`, `KAYIT TARİHİ (gg\aa\yıl)`: name, surname, money, bank code, address, registration date |
| Input rules stated by the program | "Ad, soyad, para ve adres bilgileri en fazla 10 karakterdir" (at most 10 characters); two customers must not share name and surname; money may be written in words |
| Data file | the constant `C:\BANKA.TXT` (and once `C:\BANKA.txt`; the same file on Windows) |
| The file is a Pascal typed file, not text | symbol `SYSTEM_$$_ASSIGN$TYPEDFILE$SHORTSTRING`, with `RESET`, `REWRITE`, `SEEK`, `FILESIZE` on an untyped/typed file; no `ERASE` or `RENAME`, so the file is rewritten in place |
| Record type, 1087 bytes | debug type `s1087 AD:string[30] at 0; SOYAD:string[30] at 31; KAYT:string[255] at 62; PARA:string[255] at 318; KOD:string[255] at 574; ADRES:string[255] at 830; F:char at 1086`. A Pascal short string is one length byte followed by the characters; bytes after the length are unused |
| No network code | imports only `kernel32.dll`, `user32.dll`, `oleaut32.dll`; no Winsock or WinINet |
| No exploit mitigations | `DllCharacteristics 0`: no ASLR, no DEP flag |

Expected consequence, **not yet observed**: `BANKA.TXT` is binary despite its name; its size
is a multiple of 1087 bytes, one block per customer, with unused bytes that may hold whatever
was in memory. The Turkish letters of the menu are stored in the binary as wrongly converted
bytes, so the menu will probably show some garbled letters; this does not affect the data.

## 2. Risks of "secure by nostalgia"

Nothing in the program protects the data. Customer names, addresses and balances are stored
unencrypted in a fixed, well-known path in the root of the system drive, where every local
user and every program can read, change or delete them; there is no login, no roles and no
record of who changed what. The file has no checksum or signature, so an altered balance
cannot be detected, and the unused bytes of each fixed-size record can leak memory contents
of the process into the file. Input is limited only by a printed request ("at most 10
characters"), and the 32-bit binary is built without ASLR or DEP and has had no maintenance,
so a memory error is more easily turned into code execution. Writing to `C:\` requires
administrator rights on current Windows, which pushes the operator to run the program
elevated. Being old does not make it safe: it is unattractive to attack only as long as it
holds nothing of value. For this reason it is run here only in an isolated environment
without network, and the modern part (watcher, TLS, e-mail) stays outside it and only reads
the file.

## 3. Design (Observer pattern)

| Role | Class (`src/tr/smartcity/legacy/`) | Task |
|---|---|---|
| Subject | `LegacyFileWatcher` | Watches one directory with `java.nio` `WatchService`, filter `*.txt` without regard to case. A changed file is reported once, after size and modification time have been stable for 500 ms. A rescan every second covers lost events and VM shared folders. `subscribe`, `unsubscribe`, `start`, `stop`. |
| Observer | `FileEventObserver` | `onFile(Path file, long modifiedMs)` |
| ConcreteObserver | `ConsoleObserver` | Prints each change with detection time and modification time. |
| ConcreteObserver | `EmailObserver` | Makes the time-stamped copy (`TimestampedExport`), then sends it as an attachment. |
| ConcreteObserver (decorator) | `CoalescingObserver` | At most one mail per file every 10 s; a burst of saves gives one mail with the final content. Runs the mail on its own thread. |
| Helper | `TimestampedExport` | Copies `BANKA.TXT` to `<EXPORT_DIR>/BANKA_yyyyMMdd_HHmmss.txt`: the "exported txt file with today's time stamp". |
| Helper | `SmtpClient` | SMTP with implicit TLS (465) or STARTTLS (587), `AUTH PLAIN`/`AUTH LOGIN`, MIME with base64 attachment. Certificate and host name are always verified with the JVM trust store; there is no unencrypted mode; the password is never printed; CR/LF in any header value or address is refused. JDK only. |
| Helper | `LegacyRecords` | Record count and preview for the mail body: 1087-byte records if the file fits that layout, otherwise non-empty text lines; text decoded as UTF-8, code page 857 or 1254. The attachment is always the unmodified file. |
| Entry point | `LegacyMain` | Reads the environment, prints a banner, wires the observers. |

Subject and body of each mail contain the export's file name, its size, the record count, the
file's modification time and the send time, both as local time with UTC offset and zone
(for example `2026-12-24 18:15:29.250 +03:00 [Europe/Istanbul]`), and the delay in ms.

The watched directory is written by the untrusted program, so the watcher and the export
never follow links: a symbolic link named `BANKA.TXT` that points at a private file (for
example an SSH key) is not reported, exported or mailed, and files above 5 MB are ignored.
A file with a second name (hard link) is refused as well, and the directory is opened once at
start and read through that handle, so replacing its path by a link later leads nowhere.
Run the legacy program under a separate OS user or in a VM whenever possible: it then cannot
name or link any private file of the student's account, which removes this class of risk
entirely instead of filtering it.
Exports and dry-run `.eml` files hold customer records: `EXPORT_DIR` has mode `rwx------`
and each file is created `rw-------`.

Tests (`./test.sh legacy`): `LegacyFileWatcherTest`, `SmtpClientTest` (against an in-test TLS
SMTP server), `EmailObserverTest` (includes the whole pipeline in dry-run mode).

## 4. Step (a): run digibank.exe in isolation

The program is untrusted. Run it without network and with nothing but an empty C: drive.
These commands have not been tried on this machine; adjust if a step fails and note the change.

### Option 1: fresh Wine prefix without network (recommended)

```bash
# once: a new, empty prefix used for nothing else
export WINEPREFIX="$HOME/digibank-prefix"
unshare -rn wineboot --init          # "-n": new network namespace with no interface
cp /path/to/digibank.exe "$WINEPREFIX/drive_c/"

# every run: no network, in a terminal window (the program is a console program)
cd "$WINEPREFIX/drive_c"
WINEPREFIX="$HOME/digibank-prefix" unshare -rn wine digibank.exe
```

- `unshare -rn` gives the process its own network namespace containing only a down loopback
  device, so the program and Wine cannot reach any network. If `unshare -rn` is refused, use
  `firejail --net=none wine digibank.exe` or `bwrap --unshare-net --dev-bind / / wine digibank.exe`.
- Additionally remove the prefix's links into the home directory
  (`winetricks sandbox`, or delete the symbolic links in `$WINEPREFIX/drive_c/users/$USER/`)
  and delete the `z:` link (`rm "$WINEPREFIX/dosdevices/z:"`), so that only `drive_c` is visible.
- `C:\BANKA.TXT` appears as **`$HOME/digibank-prefix/drive_c/BANKA.TXT`** (the name may be
  `BANKA.txt`; the watcher ignores case). This directory is `LEGACY_DIR`.
- If the window shows nothing, start it with `wineconsole digibank.exe` instead.

### Option 2: Windows virtual machine

1. VM with the network adapter removed ("Not attached"), a snapshot taken before the run.
2. Copy `digibank.exe` in through a shared folder; start it from an administrator command
   prompt (it writes to `C:\`).
3. The watcher runs on the host and needs to see the file. Either make the file itself live
   in the shared folder, in the administrator prompt before the first run:
   `mklink C:\BANKA.TXT \\vboxsvr\share\BANKA.TXT` (create the empty target first), or copy
   `C:\BANKA.TXT` to the shared folder after each save. `LEGACY_DIR` is the host side of the
   shared folder. The host receives no file events from a shared folder; the watcher's
   one-second rescan finds the change.
4. Revert to the snapshot afterwards.

### In the program

Press `E` (or `1`) to add a record and enter two or three invented customers (at most 10
characters per field, date as `gg\aa\yyyy`). Answer `E` to "KAYDA DEVAM ETMEK İSTİYOR
MUSUNUZ" to continue and `H` to stop. Use `L` to list them. Use invented data only.

## 5. Step (b): environment variables

All settings come from the environment. **The password must never be written into a file of
the repository** (no `.env`, no script, no properties file).

| Variable | Meaning | Default |
|---|---|---|
| `LEGACY_DIR` | directory to watch, e.g. `$HOME/digibank-prefix/drive_c` | required |
| `LEGACY_GLOB` | file-name pattern, case-insensitive | `*.txt` |
| `EXPORT_DIR` | where the time-stamped copies go (not the watched directory) | `run/legacy-export` |
| `SMTP_HOST` | `smtp.gmail.com` or `smtp-mail.outlook.com` | required |
| `SMTP_PORT` | `465` implicit TLS, `587` STARTTLS | `465` |
| `SMTP_USER` | full e-mail address | required |
| `SMTP_PASS` | app password | required |
| `MAIL_FROM` | sender | `SMTP_USER` |
| `MAIL_TO` | recipient | `MAIL_FROM` (mail to yourself) |

App password (the normal account password does not work and must not be used):

- **Gmail**: Google Account, Security, turn on 2-Step Verification; then open
  `https://myaccount.google.com/apppasswords`, create one named "DigiBank watcher" and copy
  the 16 characters. Host `smtp.gmail.com`, port 465 (or 587).
- **Outlook.com**: Microsoft account, Security, Advanced security options, turn on two-step
  verification, "Create a new app password". Host `smtp-mail.outlook.com`, port 587.
  Microsoft is switching password logins for SMTP off; if the login is refused (`535`), use Gmail.
- Delete the app password in the account settings when the screenshots are taken.

```bash
export LEGACY_DIR="$HOME/digibank-prefix/drive_c"
export SMTP_HOST=smtp.gmail.com SMTP_PORT=465
export SMTP_USER=your.address@gmail.com            # MAIL_FROM and MAIL_TO default to this
read -rs -p "App password: " SMTP_PASS && export SMTP_PASS   # typed, not stored in the shell history
```

## 6. Step (c): start the watcher

```bash
./build.sh
./run.sh legacy --dry-run     # rehearsal without credentials: writes the .eml to EXPORT_DIR
./run.sh legacy               # real run; stop with Ctrl+C
```

Options: `--send-existing` also mails a `BANKA.TXT` that already exists at start;
`--starttls` / `--implicit-tls` override the choice made from the port; `--smtp-trace` prints
the SMTP dialogue (password shown as `***`) if the login fails.

The banner shows the watched directory, the export directory, sender, recipient and server.
Each save in DigiBank then prints two lines, for example:

```
[2026-12-24 18:15:29.771 +03:00 [Europe/Istanbul]] CHANGED /home/.../drive_c/BANKA.TXT (2174 bytes, modified 2026-12-24 18:15:29.250 +03:00 [Europe/Istanbul])
[2026-12-24 18:15:31.105 +03:00 [Europe/Istanbul]] MAILED  BANKA_20261224_181529.txt to you@gmail.com (2174 bytes, 2 records, ...)
```

(The example shows the format only; it is not a recorded run.) The first save is mailed at
once (about 0.5 s settle time plus the SMTP dialogue); further saves of the same file within
10 s are merged into one mail at the end of the 10 s.

## 7. Step (d): the three screenshots

Keep the desktop clock visible in every screenshot and take them within the same minute.
Save them as `evidence/phase8/1-digibank.png`, `2-txt-file.png`, `3-email.png`.

1. **DigiBank running**: the program window with the list of saved customers (`L`), next to
   the terminal with the watcher's banner and its `CHANGED` / `MAILED` lines.
2. **The txt file with its time stamp**: `ls -l --time-style=full-iso "$LEGACY_DIR"/BANKA.* run/legacy-export/`
   showing `BANKA.TXT` with its modification time and the export `BANKA_yyyyMMdd_HHmmss.txt`;
   add `xxd run/legacy-export/BANKA_*.txt | head -20` so the content is visible.
3. **The e-mail**: the received message opened in the mailbox, showing the mailbox's
   received time, the subject (file name, modification time, send time) and the attachment.
   The difference between "File modified" and the received time is the real-time evidence;
   copy the three times into the table below.

| Save no. | File modified (watcher) | Mail sent (watcher) | Received (mailbox) | Delay |
|---|---|---|---|---|
| 1 | _to fill_ | _to fill_ | _to fill_ | _to fill_ |
| 2 | _to fill_ | _to fill_ | _to fill_ | _to fill_ |

## 8. Observed file layout (to fill in after the first run)

Fill every cell from the run; do not copy the expectations of section 1.

| Item | Expected from static reading | Observed |
|---|---|---|
| Environment (Wine version or Windows version) | | _to fill_ |
| Did the program start; any error message | | _to fill_ |
| Path and exact name of the file | `C:\BANKA.TXT` | _to fill_ |
| When the file is written (each record, or at exit) | each record (`VERİLER DOSYAYA KAYDEDİLDİ`) | _to fill_ |
| File size after 1, 2, 3 records | 1087, 2174, 3261 bytes | _to fill_ |
| Text or binary; line ends | binary, no line ends | _to fill_ |
| Field order and offsets | name 0, surname 31, date 62, money 318, code 574, address 830, flag 1086 | _to fill_ |
| Encoding of Turkish letters typed in the console | code page 857 (Turkish Windows) | _to fill_ |
| Content of the unused bytes | zeros or memory remains | _to fill_ |
| Effect of delete (`S`) and edit (`D`) on the file | rewritten in place | _to fill_ |
| Record count and preview in the mail correct | "fixed 1087-byte records" | _to fill_ |

If the observed layout differs, `LegacyRecords` still counts non-empty text lines and the
attachment is unaffected; correct the offsets in `LegacyRecords` and this section together.
