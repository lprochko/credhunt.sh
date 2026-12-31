# credhunt.sh

Read-only credential enumeration for Linux hosts. Single file, no dependencies, designed to run from a constrained shell on a target you have access to.

It finds credentials **humans left lying around**, in history files, notes, scripts, cronjobs, configs and logs. It also **locates** the encrypted stores that need separate tooling to open.

---

## Scope

This is a credential hunter, not a privilege-escalation scanner and not a decryption tool.

**It does:**
- Read plaintext credentials wherever they sit on disk
- Flag files you can reach that you probably shouldn't be able to
- Identify encrypted stores and print the exact command to open each one

**It does not:**
- Decrypt anything (no Firefox, keyring, or KeePass decryption)
- Scrape process memory
- Crack hashes
- Check SUID binaries, kernel exploits, writable root files, or PATH hijacks
- Write anything to the target, unless you pass `-o`

For the gaps, see **Companion tools** below.

---

## Requirements

- `bash`
- Standard userland: `find`, `grep`, `ps`, `id`, `sed`, `tr`, `head`
- Root is **not** required. The script detects privilege and adapts.

No Python, no network access, no installation.

---

## Usage

```bash
chmod +x credhunt.sh
./credhunt.sh                    # quick mode (default), takes seconds
./credhunt.sh -f                 # full mode, adds filesystem-wide sweeps, takes minutes
./credhunt.sh -o loot.txt        # also write output to a file
./credhunt.sh -f -o loot.txt     # both
./credhunt.sh -h                 # usage
```

| Flag | Effect |
|------|--------|
| `-q` | Quick mode. The default. Skips every whole-filesystem walk |
| `-f` | Full mode. Adds Phase 10: filesystem sweeps for configs, scripts, notes, databases and backup copies |
| `-o FILE` | Tee all output to `FILE` as well as the terminal |

### If you cannot transfer files

The script is a single file with no here-docs in its body, so it pastes cleanly:

```bash
cat > /tmp/.c.sh
# paste the contents, then Ctrl-D
bash /tmp/.c.sh
```

---

## Execution order

Phases run in order of cost and probability: cheapest and most likely first.

| # | Phase | Covers |
|---|-------|--------|
| 0 | Host & identity | `id`, OS, interactive users, home dirs, notable group membership, `who`/`w`/`last`, `sudo -l`, `/etc/sudoers.d/` |
| 1 | Instant wins | Readable `/etc/shadow`, `/var/backups/*.bak`, `/etc/security/opasswd`, capabilities granting arbitrary file read |
| 2 | History & shell state | All `.*history` files, `.viminfo`, `.lesshst`, credential grep across them, shell rc files |
| 3 | Readable files in other homes | `find -readable` as the current user, plaintext-by-design dotfiles, git repo configs, mail spools |
| 4 | SSH material | Keys, `authorized_keys`, `known_hosts`, `.ssh/config`. Readable private keys are labelled encrypted or not |
| 5 | Cron & timers | `/etc/crontab`, `/etc/cron.d/*`, the four time directories, user crontabs, systemd timers |
| 6 | Processes & environments | `ps auxww` filtered for credential-shaped arguments, `/proc/*/environ`, tmux/screen sockets |
| 7 | Application stores | Firefox profiles, Chromium, keyrings, WiFi PSKs, `fstab` and the credentials files it references, web roots and app configs |
| 8 | Targeted grep | Recursive pattern search over `/etc /opt /srv /var/www /home /tmp` |
| 9 | Logs | `auth.log`, `secure`, `syslog`, `messages` for `COMMAND=`, passwords, new users, auth failures |
| 10 | Full sweeps | **`-f` only.** Filesystem-wide: configs, scripts, notes, databases, backup and temp copies |
| 11 | Root loot | **uid 0 only.** `/etc/shadow` active hashes, `opasswd` |

---

## Reading the output

Output is colour-coded. Four levels:

| Marker | Meaning |
|--------|---------|
| `== CYAN ==` | Phase heading |
| `-- yellow --` | Subsection |
| `[!] green` | **A finding.** Act on these |
| `grey` | Context or advice |

Scan for the green `[!]` lines first. Everything else is supporting detail.

Each finding carries its own next command. For example:

```
[!] /home/will/.ssh/id_rsa  ENCRYPTED -> ssh2john /home/will/.ssh/id_rsa > h; john h
[!] READABLE: /home/will/.mozilla/firefox/ab12cd.default-release/ (3 saved logins)
    -> firefox_decrypt.py '/home/will/.mozilla/firefox/ab12cd.default-release/'
```

Every section is capped at 40 lines so one noisy directory cannot bury the rest. If a section looks truncated and matters, re-run that check by hand without the cap.

---

## Privilege behaviour

There is no root flag. The script checks `id -u` and adapts.

| Check | As a normal user | As root |
|-------|------------------|---------|
| `find -readable` | Only what you can reach (high signal) | Matches everything (low signal) |
| `/proc/*/environ` | Your own processes | Every process on the box |
| WiFi PSKs, other users' keyrings and browser profiles | Only if world-readable | All of them |
| Phase 11 | Skipped, with a note on what you are missing | Dumps shadow hashes and `opasswd` |

**Run it as the lowest-privilege user first.** The `-readable` filter is only meaningful when you are actually constrained. That run answers "what can I reach that isn't mine," which is usually the question that matters.

Re-run as root after escalating. Expect Phase 3 to be noise on that pass.

---

## Companion tools

The script tells you where to point these; it does not run them.

| Tool | Fills which gap |
|------|-----------------|
| `unshadow` + `john` | Crack `/etc/shadow` hashes. `john --single` first, then a wordlist |
| `ssh2john` | Encrypted SSH private key passphrases |
| `keyring2john` | GNOME Keyring master password. Then `john --format=keyring` |
| `firefox_decrypt.py` | Firefox saved logins. Works offline from a copied profile |
| LaZagne | Decrypts ~50 application credential stores. Needs Python on target. Run as each user, not just root |
| mimipenguin | Scrapes plaintext passwords from process memory. Root only, and only if someone logged in interactively |
| LinPEAS | The full privilege-escalation surface, which this script deliberately does not cover |

---

## Typical workflow

```bash
# 1. quick pass as the user you landed as
./credhunt.sh -o quick.txt

# 2. read the green lines, act on them

# 3. if nothing, widen
./credhunt.sh -f -o full.txt

# 4. open anything it located but did not read
sqlite3 /path/found.db ".tables"
python3 firefox_decrypt.py /path/to/profile/

# 5. test every candidate against every user
su - will
# and try season/year variants of anything you recover

# 6. if you escalate, run again
sudo ./credhunt.sh -o root.txt
sudo python3 laZagne.py all
```

---

## Known limitations

- **The grep pattern is finite.** A credential in an unanticipated format, a custom binary, an odd database schema or an image will not be found. After running it, still skim `ls -laR /home/` by hand.
- **Phase 3 is weak as root.** `-readable` stops being a filter when you can read everything. Filter that section manually on a root run.
- **It locates, it does not open.** Databases, keyrings, browser profiles and KeePass files are reported, not read.
- **40-line cap per section.** Deliberate, but it can hide a long result. Re-run individual checks when a section looks cut short.
- **No memory, no cracking, no privesc checks.** By design: see Scope.

---

## Safety

- Read-only. No files are created, modified or deleted on the target unless `-o` is passed.
- No network activity.
- No privilege changes, no service interaction.
- All errors are suppressed with `2>/dev/null`, so it will not spray permission-denied messages across your shell.

Use only on systems you are authorised to test.
