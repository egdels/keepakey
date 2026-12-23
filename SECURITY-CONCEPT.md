# Security concept

What KeepAKey protects, against whom, and what it leaves to others. To be updated with every change to the
protection. Nobody has certified the app.

## What is worth protecting

| What | Secret | Unchanged | Available |
|---|---|---|---|
| Passwords and hidden fields | very high | very high | high: without the database nothing opens |
| Master password, key file, database key | very high | very high | very high: nobody can restore them |
| Titles, user names, addresses, notes | high | high | high |
| Settings, names and places of the files | normal | high | normal |

## What is assumed

- The operating system, its updates and the hardware are in order, and there is no hostile program on the
  device. The phone has a screen lock, and the computer an encrypted disk.
- The master password is long enough: at least 12 characters, better six random words.
- The app comes from this repository and was checked, see README.md.
- Nobody trusts the place the database is synchronised through: it may be read, changed, held back or
  replaced by an older state.

## Who attacks, and what helps

| Who | What helps | What remains |
|---|---|---|
| Somebody has stolen the file or a backup | Argon2id with 64 MiB and 3 passes or more; optionally a key file | A weak password. Old copies open with the old password |
| Somebody controls the share | In KDBX 4 every change is noticed (HMAC-SHA-256). Older states are recognised by what was seen on this device, by the database's contents and not by its place; a file with anything after its end is refused, so that nobody without the key can make a known state look unknown. A file that no longer needs the key file is not written to until confirmed. Copies of former states stay on the device | The first opening on a new device has nothing to compare with. The share can always refuse or delete the file. KDBX 3.1 cannot show every change. A state never seen on this device is told only by the date of its last change, of an entry or the key |
| Somebody makes a hostile file | Limits for memory, time, size and depth; no external XML parts; signs that turn a text around or do not show are replaced by a mark, except where a writing needs them (Persian, Indian, emoji) | Errors nobody has found yet |
| Another program of the same user | Memory is encrypted and closed to others where the system allows it; the clipboard is emptied and marked | It can watch the screen, the keyboard and the clipboard, and replace files the user may write to. **Not protected** |
| An attachment was saved outside the database | The app warns before; its name cannot lead to another folder or look like another name; on the computer only the user may read the file | There it is not encrypted, and it stays until it is deleted; on a phone every app that may read that place gets it |
| Somebody finds the device unlocked | Locking after 2 minutes (phone) or 5 (computer), with the screen and before sleep | The time until then |
| Somebody takes the device locked | The database is encrypted; keys for the fingerprint and the key file are in the security hardware | A device without one, or without a screen lock |
| Somebody reads the disk later | The key for the memory is never written to disk by the system when memory is short; locking before hibernation; no memory in crash reports | What was readable at that moment, see README.md. An encrypted disk |
| Somebody slips something into the build | No libraries but JavaFX; checksums; actions fixed to one state; the signing key is in a job of its own; proof of origin | GitHub itself, the JDK and the Android SDK |

## For those who run it for others

- Encrypt disks and phones, and require a screen lock.
- Only those who may change the database get the right to write on the share. Everybody else only reads.
- Encrypt the connection (SMB 3), and keep older states of the share, where its users cannot delete them.
- Change the master password **and** the passwords inside when somebody leaves: they may have a copy.
- The key file never goes the same way as the database.
- Somebody watches for new versions and installs them.

## Algorithms

| For | What | BSI TR-02102-1 |
|---|---|---|
| Contents of the file | AES-256-CBC or ChaCha20, whichever the file has; keys and nonces are new with every writing | AES fits; stream ciphers such as ChaCha20 are not among the recommended ones |
| Noticing changes (KDBX 4) | HMAC-SHA-256 over every block and the header | fits |
| Key from the password | Argon2id; Argon2d and AES-KDF only for reading, converted when asked | Argon2id fits |
| Passwords inside the file | ChaCha20, in KDBX 3.1 Salsa20, inside the encrypted contents | given by the format; an additional layer |
| Passwords in memory | ChaCha20 with a random key for every unlocking | not recommended there; chosen because it needs no tables and leaves no copies in the system's libraries |
| Key file and fingerprint (Android) | AES-256-GCM in the security hardware | fits |
| Random numbers | the system's (`SecureRandom`) | depends on the system |

Whoever has to comply with TR-02102-1 uses a KDBX 4 file with AES-256 and Argon2id. KeepAKey keeps the
cipher a file has; KeePass or KeePassXC can change it. These files contain
nothing that a quantum computer is known to break.

## Deliberate deviations from BSI TR-03161 (mobile applications)

| Requirement | Why not |
|---|---|
| Look for a rooted or changed system, for debuggers and emulators | Easy to get around, above all with open source. It would only lock out honest users |
| Obfuscate the code | It is public |
| Look for updates and refuse old versions | Needs network access, which the app does without on purpose |
| Independent examination | None so far; only the author and an AI |
