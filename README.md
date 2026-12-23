# KeepAKey

Opens KeePass databases (`.kdbx`) on Android, Windows, Linux and macOS. No account, no cloud, no
network access. GPLv3.

- **Android** (9 and newer): finds, shows and copies. It only reads and never changes the file.
- **Desktop** (Windows, Linux, macOS): also creates databases and changes entries, the master password and the key file.

Files attached to an entry are named there and can be saved to a place you choose, after a warning:
there the file is no longer encrypted. The apps do not show what is in them and cannot add or remove them.

KDBX 3.1, 4.0 and 4.1 with a password and optionally a key file; no `.kdb`, no Twofish. What it protects against and what not is in the
[security concept](SECURITY-CONCEPT.md), how to report a hole in [SECURITY.md](SECURITY.md). KeepAKey is an independent project and has nothing to do with the makers of KeePass.

**Please note:** Nobody but the author and an AI has reviewed the code. The desktop app has been tried
on Linux and macOS, and on Windows in a virtual machine only. Keep a copy of your database.

**New versions:** the apps never use the network, so they cannot tell you about one. On
[GitHub](https://github.com/egdels/keepakey) choose Watch, Custom, Releases to get a message. The version
you have is on the Android app's first page, and in the desktop app's menu Help, which also says when its
Java is more than half a year old.

## Rules

- **No foreign code near the passwords.** Everything that touches the database is in `core` and uses
  only what Java and Android bring. Argon2, BLAKE2b, Salsa20 and ChaCha20 as KDBX needs them are
  implemented there, checked against the published test values and against databases written by other
  software. The Android app has no dependencies at all, the desktop app only JavaFX for its window.
  The build fails if that changes, or if a library it downloads does not have the recorded checksum.
- **No network.** The Android app does not even have the permission. The desktop app has no network
  code, though no system enforces that there. Another program copies the file, e.g. SambaLite.
- **Never lose anything.** Elements the app does not know (icons, tags, settings of other programs)
  are kept and written back, and so is everything attached. A file stays in the format it has until
  you convert it.
- Simple to use comes right after safe: few buttons, no settings page.

## Android

- Locks when the screen goes off, after 60 s outside the app (or 30 s after something was copied,
  whichever is sooner: then the clipboard is emptied) and after 2 min without a touch. Outside
  the app Android may let it happen up to a minute later, and in deep sleep more. Once locked in the
  background the app ends, so that the system clears its memory.
- No screenshots, no preview among the recent apps, no backup, no windows of other apps on top
  (Android 12 and newer).
- A copied value is marked as sensitive and the clipboard is emptied, usually within a minute, whatever
  it holds then: in the background Android does not let the app look.
- The file as last opened is kept, encrypted as it is, where only this app can read it. It steps in,
  and the app says so, if the file is missing or incomplete, has another password, is an older state than
  one that was open here, or no longer needs the key file it needed before. The last two are taken over
  only when you say that they are right. The app recognises the database by its contents, so that
  goes for a file chosen again in another place as well, and for a database that was opened here
  before another one (what was seen of the last twenty is kept; the copy is of the last one only).
  A file that cannot be opened does not say which database it is: for one in another place the copy
  does not step in.
- Fingerprint or face (optional, Android 11 and newer): the database's key, not the password, is
  stored encrypted. The key for it stays in the security hardware and is released for one use per
  successful strong biometric check. New fingerprints or faces on the device make it invalid. If a
  device has no security hardware, the app says so.
- A key file is chosen once, when the password alone does not open the database. The app then keeps
  its key encrypted, with a key in the security hardware, and the file should be deleted from the
  phone. It must never be synchronised together with the database.
- While unlocked, passwords, hidden fields and attachments are in the app's memory only encrypted (see
  "In memory"). Titles, user names, addresses and notes are readable there.
- "Remove everything from this device" forgets the file's place, the key file, the fingerprint unlocking
  and the copy, e.g. before giving the phone away.

What it cannot do: the password as you type it passes through Android's keyboard and text fields, of
which copies may stay in memory until the app ends. A keyboard app from elsewhere sees everything typed.
Nothing helps on a phone whose system has been taken over, or that has no screen lock; the app mentions
the latter.

## Desktop

How it writes:

1. The new file gets fresh keys throughout, is read back and compared with what was meant.
2. The file on disk must still be the one that was read; otherwise nothing is written. It is looked at
   again right before step 4. Only somebody else writing within the few milliseconds after that would
   be overwritten; file systems offer nothing against it.
3. The old file is copied to the app's backups, and after the writing the new one as well (the newest
   30 different states of every database; menu File, "View a backup…"). No backup, no writing.
4. The new file takes the old one's place in one step, and is read once more.

The former state of a changed entry goes into its history. Deleting moves it to the recycle bin. If
others have changed the file, it is read again. An entry being edited stays open: fields changed on
one side only are brought together, for the others the editor says so. The app also says so when a
state of the file comes back that it had read or written before a newer one, or whose last change is
older, until that is confirmed. It recognises the database by its contents, also in another place, but
knows only what it has seen itself on this computer. A file that suddenly opens without the key file is
only shown until you say that you removed it; for that the key file's name is kept with the backups of
every database, whichever was open in between. A file with anything after its end is refused: nothing
proves what is there, and with it an old state could look like one the app has never seen.

Backups are only for viewing in the app. To go back to one, copy it over the database yourself. They
and the settings (which database, where the key file is) are in `%LOCALAPPDATA%\Schliweb\KeepAKey` on Windows,
in `~/.local/share/keepakey` on Linux and in `~/Library/Application Support/KeepAKey` on macOS.

How it protects:

- Locks after 5 min without input, and when the computer wakes up: before the first key or movement
  has any effect. If something is being written at that moment, right after it; before sleep as soon as the
  new file is encrypted, and the writing goes on without the key.
- Locks within seconds when the system's screen is locked (Windows, macOS; on Linux GNOME and KDE), on Windows
  also when the screen goes off or the lid is closed.
- What was being typed is kept encrypted in memory until the unlocking, with a key made by Argon2id with
  64 MiB and 3 passes; quitting asks first.
- A copied value is cleared after 30 s and on quitting, and marked so that the clipboard histories of
  Windows and KDE, and many programs of that kind on macOS, leave it out. Text that is selected and copied goes the same way.
- If a file has an older protection (KDBX 3.1, or less than 64 MiB and 3 passes of Argon2), the app says so
  once and offers to convert it to KDBX 4 with Argon2id. A new master password or key file does the same.
  Stronger settings are never lowered: the memory never becomes less, and neither does the work,
  which is memory times passes. Very many rounds of AES (KDBX 3.1 and some KDBX 4 files) become as many
  passes as take about as long, so such a file may open more slowly on a phone than before. Old copies
  of the file still open with the old password. Of the key file only the **place** and the name are
  remembered, so it has to be there for every unlocking.
- Locks before the computer sleeps or hibernates, and empties the clipboard: the system tells the app
  and waits a moment. On Linux that takes systemd. Whether newer Windows laptops, which only doze
  ("Modern Standby"), always leave enough time has not been tried yet. If the system offers nothing of the
  kind, the app says so before the unlocking.
- The key for what is encrypted in memory lies where the system does not write it to disk when memory
  is short.
- The free memory is overwritten some seconds after unlocking, saving and locking, and after something
  hidden was shown or copied, so that what Java has let go of is really gone.
- Java's door for debuggers is shut, and JavaFX' system libraries are part of the app instead of being
  unpacked into the user's home. A crash writes no memory to disk. Linux and macOS are also asked to keep
  debuggers out, and on Windows other programs of the same user may not read the app's memory.
- A file whose key derivation would take hours, or more memory than sensible, is refused, and
  unlocking can be cancelled.

What it cannot do:

- No fingerprint or face: the password is needed every time.
- Other programs of the same user can watch the screen and the clipboard, on Windows and Linux (X11)
  the keyboard as well. They can also change the app's surroundings, e.g. start it with other Java
  options (`_JAVA_OPTIONS`) that open the door for debuggers again, and on Windows replace the app's files,
  since it is installed for one user without administrator rights. A computer with a hostile program on
  it is no place for a password database.
- The password or entry you are looking at, editing or copying at that moment is readable in memory, and
  so are titles, user names, addresses and notes of all entries while unlocked. If memory is short, the
  system may write them to disk. Secrets belong in hidden fields, not in notes; an encrypted disk helps
  against the rest.
- Additional access lists (ACLs) of the database are kept on Windows, but not on Linux: there the new file
  has the owner, group and permissions only.
- If the computer goes to sleep too suddenly for the app to lock, e.g. with an empty battery, the key
  for what is encrypted in memory may be written to disk with everything else. The same if encrypting
  a file that is just being saved takes longer than the system waits (about 1 s on Windows, 3 s on
  Linux): the app locks all the same, but the key stays in memory until the file is written.
- If the system refuses to keep the key in memory that is not written to disk, e.g. at its limit for
  such memory, the app says so where it is unlocked, at the latest after the next locking.

## In memory

Unlocking does not turn the database into readable passwords. Each password, also former ones and those
the file itself does not protect, each hidden field, each attachment and the database's own key is
encrypted again with ChaCha20 and a random key that exists only until the locking. One is decrypted only
to be shown, copied, edited, compared or written. The random key lies outside of the memory Java moves
around, so there is one copy of it, and locking overwrites that one.

While a file is read or written, parts of it pass through Java's memory. The app overwrites what it can
at once; on the desktop the rest follows with the free memory.

## Synchronising

- Change entries in one place only. The apps cannot bring two changed files together.
- On the phone, let the copying go in one direction, from the share to the phone, without mirroring.
  In both directions an old or incomplete copy on the phone can replace the new file on the share.
- Require encryption (SMB 3) for the connection.

## Desktop packages

All but the last kind bring their own Java.

| System | To install | To unpack, nothing to install |
|---|---|---|
| Windows | `KeepAKey-…-windows-x86_64.msi` | `KeepAKey-…-windows-x86_64.zip`: start `KeepAKey.exe`, or `KeepAKey.bat` where .exe files of unknown origin may not be started |
| macOS | `KeepAKey-…-macos-arm64.dmg` (Apple silicon), `…-macos-x86_64.dmg` (Intel) | – |
| Linux | `keepakey_…_amd64.deb`, `…_arm64.deb` | `KeepAKey-…-linux-x86_64.tar.gz`, `…-linux-arm64.tar.gz`: start `KeepAKey/bin/KeepAKey`; `KeepAKey/menu-entry.sh` puts it into the menu, with its icon (`--remove` takes it out) |

For a Java 25 or newer of one's own there is `KeepAKey-…-jar-<system>.zip`: the app's .jar files and
JavaFX with its system libraries for that system, started by `KeepAKey.bat` or `keepakey.sh` with the
same Java options as the other packages. They take the Java in `JAVA_HOME`, else the one on the `PATH`.
That Java is then part of the app: keeping it up to date is up to you, the app does not check it.

## Checking a download

The desktop packages are not signed, so check them before installing. Every release has `SHA256SUMS` and a
proof that GitHub built the files from this repository:

    gh attestation verify <file> --repo egdels/keepakey \
        --signer-workflow egdels/keepakey/.github/workflows/release.yml --source-ref refs/tags/v<version>
    sha256sum --check --ignore-missing SHA256SUMS        (Windows: certutil -hashfile <file> SHA256)

The two options make sure that the proof is from the release of exactly that version, not from
anything else that was ever built in the repository.

Android checks by itself that an update comes from the same author as the version before. For the first
installation compare the certificate with `app/certificate.sha256`:

    apksigner verify --print-certs KeepAKey-<version>.apk

What the desktop packages are made of is in the files `.cdx.json` (CycloneDX) of the release.

## Building

| Folder | Content |
|---|---|
| `core` | reading, writing and encrypting; plain Java 17 |
| `app` | the Android app |
| `desktop` | the JavaFX app and its packages |
| `tools` | draws the icons, makes the test databases |

Needs JDK 25, for Android also its SDK (`ANDROID_HOME` or `local.properties`); without it only the
desktop app is built.

    ./gradlew :core:build                  the core's tests
    ./gradlew :app:lintRelease :app:assembleRelease -PkeepakeySigning=<file>
    ./gradlew :desktop:run                 starts the desktop app
    ./gradlew :desktop:build               tests; with -Ptrial=<folder> also a walk through the window
    ./gradlew :desktop:appImage            desktop/build/app, runs where it is
    ./gradlew :desktop:installer           desktop/build/installer: .msi (WiX Toolset), .deb (fakeroot) or .dmg
    ./gradlew :desktop:portable            desktop/build/portable: Windows .zip, Linux .tar.gz, nothing to install
    ./gradlew :desktop:jars                desktop/build/jars: the .jar files and JavaFX for every system

**Android.** The file for signing stands outside the project and holds `storeFile`, `storePassword`,
`keyAlias` and `keyPassword`; without it the package is not signed. Android's XML parser and ciphers
are not those of the JDK, so the core's tests also run there. In an emulator:

    ./gradlew :app:installDebug :app:installDebugAndroidTest
    adb shell am instrument -w de.schliweb.keepakey.test/de.schliweb.keepakey.CoreOnAndroid

Never use a debug build with real passwords: every computer the phone trusts for debugging can read
the app's memory there. `-PallowScreenshots` allows screenshots in it.

**Releases.** Pushing a tag such as `v1.0.0` builds the packages for Android, Windows, Linux and macOS and
puts them on GitHub, see `.github/workflows/release.yml`; `v1.0.0-rc1` makes a pre-release. The key for
signing the Android app is in the environment `release` and never in the same job as the build. Only what
is on `main` gets signed, and only with the certificate in `app/certificate.sha256`.

**Desktop.** Packages are made only for the system and processor the build runs on, and bring their own
small Java: the one of the JDK, so one older than the recorded version is refused. That version is in
`desktop/packaging/packaging.gradle`; raise it with every release. The packages are not signed, so
Windows warns at the first start, and macOS refuses it until you allow the app in System Settings,
Privacy & Security, with "Open Anyway". Compare the checksum before.

**Checksums.** Every library and tool that Gradle downloads has to have the checksum in
`gradle/verification-metadata.xml`. That does not cover the JDK (on GitHub its signature is checked), the
Android SDK, WiX and the Linux packages of the build computers. After a new version of anything, renew them and look at the
difference (the resource compiler's version is at the end of `app/build.gradle`):

    ./gradlew --write-verification-metadata sha256 resolveAll build :app:assembleDebugAndroidTest

## License

GPLv3, see `LICENSE`, which is also in the packages. What the desktop packages bring along is in
[Third-Party Notices](THIRD-PARTY-NOTICES.md).
