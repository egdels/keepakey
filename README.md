# KeepAKey

Opens KeePass databases (`.kdbx`) on Android, Windows and Linux. No account, no cloud, no network
access. GPLv3.

- **Android** (9 and newer): finds, shows and copies. It only reads and never changes the file.
- **Desktop** (Windows, Linux): also changes entries, the master password and the key file.

KDBX 3.1, 4.0 and 4.1 with a password and optionally a key file; no `.kdb`, no Twofish, and no new
databases. KeepAKey is an independent project and has nothing to do with the makers of KeePass.

**Please note:** Nobody but the author and an AI has reviewed the code. The desktop app has been tried
on Linux, but not yet on a real Windows computer. Keep a copy of your database.

## Rules

- **No foreign code near the passwords.** Everything that touches the database is in `core` and uses
  only what Java and Android bring. Argon2, BLAKE2b, Salsa20 and ChaCha20 as KDBX needs them are
  implemented there, checked against the published test values and against databases written by other
  software. The Android app has no dependencies at all, the desktop app only JavaFX for its window.
  The build fails if that changes, or if a downloaded file does not have the recorded checksum.
- **No network.** The Android app does not even have the permission. The desktop app has no network
  code, though no system enforces that there. Another program copies the file, e.g. SambaLite.
- **Never lose anything.** Elements the app does not know (attachments, icons, tags, settings of
  other programs) are kept and written back. A file stays in the format it has.
- Simple to use comes right after safe: few buttons, no settings page.

## Android

- Locks when the screen goes off, after 60 s outside the app and after 2 min without a touch. Outside
  the app Android may let it happen up to a minute later.
- No screenshots, no preview among the recent apps, no backup, no windows of other apps on top
  (Android 12 and newer).
- A copied value is marked as sensitive and the clipboard is emptied within a minute, whatever it
  holds then: in the background Android does not let the app look.
- The file as last opened is kept, encrypted as it is, where only this app can read it. It steps in
  if the file is missing or incomplete, and the app says so.
- Fingerprint or face (optional, Android 11 and newer): the database's key, not the password, is
  stored encrypted. The key for it stays in the security hardware and is released for one use per
  successful strong biometric check. New fingerprints or faces on the device make it invalid.
- A key file is chosen once, when the password alone does not open the database. The app then keeps
  its key encrypted, with a key in the security hardware, and the file should be deleted from the
  phone. It must never be synchronised together with the database.
- While unlocked, passwords, hidden fields and attachments are in the app's memory only encrypted (see
  "In memory"). Titles, user names, addresses and notes are readable there.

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
state of the file comes back that it had read or written before a newer one, until that is confirmed.
It knows only what it has seen itself on this computer.

Backups are only for viewing in the app. To go back to one, copy it over the database yourself. They
and the settings (which database, where the key file is) are in `%LOCALAPPDATA%\KeepAKey` on Windows
and in `~/.local/share/keepakey` on Linux.

How it protects:

- Locks after 5 min without input, and when the computer wakes up: before the first key or movement
  has any effect. If something is being written at that moment, right after it.
- What was being typed is kept encrypted in memory until the unlocking, with a key that is as slow to
  guess at as the file's; quitting asks first.
- A copied value is cleared after 30 s and on quitting, and marked so that the clipboard histories of
  Windows and KDE leave it out. Text that is selected and copied goes the same way.
- A new master password or key file also brings the file to KDBX 4 with Argon2id if it had an older
  protection. The app says once if a file has one. Old copies of the file still open with the old
  password. Only the key file's **place** is remembered, so it has to be there for every unlocking.
- Locks before the computer sleeps or hibernates, and empties the clipboard: the system tells the app
  and waits a moment. On Linux that takes systemd.
- The key for what is encrypted in memory lies where the system does not write it to disk when memory
  is short.
- The free memory is overwritten some seconds after unlocking, saving and locking, and after something
  hidden was shown or copied, so that what Java has let go of is really gone.
- Java's door for debuggers is shut, and JavaFX' system libraries are part of the app instead of being
  unpacked into the user's home. A crash writes no memory to disk. Linux is also asked to keep
  debuggers out.
- A file whose key derivation would take hours, or more memory than sensible, is refused, and
  unlocking can be cancelled.

What it cannot do:

- No fingerprint or face: the password is needed every time.
- Other programs of the same user can watch the screen and the clipboard, on Windows and Linux (X11)
  the keyboard as well. They can also change the app's surroundings, e.g. start it with other Java
  options (`_JAVA_OPTIONS`) that open the door for debuggers again. A computer with a hostile program on
  it is no place for a password database.
- The password or entry you are looking at, editing or copying at that moment is readable in memory, and
  so are titles, user names, addresses and notes of all entries while unlocked. If memory is short, the
  system may write them to disk. Secrets belong in hidden fields, not in notes; an encrypted disk helps
  against the rest.
- If the computer goes to sleep too suddenly for the app to lock, e.g. with an empty battery, the key
  for what is encrypted in memory may be written to disk with everything else.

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
    ./gradlew :desktop:installer           desktop/build/installer: .msi (WiX Toolset) or .deb (fakeroot)

**Android.** The file for signing stands outside the project and holds `storeFile`, `storePassword`,
`keyAlias` and `keyPassword`; without it the package is not signed. Android's XML parser and ciphers
are not those of the JDK, so the core's tests also run there. In an emulator:

    ./gradlew :app:installDebug :app:installDebugAndroidTest
    adb shell am instrument -w de.schliweb.keepakey.test/de.schliweb.keepakey.CoreOnAndroid

Never use a debug build with real passwords: every computer the phone trusts for debugging can read
the app's memory there. `-PallowScreenshots` allows screenshots in it.

**Releases.** Pushing a tag such as `v1.0.0` builds the packages for Android, Windows and Linux and puts
them on GitHub, see `.github/workflows/release.yml`; `v1.0.0-rc1` makes a pre-release. The key for
signing the Android app is in the repository's secrets and never in the same job as the build.

**Desktop.** Packages are made only for the system and processor the build runs on, and bring their own
small Java: the one of the JDK, so an outdated one is refused. The oldest version allowed is in
`desktop/packaging/packaging.gradle`; raise it with every release. The packages are not signed, so
Windows warns at the first start. The app can also be built and started on macOS, but there is no
package to download.

**Checksums.** Every file the build downloads has to have the checksum in
`gradle/verification-metadata.xml`. After a new version of anything, renew them and look at the
difference (the resource compiler's version is at the end of `app/build.gradle`):

    ./gradlew --write-verification-metadata sha256 resolveAll build :app:assembleDebugAndroidTest

## License

GPLv3, see `LICENSE`. What the desktop packages bring along is in
[Third-Party Notices](THIRD-PARTY-NOTICES.md).
