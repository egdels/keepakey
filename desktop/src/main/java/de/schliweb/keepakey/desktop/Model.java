package de.schliweb.keepakey.desktop;

import static de.schliweb.keepakey.desktop.Texts.text;

import de.schliweb.keepakey.kdbx.Draft;
import de.schliweb.keepakey.kdbx.Entry;
import de.schliweb.keepakey.kdbx.KdbxException;
import de.schliweb.keepakey.kdbx.KdbxException.Reason;
import de.schliweb.keepakey.kdbx.KeyFile;
import de.schliweb.keepakey.kdbx.Vault;
import de.schliweb.keepakey.desktop.VaultFile.Problem;
import de.schliweb.keepakey.desktop.SealedDraft.Editing;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import javafx.application.Platform;

/**
 * The open database and what can be done with it. Everything here runs on the JavaFX thread,
 * except reading, writing and key derivation, which take their time.
 */
final class Model {
    /** The windows, as far as the model has to tell them something. */
    interface View {
        /** Locked or unlocked, busy or not, or another message. */
        void refresh();

        void closeDialogs();

        void problem(String text);

        /** @param seen runs once the user has confirmed it */
        void info(String title, String text, Runnable seen);

        /** Exactly one of the two runs, after the answer. */
        void question(
                String title, String text, String yes, String no, Runnable action, Runnable otherwise);

        /** Somebody else has written the file; {@code reload} reads it again. */
        void conflict(boolean isEditing);

        void edit(Editing editing, String notice);

        /** What is typed in the editor right now, or null. */
        Editing editing();

        void closeEditor();

        /** The selected entry has been saved and should be seen. */
        void saved();
    }

    private static final int MAX_KEY_FILE = 16 << 20;

    private final Settings settings;
    private final View view;
    private ExecutorService worker = makeWorker();

    /** Was writing to {@code place} when the app locked, and goes on until that is done. */
    private record Unfinished(ExecutorService worker, Path place, long since) {
        boolean isRunning() {
            return !worker.isTerminated();
        }
    }

    private final List<Unfinished> unfinished = new ArrayList<>();

    /** Counts the lockings, so that what was started before one has no effect after it. */
    private int attempt;

    private boolean busy;
    private long busySince;

    /** Stands for the look at the file that is under way, or null. */
    private Object check;

    private Path path;
    private boolean backup;
    VaultFile file;
    private Vault vault;
    private SealedDraft.Key draftKey;
    private boolean usesKeyFile;
    private List<Entry> entries = List.of();
    private String selected;
    private String message;
    private String notice;
    private boolean offersKeyFile;
    private boolean saysOlder;

    /** The file opened without the key file it should need; see {@link #askAboutKeyFile}. */
    private boolean isDoubtful;

    /** What was typed and is still needed, to be overwritten when locking. */
    private Typed typed;

    /** What is being written right now, or null. */
    private Writing writing;

    /** Mostly one; more if one still waits for a former password. */
    private final List<SealedDraft> drafts = new ArrayList<>();

    Model(Settings settings, View view) {
        this.settings = settings;
        this.view = view;
        path = settings.file();
    }

    private static ExecutorService makeWorker() {
        return Executors.newSingleThreadExecutor(
                work -> {
                    Thread thread = new Thread(work, "database");
                    thread.setDaemon(true);
                    return thread;
                });
    }

    // ------------------------------------------------------------ looking

    boolean isOpen() {
        return vault != null;
    }

    boolean isBusy() {
        return busy;
    }

    /** Not the moment to lock or to quit; but a share that does not answer must not prevent it. */
    boolean isWriting() {
        return busy && isOpen() && System.nanoTime() - busySince < 30_000_000_000L;
    }

    /** Whether what is being written still needs the key; the rest goes on without after locking. */
    boolean isEncrypting() {
        return isWriting() && writing != null && !writing.isEncoded();
    }

    /** Something is still on its way to the disk, also if the app has locked since. */
    boolean isSaving() {
        long now = System.nanoTime();
        return isWriting()
                || unfinished.stream()
                        .anyMatch(one -> one.isRunning() && now - one.since < 30_000_000_000L);
    }

    /** Unlocking has to wait for what was being written to this file when the app locked. */
    boolean waitsForSaving() {
        return busy && !isOpen() && !stillWriting(path).isEmpty();
    }

    private List<ExecutorService> stillWriting(Path place) {
        return unfinished.stream()
                .filter(one -> one.isRunning() && one.place.equals(place))
                .map(Unfinished::worker)
                .toList();
    }

    /** Also while locked there may be something that should not stay for long. */
    boolean holdsFoundDraft() {
        return !isOpen() && drafts.stream().anyMatch(draft -> draft.open() != null);
    }

    /** What is being written is written to the end; nothing else is waited for. */
    void close() {
        boolean waits = busy && isOpen() || isSaving();
        long until = System.nanoTime() + (isSaving() ? 20_000_000_000L : 2_000_000_000L);
        List<ExecutorService> last = new ArrayList<>();
        if (busy) {
            last.add(worker);
        }
        unfinished.stream().filter(Unfinished::isRunning).forEach(one -> last.add(one.worker));
        lock();
        if (waits) {
            try {
                for (ExecutorService one : last) {
                    one.awaitTermination(until - System.nanoTime(), TimeUnit.NANOSECONDS);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    Path path() {
        return path;
    }

    /** A backup is only looked at: what was changed in it would never reach the user's file. */
    boolean isBackup() {
        return backup;
    }

    /** Only looked at, until the user has answered. */
    boolean isDoubtful() {
        return isDoubtful;
    }

    boolean canEdit() {
        return isOpen() && !busy && !backup && !isDoubtful && view.editing() == null;
    }

    boolean hasDraft() {
        return !drafts.isEmpty();
    }

    boolean usesKeyFile() {
        return usesKeyFile;
    }

    boolean isOldFormat() {
        return isOpen() && vault.isOldFormat();
    }

    boolean offersKeyFile() {
        return offersKeyFile;
    }

    Path keyFile() {
        return settings.keyFile();
    }

    String message() {
        return message;
    }

    String notice() {
        return notice;
    }

    List<Entry> entries() {
        return entries;
    }

    List<Vault.Group> groups() {
        return isOpen() ? vault.groups() : List.of();
    }

    Entry selected() {
        for (Entry entry : entries) {
            if (entry.id().equals(selected)) {
                return entry;
            }
        }
        return null;
    }

    void select(String id) {
        selected = id;
    }

    Path backups() {
        if (path == null || (file != null && file.hasRelatives())) {
            return settings.backups();
        }
        Path own = new VaultFile(path, settings.backups()).backups();
        return Files.isDirectory(own) ? own : settings.backups();
    }

    /** For short questions about files: a share that does not answer must not stop the window. */
    static <T> T soon(Callable<T> question) throws IOException {
        FutureTask<T> task = new FutureTask<>(question);
        Thread thread = new Thread(task, "file");
        thread.setDaemon(true);
        thread.start();
        try {
            return task.get(2, TimeUnit.SECONDS);
        } catch (ExecutionException | TimeoutException e) {
            throw new IOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(e);
        }
    }

    // ------------------------------------------------------------ the file

    void choose(Path chosen) {
        Path full = chosen.toAbsolutePath().normalize();
        if (full.equals(path) && isOpen()) {
            return;
        }
        if (!full.equals(path)) {
            lock();
            drafts.clear();
            path = full;
            backup = isInBackups(full);
        }
        message = null;
        offersKeyFile = false;
        if (!backup) {
            settings.setFile(full);
        }
        view.refresh();
    }

    /** Also if the way there leads through a link. */
    private boolean isInBackups(Path chosen) {
        Path all = settings.backups();
        if (chosen.startsWith(all)) {
            return true;
        }
        try {
            return soon(() -> chosen.toRealPath().startsWith(all.toRealPath()));
        } catch (IOException e) {
            return false; // no backups yet, or no such file
        }
    }

    void backToOwnFile() {
        lock();
        path = settings.file();
        backup = false;
        view.refresh();
    }

    /**
     * Makes a new database and opens it; the one that was open before is locked then. Never over
     * another file. {@code password} is overwritten.
     *
     * @param refused gets what is wrong
     */
    void create(char[] password, Path place, Consumer<String> refused) {
        if (busy) {
            Arrays.fill(password, '\0');
            return;
        }
        Memory.use();
        Path target = withEnding(place.toAbsolutePath().normalize());
        Typed entered = hold(password);
        run(
                () -> {
                    if (isInBackups(target)) {
                        throw new Refused(text("create.backups"));
                    }
                    String name = target.getFileName().toString();
                    byte[] key = Vault.key(entered.take(0), null);
                    boolean isMade = false;
                    boolean isDone = false;
                    try {
                        Vault made =
                                Vault.create(
                                        name.substring(0, name.length() - ENDING.length()),
                                        key,
                                        Instant.now());
                        byte[] data;
                        try {
                            data = made.encoded();
                        } finally {
                            made.forget();
                        }
                        try (SeekableByteChannel out = createNew(target)) {
                            isMade = true;
                            ByteBuffer left = ByteBuffer.wrap(data);
                            while (left.hasRemaining()) {
                                out.write(left);
                            }
                        }
                        VaultFile source = new VaultFile(target, settings.backups());
                        byte[] there = source.read();
                        if (!Arrays.equals(there, data)) {
                            throw new IOException("differs");
                        }
                        source.setKeyFileNeeded(null); // of a former database in this place
                        Opened opened = open(source, there, List.of(key), false, false);
                        isDone = true;
                        return opened;
                    } catch (FileAlreadyExistsException e) {
                        throw new Refused(text("create.exists"));
                    } catch (IOException e) {
                        throw new Refused(text("create.failed"));
                    } finally {
                        Arrays.fill(key, (byte) 0);
                        if (isMade && !isDone) { // without an entry in it
                            Files.deleteIfExists(target);
                        }
                    }
                },
                (opened, error) -> {
                    if (error != null) {
                        Memory.wipe();
                        refused.accept(
                                error instanceof Refused
                                        ? error.getMessage()
                                        : text("create.failed"));
                        view.refresh();
                        return;
                    }
                    lock();
                    drafts.clear();
                    path = target;
                    backup = false;
                    settings.setFile(target);
                    settings.setKeyFile(null); // of a former database in this place
                    show(opened);
                    view.refresh();
                    view.info(text("create.done.title"), text("create.done.text"), () -> {});
                },
                error -> {
                    if (error == null) {
                        view.info(
                                target.getFileName().toString(), text("create.late"), () -> {});
                    }
                });
    }

    private static final String ENDING = ".kdbx";

    /**
     * With the ending exactly once: some systems' dialogs do not add it, and the one of macOS adds
     * it even to a name that has it.
     */
    private static Path withEnding(Path place) {
        String name = place.getFileName().toString();
        while (name.toLowerCase(Locale.ROOT).endsWith(ENDING)) {
            name = name.substring(0, name.length() - ENDING.length());
        }
        return place.resolveSibling(name + ENDING);
    }

    /** Never over another file; only the user may read it, or on Windows whoever may the folder. */
    private static SeekableByteChannel createNew(Path place) throws IOException {
        Set<OpenOption> options =
                Set.of(
                        StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.SYNC);
        try {
            return Files.newByteChannel(
                    place,
                    options,
                    PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            return Files.newByteChannel(place, options);
        }
    }

    void chooseKeyFile(Path chosen) {
        offersKeyFile = false;
        try {
            soon(() -> readKeyFile(chosen));
            settings.setKeyFile(chosen.toAbsolutePath().normalize());
            message = null;
            if (path != null && Nearness.isMaybeNear(chosen, path)) {
                view.info(text("keyfile.maybeNear.title"), text("keyfile.maybeNear.text"), () -> {});
            }
        } catch (IOException e) {
            message = text("keyfile.bad");
            offersKeyFile = true;
        }
        view.refresh();
    }

    private static byte[] readKeyFile(Path file) throws IOException, KdbxException {
        try (InputStream in = Files.newInputStream(file)) {
            byte[] bytes = in.readNBytes(MAX_KEY_FILE + 1);
            if (bytes.length == 0 || bytes.length > MAX_KEY_FILE) {
                throw new IOException("size");
            }
            return KeyFile.key(bytes);
        }
    }

    // ------------------------------------------------------------ locking

    /** What can be prepared beside the JavaFX thread is in here already. */
    private record Opened(
            VaultFile file,
            Vault vault,
            List<Entry> entries,
            boolean withKeyFile,
            String keyFileNeeded,
            SealedDraft.Key draftKey) {
        void forget() {
            vault.forget();
        }
    }

    /**
     * Passwords on their way to a key. A share that does not answer may hold that up for good, so
     * the locking overwrites them here.
     */
    private static final class Typed {
        private final char[][] texts;
        private boolean isForgotten;

        Typed(char[]... texts) {
            this.texts = texts;
        }

        /** A copy, which {@link Vault#key} overwrites. Never one that is overwritten already. */
        synchronized char[] take(int number) {
            if (isForgotten) {
                throw new CancellationException();
            }
            return texts[number].clone();
        }

        synchronized void forget() {
            isForgotten = true;
            for (char[] text : texts) {
                Arrays.fill(text, '\0');
            }
        }
    }

    /** Once the new file is encrypted, writing it needs no key any more. */
    private static final class Writing {
        private final Vault vault;
        private boolean isEncoded;
        private boolean isLocked;

        Writing(Vault vault) {
            this.vault = vault;
        }

        synchronized boolean isEncoded() {
            return isEncoded;
        }

        synchronized void encoded() {
            isEncoded = true;
            forgetIfDone();
        }

        synchronized void lock() {
            isLocked = true;
            forgetIfDone();
        }

        private void forgetIfDone() {
            if (isEncoded && isLocked) {
                vault.forget();
                Memory.wipe();
            }
        }
    }

    /** {@code password} is overwritten. */
    void unlock(char[] password) {
        if (busy || isOpen() || path == null) {
            Arrays.fill(password, '\0');
            return;
        }
        Memory.use();
        Path from = path;
        Path keyFile = settings.keyFile();
        boolean isBackup = backup;
        List<SealedDraft> waiting = List.copyOf(drafts);
        List<ExecutorService> former = stillWriting(from);
        message = null;
        offersKeyFile = false;
        Typed entered = hold(password);
        run(
                () -> {
                    // What was being written when the app locked may still be on its way, on a
                    // slow share for long. Read before that, the file would be the old one, and
                    // the next saving would meet the last one. Locking gives the waiting up.
                    for (ExecutorService one : former) {
                        one.awaitTermination(Long.MAX_VALUE, TimeUnit.NANOSECONDS);
                    }
                    // Reading comes first: no key waits for a share.
                    byte[] second = null;
                    boolean isMissing = false;
                    try {
                        second = keyFile == null ? null : readKeyFile(keyFile);
                    } catch (IOException | KdbxException e) {
                        isMissing = true;
                    }
                    VaultFile source = new VaultFile(from, settings.backups());
                    byte[] data = source.read();
                    // With the key file, and without: it may have been removed from the database
                    // elsewhere, or not yet be needed by an older backup.
                    List<byte[]> keys = new ArrayList<>();
                    Opened opened = null;
                    byte[] right = {};
                    boolean isDone = false;
                    try {
                        if (second != null) {
                            keys.add(Vault.key(entered.take(0), second));
                        }
                        keys.add(Vault.key(entered.take(0), null));
                        opened = open(source, data, keys, second != null, isBackup);
                        if (opened.withKeyFile && !isBackup) {
                            // Known from now on, whatever becomes of the settings.
                            source.setKeyFileNeeded(keyFile.getFileName().toString());
                        }
                        right = opened.vault.key();
                        unseal(waiting, List.of(right));
                        isDone = true;
                        return opened;
                    } catch (KdbxException e) {
                        // The password may be the former one, which still opens a draft.
                        unseal(waiting, keys);
                        if (!isWrongKey(e)) {
                            throw e;
                        }
                        if (!isBackup && opensNewestCopy(source, data, keys)) {
                            throw new Changed();
                        }
                        throw isMissing ? new KeyFileMissing() : e;
                    } finally {
                        keys.forEach(one -> Arrays.fill(one, (byte) 0));
                        Arrays.fill(right, (byte) 0);
                        if (second != null) {
                            Arrays.fill(second, (byte) 0);
                        }
                        if (!isDone && opened != null) {
                            opened.forget();
                        }
                    }
                },
                (opened, error) -> {
                    if (error != null) {
                        Memory.wipe(); // of the password there was a text
                        message = describe(error);
                        offersKeyFile =
                                isWrongKey(error)
                                        || error instanceof KeyFileMissing
                                        || error instanceof Changed;
                        view.refresh();
                        return;
                    }
                    show(opened);
                    askAboutKeyFile(opened.keyFileNeeded);
                    view.refresh();
                    greet();
                });
    }

    private Typed hold(char[]... texts) {
        forgetTyped();
        typed = new Typed(texts);
        return typed;
    }

    private void forgetTyped() {
        if (typed != null) {
            typed.forget();
            typed = null;
        }
    }

    /**
     * A single changed bit can look like another password, and only the copy can tell. Asked only
     * if the file is not the one that was here last, so a slip of the finger costs no time.
     */
    private static boolean opensNewestCopy(VaultFile source, byte[] data, List<byte[]> keys) {
        Path copy = source.newestCopy();
        if (copy == null) {
            return false;
        }
        byte[] last;
        try {
            last = Files.readAllBytes(copy);
        } catch (IOException e) {
            return false;
        }
        for (byte[] one : Arrays.equals(last, data) ? List.<byte[]>of() : keys) {
            try {
                Vault.open(last, one).forget();
                return true;
            } catch (KdbxException e) {
                // the next one
            }
        }
        return false;
    }

    /**
     * Whoever controls the share can put a state from before the key file there, and new entries
     * would then be protected by the password alone. Nothing is written until the user says that
     * the key file was removed on purpose.
     *
     * @param needed the name of the key file the database needed before, as kept with its copies:
     *     the settings forget theirs when another database is chosen. Or null
     */
    private void askAboutKeyFile(String needed) {
        Path known = settings.keyFile();
        if (backup || usesKeyFile || known == null && needed == null) {
            return;
        }
        isDoubtful = true;
        notice = text("factor.notice");
        int mine = attempt;
        VaultFile asked = file;
        view.question(
                text("factor.title"),
                text("factor.text", known == null ? needed : known.getFileName()),
                text("factor.yes"),
                text("factor.no"),
                () -> {
                    if (mine == attempt) {
                        settings.setKeyFile(null);
                        asked.setKeyFileNeeded(null);
                        isDoubtful = false;
                        notice = null;
                        view.refresh();
                        greet();
                    }
                },
                () -> {});
    }

    private static void unseal(List<SealedDraft> drafts, List<byte[]> keys) {
        for (SealedDraft draft : drafts) {
            for (byte[] one : draft.open() == null ? keys : List.<byte[]>of()) {
                if (draft.unseal(one)) {
                    break;
                }
            }
        }
    }

    /** The key file is set but not there, e.g. on a stick that is not plugged in. */
    private static final class KeyFileMissing extends Exception {
        private static final long serialVersionUID = 1L;
    }

    /** The password does not open the file, but still the last copy of it. */
    private static final class Changed extends Exception {
        private static final long serialVersionUID = 1L;
    }

    private static Opened open(
            VaultFile source,
            byte[] data,
            List<byte[]> keys,
            boolean firstIsWithKeyFile,
            boolean isBackup)
            throws KdbxException {
        KdbxException first = null;
        for (byte[] one : keys) {
            Vault opened = null;
            boolean isDone = false;
            try {
                opened = Vault.open(data, one);
                List<Entry> found = opened.entries();
                SealedDraft.Key forDrafts = SealedDraft.Key.make(one, opened);
                if (!isBackup) {
                    try {
                        // So that the last known state is at hand if an older file takes its place.
                        source.describe(opened.id(), opened.lastChange());
                        source.keep(data, Instant.now());
                    } catch (IOException e) {
                        // Saving says so: without a copy nothing is written.
                    }
                }
                boolean withKeyFile = firstIsWithKeyFile && one == keys.getFirst();
                String needed = isBackup || withKeyFile ? null : source.keyFileNeeded();
                isDone = true;
                return new Opened(source, opened, found, withKeyFile, needed, forDrafts);
            } catch (KdbxException e) {
                if (!isWrongKey(e)) {
                    throw e; // this key fits, so it is the file: that says more
                }
                // If none fits, the first one's answer counts.
                first = first == null ? e : first;
            } finally {
                if (!isDone && opened != null) {
                    opened.forget();
                }
            }
        }
        throw first;
    }

    private static boolean isWrongKey(Exception e) {
        return e instanceof KdbxException known
                && (known.reason() == Reason.WRONG_PASSWORD
                        || known.reason() == Reason.WRONG_PASSWORD_OR_DAMAGED);
    }

    private String describe(Exception error) {
        if (error instanceof KeyFileMissing) {
            return text("keyfile.missing", settings.keyFile().getFileName());
        }
        if (error instanceof Changed) {
            return text("error.changed");
        }
        if (!(error instanceof KdbxException known)) {
            return text("error.read");
        }
        return switch (known.reason()) {
            case WRONG_PASSWORD -> text("error.password");
            case WRONG_PASSWORD_OR_DAMAGED -> text("error.passwordOrDamaged");
            case NOT_KDBX -> text("error.notKdbx");
            case UNSUPPORTED -> text("error.unsupported");
            case TOO_MUCH_MEMORY -> text("error.memory");
            case DAMAGED, VERIFICATION -> text("error.damaged");
        };
    }

    private void show(Opened opened) {
        file = opened.file;
        usesKeyFile = opened.withKeyFile;
        draftKey = opened.draftKey;
        show(opened.vault, opened.entries);
        // Said until the user has confirmed it, also if the app was locked or closed before.
        if (!backup && !saysOlder && file.hasComeBack()) {
            VaultFile warned = file;
            int mine = attempt;
            saysOlder = true;
            view.info(
                    text("older.title"),
                    text(warned.isCertainlyOlder() ? "older.text" : "older.maybe"),
                    () -> {
                        warned.acknowledge();
                        saysOlder = false;
                        if (mine == attempt) {
                            greet();
                        }
                    });
        }
    }

    private void show(Vault now, List<Entry> found) {
        if (vault != null) {
            vault.forget();
        }
        vault = now;
        entries = found;
        Memory.wipe(); // reading and writing leave a lot behind
    }

    /** Nothing may be changed before it is clear that this is the right file. */
    private void greet() {
        if (isOpen() && !backup && !isDoubtful && !saysOlder) {
            sayWeak();
            restoreDraft(true);
        }
    }

    private void sayWeak() {
        if (vault.isUnproven()) {
            view.info(text("unproven.title"), text("unproven.text"), () -> {});
        }
        boolean isWeak;
        try {
            isWeak = vault.isWeak();
        } catch (KdbxException e) {
            return;
        }
        if (isWeak && !settings.toldWeak()) {
            String text = text("weak.text");
            view.question(
                    text("weak.title"),
                    vault.isOldFormat() ? text + "\n\n" + text("weak.old") : text,
                    text("weak.yes"),
                    text("weak.no"),
                    () -> {
                        settings.setToldWeak();
                        modernise();
                    },
                    settings::setToldWeak);
        }
    }

    private void modernise() {
        if (canEdit()) {
            save(
                    changed -> {
                        changed.modernise();
                        return false;
                    },
                    () -> view.info(text("weak.done"), "", () -> {}),
                    null,
                    null);
        }
    }

    /** Also ends an unlocking that takes too long. */
    void lock() {
        attempt++;
        stopChecking();
        if (busy) {
            ExecutorService last = worker;
            worker = makeWorker(); // the last one may be waiting for a share
            if (isOpen()) {
                last.shutdown(); // what is being written is written to the end
                if (writing != null) {
                    unfinished.removeIf(one -> !one.isRunning());
                    unfinished.add(new Unfinished(last, path, busySince));
                }
            } else {
                last.shutdownNow();
            }
        }
        boolean leavesTraces = vault != null || busy || holdsFoundDraft();
        try {
            try {
                sealDrafts();
            } finally {
                view.closeDialogs();
            }
        } finally { // whatever goes wrong before: after this nothing can be read any more
            if (vault != null) {
                vault.forget();
            }
            if (writing != null) {
                writing.lock();
                writing = null;
            }
            forgetTyped();
            draftKey = null;
            vault = null;
            file = null;
            entries = List.of();
            selected = null;
            notice = null;
            message = null;
            offersKeyFile = false;
            saysOlder = false;
            isDoubtful = false;
            busy = false;
            if (leavesTraces) {
                Memory.wipe();
            }
        }
        view.refresh();
    }

    private void sealDrafts() {
        if (draftKey == null) {
            drafts.forEach(SealedDraft::close); // they take the password again
            return;
        }
        // Those whose former password was entered take the present one from now on.
        drafts.replaceAll(
                draft -> {
                    Editing editing = draft.open();
                    draft.close();
                    return editing == null ? draft : new SealedDraft(editing, draftKey);
                });
        Editing editing = view.editing();
        if (editing != null && editing.isChanged()) {
            drafts.add(new SealedDraft(editing, draftKey));
        }
    }

    /** Goes on with what was being edited when the app locked. */
    private void restoreDraft(boolean saysWhichWait) {
        while (isOpen() && !busy && !isDoubtful && view.editing() == null) {
            SealedDraft ready = null;
            for (SealedDraft draft : drafts) {
                if (ready == null && draft.open() != null) {
                    ready = draft;
                }
            }
            if (ready == null) {
                if (!drafts.isEmpty() && saysWhichWait) {
                    view.info(text("draft.other.title"), text("draft.other.text"), () -> {});
                }
                return;
            }
            Editing editing = ready.open();
            ready.close();
            drafts.remove(ready);
            resume(editing, true);
        }
    }

    /** The next one, if there is another. */
    void editorClosed() {
        Memory.wipe();
        restoreDraft(false);
    }

    // ------------------------------------------------------------ work in the background

    /** Runs {@code task} beside the JavaFX thread, and {@code done} on it, unless locked. */
    private <T> void run(Callable<T> task, BiConsumer<T, Exception> done) {
        run(task, done, error -> {});
    }

    /** @param late runs instead of {@code done} if it was locked in the meantime */
    private <T> void run(
            Callable<T> task, BiConsumer<T, Exception> done, Consumer<Exception> late) {
        stopChecking();
        busy = true;
        busySince = System.nanoTime();
        int mine = attempt;
        view.refresh();
        worker.submit(
                () -> {
                    T result = null;
                    Exception error = null;
                    try {
                        result = task.call();
                    } catch (CancellationException e) {
                        Memory.wipe();
                        error = e; // only after a locking, so nobody waits for it
                    } catch (Exception e) {
                        error = e;
                    } catch (OutOfMemoryError | StackOverflowError e) {
                        error = new IOException(e);
                    }
                    T value = result;
                    Exception problem = error;
                    Platform.runLater(
                            () -> {
                                if (mine == attempt) {
                                    busy = false;
                                    forgetTyped();
                                    done.accept(value, problem);
                                } else {
                                    drop(value);
                                    late.accept(problem);
                                }
                            });
                });
    }

    /** What arrives after the locking. */
    private static void drop(Object result) {
        if (result instanceof Opened opened) {
            opened.forget();
            Memory.wipe();
        } else if (result instanceof Saved saved) {
            saved.forget();
            Memory.wipe();
        }
    }

    private Opened openAgain(Path from, Vault now, boolean withKeyFile)
            throws IOException, KdbxException {
        VaultFile source = new VaultFile(from, settings.backups());
        byte[] data = source.read();
        byte[] known = now.key(); // only now: the share may have taken its time
        try {
            return open(source, data, List.of(known), withKeyFile, false);
        } finally {
            Arrays.fill(known, (byte) 0);
        }
    }

    /** Takes over what another program or device has written, e.g. in a synchronised folder. */
    void checkFile() {
        // Not before the last answer, or one older state after the other could come in.
        if (!canEdit() || check != null || saysOlder) {
            return;
        }
        VaultFile known = file;
        Vault now = vault;
        Path from = path;
        boolean withKeyFile = usesKeyFile;
        Object token = new Object();
        check = token;
        worker.submit(
                () -> {
                    Opened opened = null;
                    Exception error = null;
                    try {
                        if (known.hasChangedElsewhere()) {
                            opened = openAgain(from, now, withKeyFile);
                        }
                    } catch (Exception e) {
                        error = e;
                    } catch (OutOfMemoryError | StackOverflowError e) {
                        error = new IOException(e);
                    }
                    Opened result = opened;
                    Exception problem = error;
                    Platform.runLater(
                            () -> {
                                boolean isWanted = check == token;
                                check = isWanted ? null : check;
                                if (isWanted && canEdit()) {
                                    checked(result, problem);
                                } else {
                                    drop(result);
                                }
                            });
                });
    }

    /** A hostile file or a slow share must not keep anything else waiting. */
    private void stopChecking() {
        if (check != null) {
            check = null;
            worker.shutdownNow();
            worker = makeWorker();
        }
    }

    private void checked(Opened opened, Exception error) {
        if (error != null) {
            lock();
            message = isWrongKey(error) ? text("error.keyChanged") : describe(error);
            offersKeyFile = isWrongKey(error);
            view.refresh();
        } else if (opened != null) {
            notice = text("notice.reloaded");
            show(opened);
            view.refresh();
        }
    }

    // ------------------------------------------------------------ changing

    /** Says what the user has to put right; nothing was changed. */
    private static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;

        Refused(String message) {
            super(message);
        }
    }

    private interface Change {
        /** Returns whether it has another key now. */
        boolean apply(Vault vault) throws Exception;
    }

    private record Saved(
            Vault vault, List<Entry> entries, SealedDraft.Key newDraftKey) {
        void forget() {
            vault.forget();
        }
    }

    void newEntry() {
        if (canEdit() && !groups().isEmpty()) {
            String group = groups().getFirst().id();
            Entry near = selected();
            for (Vault.Group one : groups()) {
                if (near != null && one.path().equals(near.path())) {
                    group = one.id();
                }
            }
            view.edit(new Editing(Vault.newId(), true, group, Draft.EMPTY, Draft.EMPTY), null);
        }
    }

    void edit() {
        Draft draft = canEdit() && selected != null ? vault.draft(selected) : null;
        if (draft != null) {
            view.edit(new Editing(selected, false, "", draft, draft), null);
        }
    }

    /** Saves what was typed; the editor stays open if that fails. */
    void save(Editing editing) {
        if (busy || !isOpen()) {
            return;
        }
        String id = editing.id();
        boolean isThere = vault.draft(id) != null;
        if (!isThere && !(editing.isNew() && hasGroup(editing.group()))) {
            resume(editing, false); // says what is missing, and where it goes instead
            return;
        }
        save(
                changed -> {
                    if (isThere) {
                        changed.update(id, editing.draft(), Instant.now());
                    } else {
                        changed.add(id, editing.draft(), editing.group(), Instant.now());
                    }
                    return false;
                },
                () -> {
                    selected = id;
                    view.closeEditor();
                    view.saved();
                },
                null,
                null);
    }

    private boolean hasGroup(String id) {
        return groups().stream().anyMatch(group -> group.id().equals(id));
    }

    /** @param next what is selected then, or null */
    void trash(String id, String next) {
        if (canEdit() && vault.draft(id) != null) {
            save(
                    changed -> {
                        changed.trash(id, Instant.now());
                        return false;
                    },
                    () -> selected = next,
                    null,
                    null);
        }
    }

    /**
     * @param refused what to do with the reason if it is the user who has to change something; or
     *     null
     * @param undo if the file has not been changed; gets whether that is certain. Or null
     */
    private void save(Change change, Runnable done, Consumer<String> refused, Consumer<Boolean> undo) {
        if (busy) {
            return;
        }
        Vault changed = vault.copy(); // now: locking overwrites the key of this one
        VaultFile target = file;
        Path place = path;
        boolean isNewKey = refused != null;
        Writing mine = new Writing(changed);
        writing = mine;
        run(
                () -> {
                    boolean mayBeWritten = false;
                    try {
                        SealedDraft.Key newDraftKey = null;
                        if (change.apply(changed)) {
                            byte[] newKey = changed.key();
                            newDraftKey = SealedDraft.Key.make(newKey, changed);
                            Arrays.fill(newKey, (byte) 0);
                        }
                        List<Entry> found = changed.entries();
                        target.describe(changed.id(), changed.lastChange());
                        byte[] data = changed.encoded();
                        mine.encoded();
                        mayBeWritten = true;
                        target.write(data, Instant.now());
                        return new Saved(changed, found, newDraftKey);
                    } catch (Exception | OutOfMemoryError | StackOverflowError e) {
                        changed.forget();
                        boolean isUnchanged =
                                !mayBeWritten
                                        || e instanceof Problem known
                                                && known.kind() != Problem.Kind.UNCERTAIN;
                        if (undo != null && isUnchanged) {
                            undo.accept(
                                    !(e instanceof Problem known && known.wasAttempted()));
                        }
                        throw e;
                    }
                },
                (saved, error) -> {
                    writing = null;
                    if (error == null) {
                        notice = null;
                        if (saved.newDraftKey != null) {
                            draftKey = saved.newDraftKey;
                        }
                        show(saved.vault, saved.entries);
                        done.run();
                        view.refresh();
                        return;
                    }
                    view.refresh();
                    notSaved(error, refused);
                },
                error -> savedLate(error, place, isNewKey));
    }

    /** It was locked while this was being written; what came of it must not stay unsaid. */
    private void savedLate(Exception error, Path place, boolean isNewKey) {
        boolean isUncertain =
                error instanceof Problem known && known.kind() == Problem.Kind.UNCERTAIN;
        String said;
        if (error == null) {
            if (!isNewKey) {
                return;
            }
            said = text("late.newKey");
        } else if (isUncertain) {
            said = text(isNewKey ? "save.uncertainKey" : "save.uncertain");
        } else {
            said = text(isNewKey ? "late.sameKey" : "late.notSaved");
        }
        if (isOpen() || busy || !place.equals(path)) {
            view.info(place.getFileName().toString(), said, () -> {});
        } else {
            message = said;
            view.refresh();
        }
    }

    private void notSaved(Exception error, Consumer<String> refused) {
        if (error instanceof Refused reason) {
            refused.accept(reason.getMessage());
            return;
        }
        boolean isNewKey = refused != null;
        if (!(error instanceof Problem known)) {
            view.problem(text(error instanceof KdbxException ? "save.verification" : "save.failed"));
            return;
        }
        switch (known.kind()) {
            case CHANGED_ELSEWHERE -> {
                if (isNewKey) {
                    view.closeDialogs();
                }
                view.conflict(view.editing() != null);
            }
            case UNCERTAIN -> view.problem(text(isNewKey ? "save.uncertainKey" : "save.uncertain"));
            case READ_ONLY -> view.problem(text("save.readOnly"));
            case NO_BACKUP -> view.problem(text("save.noBackup"));
            case NOT_WRITTEN -> view.problem(text("save.failed"));
        }
    }

    /** After a conflict: reads the file anew and keeps what is being edited. */
    void reload() {
        if (busy || !isOpen()) {
            return;
        }
        Path from = path;
        Vault now = vault;
        boolean withKeyFile = usesKeyFile;
        run(
                () -> openAgain(from, now, withKeyFile),
                (opened, error) -> {
                    if (error == null) {
                        Editing typed = view.editing();
                        Editing editing = typed == null ? null : typed.plain();
                        show(opened);
                        view.refresh();
                        if (editing != null) {
                            resume(editing, false);
                        }
                    } else if (isWrongKey(error)) {
                        lock(); // seals what is being edited
                        message = text("error.keyChanged");
                        offersKeyFile = true;
                        view.refresh();
                    } else {
                        view.refresh();
                        view.problem(describe(error));
                    }
                });
    }

    /**
     * Goes on with an entry on top of what the file holds now.
     *
     * @param afterLocking what was being written then may have been written after all
     */
    private void resume(Editing typed, boolean afterLocking) {
        Draft theirs = vault.draft(typed.id());
        if (theirs != null) {
            Draft.Merged merged = Draft.merge(typed.before(), typed.draft(), theirs);
            selected = typed.id();
            if (afterLocking && merged.draft().equals(theirs)) {
                view.saved();
                return;
            }
            String names =
                    String.join(", ", merged.conflicts().stream().map(Model::fieldName).toList());
            view.edit(
                    new Editing(typed.id(), false, "", theirs, merged.draft()),
                    names.isEmpty() ? null : text("edit.conflict", names));
            return;
        }
        boolean hasGroup = hasGroup(typed.group());
        String group = hasGroup ? typed.group() : groups().getFirst().id();
        String notice =
                !typed.isNew() ? text("edit.gone") : hasGroup ? null : text("edit.noGroup");
        String id = typed.isNew() ? typed.id() : Vault.newId();
        view.edit(new Editing(id, true, group, Draft.EMPTY, typed.draft()), notice);
    }

    static String fieldName(String name) {
        return switch (name) {
            case "Title" -> text("title");
            case "UserName" -> text("userName");
            case "Password" -> text("password");
            case "URL" -> text("url");
            case "Notes" -> text("notes");
            default -> name;
        };
    }

    // ------------------------------------------------------------ the master password

    /** Whether it opens the database, as long as that takes no key file. */
    boolean isPassword(char[] password) {
        byte[] made = Vault.key(password, null);
        try {
            return isOpen() && vault.isKey(made);
        } finally {
            Arrays.fill(made, (byte) 0);
        }
    }

    /** Null without one. */
    private static byte[] readSecond(Path keyFile) throws Refused {
        try {
            return keyFile == null ? null : readKeyFile(keyFile);
        } catch (IOException | KdbxException e) {
            throw new Refused(text("keyfile.missing", keyFile.getFileName()));
        }
    }

    /** {@code password} is overwritten. */
    private static void require(char[] password, byte[] keyFile, Vault vault) throws Refused {
        byte[] made = Vault.key(password, keyFile);
        boolean isRight = vault.isKey(made);
        Arrays.fill(made, (byte) 0);
        if (!isRight) {
            throw new Refused(text("key.wrong"));
        }
    }

    /** @param refused gets what is wrong */
    void changePassword(char[] current, char[] fresh, Consumer<String> refused) {
        Path keyFile = usesKeyFile ? settings.keyFile() : null;
        if (busy || !isOpen()) {
            Arrays.fill(current, '\0');
            Arrays.fill(fresh, '\0');
            return;
        }
        Typed entered = hold(current, fresh);
        save(
                changed -> {
                    byte[] second = readSecond(keyFile);
                    require(entered.take(0), second, changed);
                    byte[] made = Vault.key(entered.take(1), second);
                    if (changed.isKey(made)) {
                        throw new Refused(text("key.same"));
                    }
                    changed.changeKey(made, Instant.now());
                    Arrays.fill(made, (byte) 0);
                    return true;
                },
                () -> {
                    view.closeDialogs();
                    view.info(text("key.changed.title"), text("key.changed.text"), () -> {});
                },
                refused,
                null);
    }

    /** Makes a key file, and only once it is safely written changes the database. */
    void addKeyFile(char[] password, Path place, Consumer<String> refused) {
        Path target = place.toAbsolutePath().normalize();
        Path database = path;
        Path former = settings.keyFile();
        VaultFile source = file;
        boolean[] isMade = {false};
        if (busy || !isOpen()) {
            Arrays.fill(password, '\0');
            return;
        }
        Typed entered = hold(password);
        boolean isMaybeNear = Nearness.isMaybeNear(target, database);
        save(
                changed -> {
                    require(entered.take(0), null, changed);
                    byte[] made = KeyFile.make();
                    byte[] second;
                    try {
                        if (Nearness.isNear(target, database)) {
                            throw new Refused(text("keyfile.near"));
                        }
                        try (SeekableByteChannel out = createPrivate(target)) {
                            isMade[0] = true;
                            ByteBuffer left = ByteBuffer.wrap(made);
                            while (left.hasRemaining()) {
                                out.write(left);
                            }
                        }
                        second = readKeyFile(target);
                        if (!Arrays.equals(second, KeyFile.key(made))) {
                            throw new IOException("differs");
                        }
                    } catch (FileAlreadyExistsException e) {
                        throw new Refused(text("keyfile.exists"));
                    } catch (IOException e) {
                        throw new Refused(text("keyfile.failed"));
                    }
                    // Before the change, so that the app finds it whatever happens next.
                    settings.setKeyFile(target, database);
                    source.setKeyFileNeeded(target.getFileName().toString());
                    byte[] both = Vault.key(entered.take(0), second);
                    Arrays.fill(made, (byte) 0);
                    Arrays.fill(second, (byte) 0);
                    changed.changeKey(both, Instant.now());
                    Arrays.fill(both, (byte) 0);
                    return true;
                },
                () -> {
                    usesKeyFile = true;
                    view.closeDialogs();
                    String text = text("keyfile.added.text");
                    view.info(
                            text("keyfile.added.title"),
                            isMaybeNear ? text + "\n\n" + text("keyfile.maybeNear.text") : text,
                            () -> {});
                },
                refused,
                isCertain -> {
                    if (isMade[0]) {
                        settings.setKeyFile(former, database);
                    }
                    // No database needs it, and it would be in the way of the next attempt.
                    if (isMade[0] && isCertain) {
                        source.setKeyFileNeeded(null);
                        try {
                            Files.deleteIfExists(target);
                        } catch (IOException e) {
                            // then another name has to be chosen
                        }
                    }
                });
    }

    /**
     * Writes what is attached to an entry where the user wants it. It is not encrypted there; only
     * the user may read the file. A file of that name gives way: the user was asked where the name
     * was chosen.
     *
     * @param place which of {@link Entry#attachments}
     */
    void saveAttachment(String id, int place, Path target) {
        Vault from = vault;
        if (from == null || busy) {
            return;
        }
        run(
                () -> {
                    byte[] content = from.attachment(id, place);
                    if (content == null) {
                        throw new NoSuchFileException(target.toString());
                    }
                    try {
                        Files.deleteIfExists(target);
                        try (SeekableByteChannel out = createPrivate(target)) {
                            ByteBuffer all = ByteBuffer.wrap(content);
                            while (all.hasRemaining()) {
                                out.write(all);
                            }
                        }
                    } finally {
                        Arrays.fill(content, (byte) 0);
                    }
                    return true;
                },
                (done, error) -> {
                    view.refresh();
                    if (error == null) {
                        view.info(text("attachment.saved.title"), text("attachment.saved.text", target), () -> {});
                    } else {
                        view.problem(text("attachment.failed"));
                    }
                });
    }

    /** Never over another file, and only the user may read it. */
    private static SeekableByteChannel createPrivate(Path place) throws IOException {
        Set<OpenOption> options =
                Set.of(
                        StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.SYNC);
        try {
            return Files.newByteChannel(
                    place,
                    options,
                    PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            // Windows
        }
        try {
            return Files.newByteChannel(place, options, onlyForTheUser());
        } catch (FileAlreadyExistsException e) {
            throw e;
        } catch (UnsupportedOperationException | IOException e) {
            return Files.newByteChannel(place, options); // a stick without them
        }
    }

    private static FileAttribute<List<AclEntry>> onlyForTheUser() throws IOException {
        UserPrincipal user =
                FileSystems.getDefault()
                        .getUserPrincipalLookupService()
                        .lookupPrincipalByName(System.getProperty("user.name"));
        List<AclEntry> all =
                List.of(
                        AclEntry.newBuilder()
                                .setType(AclEntryType.ALLOW)
                                .setPrincipal(user)
                                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                                .build());
        return new FileAttribute<>() {
            @Override
            public String name() {
                return "acl:acl";
            }

            @Override
            public List<AclEntry> value() {
                return all;
            }
        };
    }

    void removeKeyFile(char[] password, Consumer<String> refused) {
        Path keyFile = settings.keyFile();
        VaultFile source = file;
        if (busy || !isOpen()) {
            Arrays.fill(password, '\0');
            return;
        }
        Typed entered = hold(password);
        save(
                changed -> {
                    byte[] second = readSecond(keyFile); // first: no password waits for a share
                    require(entered.take(0), second, changed);
                    byte[] made = Vault.key(entered.take(0), null);
                    changed.changeKey(made, Instant.now());
                    Arrays.fill(made, (byte) 0);
                    return true;
                },
                () -> {
                    usesKeyFile = false;
                    settings.setKeyFile(null);
                    source.setKeyFileNeeded(null);
                    view.closeDialogs();
                    view.info(text("keyfile.removed.title"), text("keyfile.removed.text"), () -> {});
                },
                refused,
                null);
    }
}
