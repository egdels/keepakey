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
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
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

    /** Counts the lockings, so that what was started before one has no effect after it. */
    private int attempt;

    private boolean busy;
    private long busySince;

    /** Stands for the look at the file that is under way, or null. */
    private Object check;

    private Path path;
    private boolean backup;
    private VaultFile file;
    private Vault vault;
    private SealedDraft.Key draftKey;
    private boolean usesKeyFile;
    private List<Entry> entries = List.of();
    private String selected;
    private String message;
    private String notice;
    private boolean offersKeyFile;
    private boolean saysOlder;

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

    /** What is being written is written to the end; nothing else is waited for. */
    void close() {
        boolean waits = busy && isOpen();
        int seconds = isWriting() ? 20 : 2;
        ExecutorService last = worker;
        lock();
        if (waits) {
            try {
                last.awaitTermination(seconds, TimeUnit.SECONDS);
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

    boolean canEdit() {
        return isOpen() && !busy && !backup && view.editing() == null;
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
        Path own = path == null ? null : new VaultFile(path, settings.backups()).backups();
        return own != null && Files.isDirectory(own) ? own : settings.backups();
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

    void chooseKeyFile(Path chosen) {
        offersKeyFile = false;
        try {
            soon(() -> readKeyFile(chosen));
            settings.setKeyFile(chosen.toAbsolutePath().normalize());
            message = null;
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
            SealedDraft.Key draftKey) {
        void forget() {
            vault.forget();
        }
    }

    /** {@code password} is overwritten. */
    void unlock(char[] password) {
        if (busy || isOpen() || path == null) {
            return;
        }
        Memory.use();
        Path from = path;
        Path keyFile = settings.keyFile();
        boolean isBackup = backup;
        List<SealedDraft> waiting = List.copyOf(drafts);
        message = null;
        offersKeyFile = false;
        run(
                () -> {
                    // With the key file, and without: it may have been removed from the database
                    // elsewhere, or not yet be needed by an older backup.
                    List<byte[]> keys = new ArrayList<>();
                    byte[] second = null;
                    boolean isMissing = false;
                    try {
                        second = keyFile == null ? null : readKeyFile(keyFile);
                    } catch (IOException | KdbxException e) {
                        isMissing = true;
                    }
                    if (second != null) {
                        keys.add(Vault.key(password.clone(), second));
                    }
                    keys.add(Vault.key(password, null));
                    try {
                        Opened opened = open(from, keys, second != null, isBackup);
                        byte[] right = opened.vault.key();
                        unseal(waiting, List.of(right));
                        Arrays.fill(right, (byte) 0);
                        return opened;
                    } catch (KdbxException e) {
                        // The password may be the former one, which still opens a draft.
                        unseal(waiting, keys);
                        throw isMissing && isWrongKey(e) ? new KeyFileMissing() : e;
                    } finally {
                        keys.forEach(one -> Arrays.fill(one, (byte) 0));
                    }
                },
                (opened, error) -> {
                    if (error != null) {
                        message = describe(error);
                        offersKeyFile = isWrongKey(error) || error instanceof KeyFileMissing;
                        view.refresh();
                        return;
                    }
                    show(opened);
                    view.refresh();
                    if (!isBackup) {
                        sayWeak();
                        restoreDraft(true);
                    }
                });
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

    private Opened open(Path from, List<byte[]> keys, boolean firstIsWithKeyFile, boolean isBackup)
            throws IOException, KdbxException {
        VaultFile source = new VaultFile(from, settings.backups());
        byte[] data = source.read();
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
                        source.keep(data, Instant.now());
                    } catch (IOException e) {
                        // Saving says so: without a copy nothing is written.
                    }
                }
                boolean withKeyFile = firstIsWithKeyFile && one == keys.getFirst();
                isDone = true;
                return new Opened(source, opened, found, withKeyFile, forDrafts);
            } catch (KdbxException e) {
                // If none fits, the first one's answer counts.
                first = first == null ? e : first;
                if (!isWrongKey(e)) {
                    break;
                }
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
            saysOlder = true;
            view.info(
                    text("older.title"),
                    text("older.text"),
                    () -> {
                        warned.acknowledge();
                        saysOlder = false;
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

    private void sayWeak() {
        boolean isWeak;
        try {
            isWeak = vault.isWeak();
        } catch (KdbxException e) {
            return;
        }
        if (isWeak && !settings.toldWeak()) {
            view.info(text("weak.title"), text("weak.text"), settings::setToldWeak);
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
            } else {
                last.shutdownNow();
            }
        }
        sealDrafts();
        view.closeDialogs();
        draftKey = null;
        if (vault != null) {
            vault.forget();
            Memory.wipe();
        }
        vault = null;
        file = null;
        entries = List.of();
        selected = null;
        notice = null;
        message = null;
        offersKeyFile = false;
        saysOlder = false;
        busy = false;
        view.refresh();
    }

    private void sealDrafts() {
        if (draftKey == null) {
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
        while (isOpen() && !busy && view.editing() == null) {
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
                        return;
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
                                    done.accept(value, problem);
                                } else {
                                    drop(value);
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
        byte[] known = now.key();
        try {
            return open(from, List.of(known), withKeyFile, false);
        } finally {
            Arrays.fill(known, (byte) 0);
        }
    }

    /** Takes over what another program or device has written, e.g. in a synchronised folder. */
    void checkFile() {
        if (!canEdit() || check != null) {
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
     * @param undo if the file certainly has not been changed; or null
     */
    private void save(Change change, Runnable done, Consumer<String> refused, Runnable undo) {
        if (busy) {
            return;
        }
        Vault changed = vault.copy(); // now: locking overwrites the key of this one
        VaultFile target = file;
        run(
                () -> {
                    try {
                        SealedDraft.Key newDraftKey = null;
                        if (change.apply(changed)) {
                            byte[] newKey = changed.key();
                            newDraftKey = SealedDraft.Key.make(newKey, changed);
                            Arrays.fill(newKey, (byte) 0);
                        }
                        List<Entry> found = changed.entries();
                        target.write(changed.encoded(), Instant.now());
                        return new Saved(changed, found, newDraftKey);
                    } catch (Exception | OutOfMemoryError | StackOverflowError e) {
                        changed.forget();
                        boolean isUncertain =
                                e instanceof Problem known
                                        && known.kind() == Problem.Kind.UNCERTAIN;
                        if (undo != null && !isUncertain) {
                            undo.run();
                        }
                        throw e;
                    }
                },
                (saved, error) -> {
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
                });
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
        save(
                changed -> {
                    byte[] second = readSecond(keyFile);
                    require(current, second, changed);
                    byte[] made = Vault.key(fresh, second);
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
        boolean[] isMade = {false};
        save(
                changed -> {
                    require(password.clone(), null, changed);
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
                    settings.setKeyFile(target);
                    byte[] both = Vault.key(password, second);
                    changed.changeKey(both, Instant.now());
                    Arrays.fill(both, (byte) 0);
                    return true;
                },
                () -> {
                    usesKeyFile = true;
                    view.closeDialogs();
                    view.info(text("keyfile.added.title"), text("keyfile.added.text"), () -> {});
                },
                refused,
                () -> {
                    // No database needs it, and it would be in the way of the next attempt.
                    if (isMade[0]) {
                        settings.setKeyFile(former);
                        try {
                            Files.deleteIfExists(target);
                        } catch (IOException e) {
                            // then another name has to be chosen
                        }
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
            return Files.newByteChannel(place, options); // Windows: the folder's apply
        }
    }

    void removeKeyFile(char[] password, Consumer<String> refused) {
        Path keyFile = settings.keyFile();
        save(
                changed -> {
                    require(password.clone(), readSecond(keyFile), changed);
                    byte[] made = Vault.key(password, null);
                    changed.changeKey(made, Instant.now());
                    Arrays.fill(made, (byte) 0);
                    return true;
                },
                () -> {
                    usesKeyFile = false;
                    settings.setKeyFile(null);
                    view.closeDialogs();
                    view.info(text("keyfile.removed.title"), text("keyfile.removed.text"), () -> {});
                },
                refused,
                null);
    }
}
