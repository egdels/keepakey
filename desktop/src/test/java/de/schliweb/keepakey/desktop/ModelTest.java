package de.schliweb.keepakey.desktop;

import static de.schliweb.keepakey.desktop.Texts.text;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNoException;
import static org.junit.Assume.assumeTrue;

import de.schliweb.keepakey.kdbx.Draft;
import de.schliweb.keepakey.kdbx.Entry;
import de.schliweb.keepakey.kdbx.Vault;
import de.schliweb.keepakey.desktop.SealedDraft.Editing;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javafx.application.Platform;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** What happens if others write the same file, or the app locks at the wrong moment. */
public class ModelTest {
    private static final String PASSWORD = "Prüf-Passwort 1 €";
    private static final String NEW_PASSWORD = "sechs Wörter vom Würfel";
    private static final String OTHER = "ein anderes Passwort";

    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    private final Window view = new Window();
    private Path file;
    private Model model;

    /** Stands in for the real one. */
    private static final class Window implements Model.View {
        Editing editing;
        String notice;
        final List<String> said = new ArrayList<>();
        final List<Runnable> seen = new ArrayList<>();

        @Override
        public void refresh() {}

        @Override
        public void closeDialogs() {
            editing = null;
        }

        @Override
        public void problem(String text) {
            said.add(text);
        }

        @Override
        public void info(String title, String text, Runnable confirmed) {
            said.add(title);
            seen.add(confirmed);
        }

        Runnable yes;
        Runnable no;

        @Override
        public void question(
                String title,
                String text,
                String yes,
                String no,
                Runnable action,
                Runnable otherwise) {
            said.add(title);
            this.yes = action;
            this.no = otherwise;
        }

        @Override
        public void conflict(boolean isEditing) {
            said.add("conflict");
        }

        @Override
        public void edit(Editing next, String hint) {
            editing = next;
            notice = hint;
        }

        @Override
        public Editing editing() {
            return editing;
        }

        @Override
        public void closeEditor() {
            editing = null;
        }

        @Override
        public void saved() {}
    }

    @BeforeClass
    public static void toolkit() throws Exception {
        Locale.setDefault(Locale.GERMANY);
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException e) {
            // another test has started it
        } catch (UnsupportedOperationException e) {
            assumeNoException("no screen", e);
        }
        Platform.setImplicitExit(false);
    }

    @Before
    public void open() throws Exception {
        Path folder = temporary.newFolder("Sync").toPath();
        file = folder.resolve("a.kdbx");
        try (var in = ModelTest.class.getResourceAsStream("/kdbx4_argon2id.kdbx")) {
            Files.copy(in, file);
        }
        fx(
                () -> {
                    Path app = temporary.getRoot().toPath().resolve("App");
                    model = new Model(new Settings(app), view);
                    model.choose(file);
                    return null;
                });
        unlock(PASSWORD);
        assertTrue(fx(() -> model.isOpen()));
        assertEquals(List.of(text("weak.title")), view.said);
        run(view.no);
        view.said.clear();
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        try {
            return task.get(60, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            StringBuilder threads = new StringBuilder("what every thread is doing:");
            Thread.getAllStackTraces()
                    .forEach(
                            (thread, stack) -> {
                                threads.append("\n").append(thread);
                                for (StackTraceElement at : stack) {
                                    threads.append("\n    ").append(at);
                                }
                            });
            throw new AssertionError(threads.toString(), e);
        }
    }

    /** And waits until it is done. */
    private void run(Runnable action) throws Exception {
        fx(
                () -> {
                    action.run();
                    return null;
                });
        while (fx(() -> model.isBusy())) {
            Thread.sleep(10);
        }
    }

    private void unlock(String password) throws Exception {
        run(() -> model.unlock(password.toCharArray()));
    }

    private Vault disk(String password) throws Exception {
        return Vault.open(Files.readAllBytes(file), Vault.key(password.toCharArray(), null));
    }

    private static Entry entry(List<Entry> entries, String title) {
        return entries.stream().filter(e -> e.title().equals(title)).findFirst().orElse(null);
    }

    private static Draft titled(String title, String password) {
        return new Draft(title, "", password, "", "", List.of());
    }

    private static Draft with(Draft d, String password) {
        return new Draft(d.title(), d.userName(), password, d.url(), d.notes(), d.extras());
    }

    private void type(Draft draft) {
        Editing e = view.editing;
        view.editing = new Editing(e.id(), e.isNew(), e.group(), e.before(), draft);
    }

    private void beginNew(String title) throws Exception {
        run(model::newEntry);
        assertNotNull(view.editing);
        type(titled(title, "geheim"));
    }

    private void change(String title, String password) throws Exception {
        String id = entry(model.entries(), title).id();
        run(
                () -> {
                    model.select(id);
                    model.edit();
                });
        type(with(view.editing.draft(), password));
    }

    private void save() throws Exception {
        run(() -> model.save(view.editing));
    }

    @Test
    public void anAttachmentIsSavedWhereTheUserSays() throws Exception {
        for (String name : List.of("kdbx4_attachments", "kdbx3_attachments")) {
            run(model::lock);
            try (var in = ModelTest.class.getResourceAsStream("/" + name + ".kdbx")) {
                Files.copy(in, file, StandardCopyOption.REPLACE_EXISTING);
            }
            unlock(PASSWORD);
            assertTrue(name, fx(() -> model.isOpen()));
            view.said.clear();
            Entry entry = entry(fx(() -> model.entries()), "Postfach");
            List<String> names = entry.attachments().stream().map(Entry.Attachment::name).toList();
            int place = names.indexOf("notiz.txt");
            assertEquals(name, 10, entry.attachments().get(place).size());
            Path target = file.resolveSibling(name + ".txt");
            Files.writeString(target, "something else, and longer than what comes"); // the user said: replace it
            run(() -> model.saveAttachment(entry.id(), place, target));
            assertEquals(name, List.of(text("attachment.saved.title")), view.said);
            assertEquals(name, "Schlüssel", Files.readString(target));
            if (target.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals(name, "rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(target)));
            }
            view.said.clear();
            // Nowhere to write, and nothing that is not there: said, and no file is left.
            Path nowhere = file.resolveSibling("missing").resolve("a.txt");
            run(() -> model.saveAttachment(entry.id(), place, nowhere));
            Path none = file.resolveSibling(name + ".none");
            run(() -> model.saveAttachment(entry.id(), names.size(), none));
            assertEquals(name, List.of(text("attachment.failed"), text("attachment.failed")), view.said);
            assertFalse(Files.exists(nowhere) || Files.exists(none));
            // Once locked, nothing is handed out.
            run(model::lock);
            Files.delete(target);
            run(() -> model.saveAttachment(entry.id(), place, target));
            assertFalse(Files.exists(target));
        }
    }

    @Test
    public void theNameOfAnAttachmentLeadsNowhereElse() {
        assertEquals("schlüssel.asc", App.fileName(" schlüssel.asc "));
        assertEquals(".._.._etc_passwd".replaceFirst("^", text("attachment")), App.fileName("../../etc/passwd"));
        assertEquals("C__a_b.txt", App.fileName("C:\\a\\b.txt"));
        assertEquals(text("attachment"), App.fileName(""));
        assertEquals(text("attachment") + ".ssh", App.fileName(".ssh"));
        assertEquals("a\uFFFDcod.exe", App.fileName("a\u202Ecod.exe"));
    }

    @Test
    public void anEntryTrashedElsewhereIsNotChangedInTheRecycleBin() throws Exception {
        change("Postfach", "neu");
        Vault other = disk(PASSWORD);
        other.trash(view.editing.id(), Instant.now());
        Files.write(file, other.encoded());
        save();
        assertEquals(List.of("conflict"), view.said);
        run(model::reload);
        assertEquals(text("edit.gone"), view.notice);
        save();
        assertNull(view.editing);
        assertEquals("neu", entry(disk(PASSWORD).entries(), "Postfach").password().text());
    }

    @Test
    public void severalDraftsWait() throws Exception {
        beginNew("Erster");
        Vault other = disk(PASSWORD);
        other.changeKey(Vault.key(OTHER.toCharArray(), null), Instant.now());
        Files.write(file, other.encoded());
        save();
        run(model::reload);
        assertFalse(model.isOpen());
        unlock(OTHER);
        assertEquals(text("draft.other.title"), view.said.getLast());
        beginNew("Zweiter");
        run(model::lock);
        unlock(PASSWORD); // does not open the file any more, but the first draft
        assertFalse(model.isOpen());
        unlock(OTHER);
        for (String title : List.of("Erster", "Zweiter")) {
            assertEquals(title, view.editing.draft().title());
            save();
            run(model::editorClosed);
        }
        assertNull(view.editing);
        assertFalse(model.hasDraft());
        assertEquals(6, disk(OTHER).entries().size());
    }

    /** The former password is not needed a second time. */
    @Test
    public void aFoundDraftTakesTheNewPasswordFromThenOn() throws Exception {
        severalDraftsWaitUntilFound();
        run(model::lock);
        unlock(OTHER);
        assertEquals("Erster", view.editing.draft().title());
    }

    private void severalDraftsWaitUntilFound() throws Exception {
        beginNew("Erster");
        Vault other = disk(PASSWORD);
        other.changeKey(Vault.key(OTHER.toCharArray(), null), Instant.now());
        Files.write(file, other.encoded());
        run(model::lock);
        unlock(PASSWORD);
        unlock(OTHER);
        assertEquals("Erster", view.editing.draft().title());
    }

    @Test
    public void theWarningOfAnOlderStateWaitsForTheUser() throws Exception {
        byte[] old = Files.readAllBytes(file);
        change("Postfach", "zwei");
        save();
        Files.write(file, old);
        view.said.clear();
        fx(
                () -> {
                    model.checkFile();
                    model.lock(); // before the result is there
                    return null;
                });
        Thread.sleep(1500);
        unlock(PASSWORD);
        assertEquals(List.of(text("older.title")), view.said);
        run(model::lock);
        unlock(PASSWORD);
        assertEquals("not confirmed yet", 2, view.said.size());
        run(view.seen.getLast());
        run(model::lock);
        unlock(PASSWORD);
        assertEquals(2, view.said.size());
    }

    /** On a share that takes long: the entry is written, and waits as a draft as well. */
    @Test
    public void lockingWhileANewEntryIsWrittenDoesNotDoubleIt() throws Exception {
        beginNew("Einmal");
        fx(
                () -> {
                    model.save(view.editing);
                    model.lock();
                    return null;
                });
        for (int i = 0; i < 200 && disk(PASSWORD).entries().size() == 4; i++) {
            Thread.sleep(50);
        }
        unlock(PASSWORD);
        assertNull("nothing left to do", view.editing);
        assertEquals(5, disk(PASSWORD).entries().size());
        assertEquals("Einmal", model.selected().title());
    }

    @Test
    public void unlockingCanBeGivenUp() throws Exception {
        run(model::lock);
        fx(
                () -> {
                    model.unlock(PASSWORD.toCharArray());
                    assertTrue(model.isBusy());
                    model.lock();
                    assertFalse(model.isBusy());
                    return null;
                });
        Thread.sleep(500);
        assertFalse(fx(() -> model.isOpen()));
        unlock(PASSWORD);
        assertTrue(fx(() -> model.isOpen()));
    }

    @Test
    public void aFailedKeyFileLeavesNothingBehind() throws Exception {
        assumeTrue(Files.getFileStore(file).supportsFileAttributeView("posix"));
        System.setProperty("user.home", temporary.getRoot().toString());
        Path keyFile = temporary.newFolder("Stick").toPath().resolve("a.keyx");
        Files.write(file, disk(PASSWORD).encoded()); // somebody else
        List<String> refused = new ArrayList<>();
        run(() -> model.addKeyFile(PASSWORD.toCharArray(), keyFile, refused::add));
        assertEquals(List.of("conflict"), view.said);
        assertFalse(Files.exists(keyFile));
        assertNull(model.keyFile());
        run(model::reload);
        run(() -> model.addKeyFile(PASSWORD.toCharArray(), keyFile, refused::add));
        assertEquals(List.of(), refused);
        assertEquals(keyFile.toAbsolutePath().normalize(), model.keyFile());
        assertEquals(
                "rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keyFile)));
        run(model::lock);
        unlock(PASSWORD);
        assertTrue(model.isOpen() && model.usesKeyFile());
    }

    @Test
    public void aBackupIsRecognisedThroughALink() throws Exception {
        Path backups = model.backups();
        Path link = temporary.getRoot().toPath().resolve("Link");
        try {
            Files.createSymbolicLink(link, backups);
        } catch (java.io.IOException | UnsupportedOperationException e) {
            assumeNoException(e);
        }
        Path copy;
        try (var files = Files.list(link)) {
            copy = files.filter(one -> one.toString().endsWith(".kdbx")).findFirst().get();
        }
        run(() -> model.choose(copy));
        assertTrue(model.isBackup());
        unlock(PASSWORD);
        assertFalse(model.canEdit());
        run(model::backToOwnFile);
        assertEquals(file, model.path());
    }

    /** A file that keeps the computer busy must not get in the way. */
    @Test
    public void aCheckUnderWayDoesNotDelaySaving() throws Exception {
        change("Postfach", "x");
        Draft typed = view.editing.draft();
        view.editing = null;
        fx(
                () -> {
                    model.checkFile();
                    model.edit();
                    view.editing = new Editing(
                            view.editing.id(), false, "", view.editing.before(), typed);
                    model.save(view.editing);
                    return null;
                });
        while (fx(() -> model.isBusy())) {
            Thread.sleep(10);
        }
        assertEquals("x", entry(disk(PASSWORD).entries(), "Postfach").password().text());
        run(model::checkFile); // and works again afterwards
    }

    private Path addKeyFile() throws Exception {
        System.setProperty("user.home", temporary.getRoot().toString());
        Path keyFile = temporary.newFolder("Stick").toPath().resolve("a.keyx");
        run(() -> model.addKeyFile(PASSWORD.toCharArray(), keyFile, view.said::add));
        assertTrue(model.usesKeyFile());
        view.said.clear();
        return keyFile;
    }

    /** Whoever controls the share could get new entries encrypted with the password alone. */
    @Test
    public void aStateFromBeforeTheKeyFileIsOnlyShown() throws Exception {
        byte[] old = Files.readAllBytes(file);
        addKeyFile();
        run(model::lock);
        Files.write(file, old);
        unlock(PASSWORD);
        assertTrue(model.isOpen());
        assertTrue(view.said.toString(), view.said.contains(text("factor.title")));
        assertFalse(model.canEdit());
        run(view.no);
        assertFalse(model.canEdit());
        run(model::newEntry);
        assertNull(view.editing);
        run(view.yes);
        assertTrue(model.canEdit());
        assertNull(model.keyFile());
    }

    @Test
    public void theFileIsConvertedWithoutAnotherPassword() throws Exception {
        assertTrue(disk(PASSWORD).isWeak());
        run(model::lock);
        fx(
                () -> {
                    Path app = temporary.getRoot().toPath().resolve("App2");
                    model = new Model(new Settings(app), view);
                    model.choose(file);
                    return null;
                });
        unlock(PASSWORD);
        run(view.yes);
        assertEquals(text("weak.done"), view.said.getLast());
        assertFalse(disk(PASSWORD).isWeak());
        assertEquals(4, disk(PASSWORD).entries().size());
    }

    @Test
    public void aFileWithAnotherPasswordIsToldFromATypingMistake() throws Exception {
        run(model::lock);
        unlock("vertippt");
        assertEquals(text("error.password"), model.message());
        Vault other = disk(PASSWORD);
        other.changeKey(Vault.key(OTHER.toCharArray(), null), Instant.now());
        Files.write(file, other.encoded());
        unlock(PASSWORD);
        assertEquals(text("error.changed"), model.message());
        assertTrue("it may be the key file that is new", model.offersKeyFile());
        unlock("vertippt");
        assertEquals(text("error.password"), model.message());
        unlock(OTHER);
        assertTrue(model.isOpen());
    }

    /** On another computer, or under another drive letter. */
    @Test
    public void anOlderStateIsRecognisedInAnotherPlace() throws Exception {
        byte[] old = Files.readAllBytes(file);
        change("Postfach", "zwei");
        save();
        run(model::lock);
        Path moved = temporary.newFolder("Laufwerk").toPath().resolve("a.kdbx");
        Files.write(moved, old);
        view.said.clear();
        run(() -> model.choose(moved));
        unlock(PASSWORD);
        assertTrue(view.said.toString(), view.said.contains(text("older.title")));
    }

    @Test
    public void aNewPasswordIsReportedAlsoAfterLocking() throws Exception {
        fx(
                () -> {
                    model.changePassword(
                            PASSWORD.toCharArray(), OTHER.toCharArray(), view.said::add);
                    model.lock();
                    return null;
                });
        for (int i = 0; i < 400 && fx(() -> model.message()) == null; i++) {
            Thread.sleep(25);
        }
        String message = fx(() -> model.message());
        boolean isNew = text("late.newKey").equals(message);
        assertTrue(message, isNew || text("late.sameKey").equals(message));
        assertEquals(4, disk(isNew ? OTHER : PASSWORD).entries().size());
    }

    /** The server has done it, but the client gets an error and still sees the old name. */
    @Test
    public void aLostAnswerDoesNotCostTheKeyFile() throws Exception {
        System.setProperty("user.home", temporary.getRoot().toString());
        Path keyFile = temporary.newFolder("Stick").toPath().resolve("a.keyx");
        int[] renamings = {0};
        model.file.renaming =
                (from, to) -> {
                    renamings[0]++;
                    Files.write(to, Files.readAllBytes(from));
                    throw new IOException("no answer");
                };
        run(() -> model.addKeyFile(PASSWORD.toCharArray(), keyFile, view.said::add));
        assertEquals("it is noticed that it has arrived", 1, renamings[0]);
        assertTrue("the database needs it", Files.exists(keyFile));
        run(model::lock);
        unlock(PASSWORD);
        assertTrue(view.said.toString(), model.isOpen() && model.usesKeyFile());
    }

    /** Somebody else's file is there after the failure: the key file may be needed all the same. */
    @Test
    public void aKeyFileStaysIfItIsNotClearWhetherItIsNeeded() throws Exception {
        System.setProperty("user.home", temporary.getRoot().toString());
        Path keyFile = temporary.newFolder("Stick").toPath().resolve("a.keyx");
        model.file.renaming =
                (from, to) -> {
                    Files.writeString(to, "something else");
                    throw new IOException("no answer");
                };
        run(() -> model.addKeyFile(PASSWORD.toCharArray(), keyFile, view.said::add));
        assertTrue(Files.exists(keyFile));
        assertEquals("something else", Files.readString(file));
    }

    @Test
    public void quittingWaitsForWhatIsStillBeingWritten() throws Exception {
        String id = entry(model.entries(), "Postfach").id();
        CountDownLatch isHeld = new CountDownLatch(1);
        Thread holder =
                new Thread(
                        () -> {
                            synchronized (VaultFile.class) {
                                isHeld.countDown();
                                try {
                                    Thread.sleep(1500);
                                } catch (InterruptedException e) {
                                    Thread.currentThread().interrupt();
                                }
                            }
                        });
        holder.start();
        isHeld.await();
        fx(
                () -> {
                    model.trash(id, null);
                    return null;
                });
        while (fx(() -> model.isEncrypting())) {
            Thread.sleep(5);
        }
        fx(
                () -> {
                    model.lock();
                    assertTrue(model.isSaving());
                    model.close();
                    return null;
                });
        assertNull(entry(disk(PASSWORD).entries(), "Postfach"));
        assertFalse(model.isSaving());
    }

    @Test
    public void anOlderStateIsNotConvertedBeforeItIsConfirmed() throws Exception {
        byte[] old = Files.readAllBytes(file);
        change("Postfach", "zwei");
        save();
        run(model::lock);
        Files.write(file, old);
        Properties settings = new Properties(); // it was not said yet that the file is weak
        settings.setProperty("file", file.toString());
        try (OutputStream out =
                Files.newOutputStream(
                        temporary.getRoot().toPath().resolve("App/settings.properties"))) {
            settings.store(out, null);
        }
        fx(
                () -> {
                    model =
                            new Model(
                                    new Settings(temporary.getRoot().toPath().resolve("App")), view);
                    return null;
                });
        view.said.clear();
        unlock(PASSWORD);
        assertEquals(List.of(text("older.title")), view.said);
        run(view.seen.getLast());
        assertEquals(List.of(text("older.title"), text("weak.title")), view.said);
    }

    @Test
    public void aNewDatabaseIsOpenAndCanBeWritten() throws Exception {
        Path folder = temporary.newFolder("Neu").toPath();
        Path made = folder.resolve("Meine.kdbx");
        char[] typed = NEW_PASSWORD.toCharArray();
        run(() -> model.create(typed, folder.resolve("Meine"), view.said::add));
        assertEquals(List.of(text("create.done.title")), view.said);
        assertEquals("no trace of it", "\0".repeat(typed.length), new String(typed));
        assertEquals(made, model.path());
        assertTrue(model.isOpen() && model.canEdit() && model.entries().isEmpty());
        assertFalse(model.usesKeyFile());
        Draft draft = titled("Eins", "geheim");
        run(
                () ->
                        model.save(
                                new Editing(
                                        Vault.newId(),
                                        true,
                                        model.groups().getFirst().id(),
                                        Draft.EMPTY,
                                        draft)));
        run(model::lock);
        unlock(NEW_PASSWORD);
        assertEquals("geheim", entry(model.entries(), "Eins").password().text());
        assertEquals("not weak, not older", List.of(text("create.done.title")), view.said);
        try (var all = Files.list(folder)) {
            assertEquals(List.of(made), all.toList());
        }
    }

    @Test
    public void aNewDatabaseHasItsEndingOnce() throws Exception {
        assertFalse("the dialog may add it", text("create.name").contains("."));
        for (String name : List.of("a", "b.kdbx", "c.kdbx.kdbx", "d.KDBX.kdbx", "e.2")) {
            Path folder = temporary.newFolder().toPath();
            Path chosen = folder.resolve(name);
            run(() -> model.create(NEW_PASSWORD.toCharArray(), chosen, view.said::add));
            String stem = name.equals("e.2") ? name : name.substring(0, 1);
            assertEquals(folder.resolve(stem + ".kdbx"), model.path());
            assertTrue(Files.exists(model.path()));
        }
    }

    @Test
    public void aNewDatabaseNeverTakesTheNameOfAnotherFile() throws Exception {
        byte[] before = Files.readAllBytes(file);
        run(() -> model.create(NEW_PASSWORD.toCharArray(), file, view.said::add));
        assertEquals(List.of(text("create.exists")), view.said);
        assertArrayEquals(before, Files.readAllBytes(file));
        assertTrue("the open one stays", model.isOpen() && file.equals(model.path()));

        view.said.clear();
        Path nowhere = file.resolveSibling("fehlt").resolve("a.kdbx");
        run(() -> model.create(NEW_PASSWORD.toCharArray(), nowhere, view.said::add));
        Path backups = model.backups().resolve("a.kdbx");
        run(() -> model.create(NEW_PASSWORD.toCharArray(), backups, view.said::add));
        assertEquals(List.of(text("create.failed"), text("create.backups")), view.said);
        assertFalse(Files.exists(backups));
    }

    /**
     * Whoever controls the share has no key, but could add to an old state behind its end. That
     * must not open: its hash would be one never seen, and so no older state.
     */
    @Test
    public void anOldStateWithSomethingAddedIsNotTakenForANewOne() throws Exception {
        byte[] old = Files.readAllBytes(file);
        change("Postfach", "zwei");
        save();
        run(model::lock);
        byte[] longer = Arrays.copyOf(old, old.length + 1);
        Files.write(file, longer);
        view.said.clear();
        unlock(PASSWORD);
        assertFalse(model.isOpen());
        assertEquals(text("error.damaged"), model.message());
        Files.write(file, old);
        unlock(PASSWORD);
        assertTrue(model.isOpen());
        assertEquals("the old one itself is known", List.of(text("older.title")), view.said);
        assertTrue(model.file.isCertainlyOlder());
    }

    /** The settings know one key file only, and forget it with every other database. */
    @Test
    public void aStateFromBeforeTheKeyFileIsNoticedAfterAnotherDatabase() throws Exception {
        byte[] old = Files.readAllBytes(file);
        addKeyFile();
        run(model::lock);
        Path other = temporary.newFolder("Anderswo").toPath().resolve("b.kdbx");
        Vault another = Vault.create("b", Vault.key(OTHER.toCharArray(), null), Instant.now());
        Files.write(other, another.encoded());
        run(() -> model.choose(other));
        unlock(OTHER);
        assertTrue(view.said.toString(), model.canEdit());
        run(() -> model.choose(file));
        assertNull("forgotten there", model.keyFile());
        Files.write(file, old);
        view.said.clear();
        unlock(PASSWORD);
        assertTrue(model.isOpen());
        assertTrue(view.said.toString(), view.said.contains(text("factor.title")));
        assertFalse(model.canEdit());
        run(model::lock);
        unlock(PASSWORD);
        assertFalse("asked until it is answered", model.canEdit());
        run(view.yes);
        run(model::lock);
        view.said.clear();
        unlock(PASSWORD);
        assertFalse(view.said.toString(), view.said.contains(text("factor.title")));
    }

    @Test
    public void aStateFromBeforeTheKeyFileIsNoticedWithoutTheSettings() throws Exception {
        byte[] old = Files.readAllBytes(file);
        addKeyFile();
        run(model::lock);
        Path app = temporary.getRoot().toPath().resolve("App");
        Files.delete(app.resolve("settings.properties"));
        fx(
                () -> {
                    model = new Model(new Settings(app), view);
                    model.choose(file);
                    return null;
                });
        assertNull(model.keyFile());
        unlock(PASSWORD);
        assertFalse("it does need the key file", model.isOpen());
        Files.write(file, old);
        view.said.clear();
        unlock(PASSWORD);
        assertTrue(view.said.toString(), view.said.contains(text("factor.title")));
        assertFalse(model.canEdit());
    }

    /** A key file removed on purpose is not asked about. */
    @Test
    public void aRemovedKeyFileIsNotAskedAbout() throws Exception {
        addKeyFile();
        run(() -> model.removeKeyFile(PASSWORD.toCharArray(), view.said::add));
        assertFalse(model.usesKeyFile());
        run(model::lock);
        view.said.clear();
        unlock(PASSWORD);
        assertTrue(view.said.toString(), model.canEdit());
        assertFalse(view.said.contains(text("factor.title")));
    }

    /**
     * On a share that takes long. Read before the last writing is done, the file would be the old
     * one, and the next saving would meet the last one.
     */
    @Test
    public void unlockingWaitsForWhatIsStillBeingWritten() throws Exception {
        String id = entry(model.entries(), "Postfach").id();
        CountDownLatch isHeld = new CountDownLatch(1);
        Thread holder =
                new Thread(
                        () -> {
                            synchronized (VaultFile.class) {
                                isHeld.countDown();
                                try {
                                    Thread.sleep(1500);
                                } catch (InterruptedException e) {
                                    Thread.currentThread().interrupt();
                                }
                            }
                        });
        holder.start();
        isHeld.await();
        fx(
                () -> {
                    model.trash(id, null);
                    return null;
                });
        while (fx(() -> model.isEncrypting())) {
            Thread.sleep(5);
        }
        fx(
                () -> {
                    model.lock();
                    assertTrue(model.isSaving());
                    assertFalse(model.waitsForSaving());
                    model.unlock(PASSWORD.toCharArray());
                    assertTrue(model.waitsForSaving());
                    return null;
                });
        while (fx(() -> model.isBusy())) {
            Thread.sleep(10);
        }
        assertTrue(model.isOpen());
        assertNull("what was written last is what is shown", entry(model.entries(), "Postfach"));
        assertFalse(model.isSaving());
        beginNew("Danach");
        save();
        assertEquals(List.of(), view.said);
        assertNull(entry(disk(PASSWORD).entries(), "Postfach"));
        assertNotNull(entry(disk(PASSWORD).entries(), "Danach"));
    }

    /** The share does not answer for long: the waiting can be given up. */
    @Test
    public void waitingForTheLastWritingCanBeGivenUp() throws Exception {
        String id = entry(model.entries(), "Postfach").id();
        CountDownLatch isHeld = new CountDownLatch(1);
        CountDownLatch isOver = new CountDownLatch(1);
        Thread holder =
                new Thread(
                        () -> {
                            synchronized (VaultFile.class) {
                                isHeld.countDown();
                                try {
                                    isOver.await();
                                } catch (InterruptedException e) {
                                    Thread.currentThread().interrupt();
                                }
                            }
                        });
        holder.start();
        isHeld.await();
        try {
            fx(
                    () -> {
                        model.trash(id, null);
                        return null;
                    });
            while (fx(() -> model.isEncrypting())) {
                Thread.sleep(5);
            }
            fx(
                    () -> {
                        model.lock();
                        model.unlock(PASSWORD.toCharArray());
                        return null;
                    });
            Thread.sleep(300);
            fx(
                    () -> {
                        assertTrue(model.isBusy());
                        model.lock(); // "Cancel"
                        assertFalse(model.isBusy() || model.isOpen());
                        return null;
                    });
        } finally {
            isOver.countDown();
        }
        holder.join();
        unlock(PASSWORD);
        assertTrue(model.isOpen());
        assertNull(entry(model.entries(), "Postfach"));
    }
}
