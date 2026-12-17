package de.schliweb.keepakey.desktop;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import de.schliweb.keepakey.desktop.VaultFile.Problem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class VaultFileTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    private static final Instant NOW = Instant.ofEpochSecond(1_700_000_000);
    private Path folder;
    private VaultFile file;

    @Before
    public void start() throws Exception {
        folder = temporary.newFolder("db").toPath();
        file = new VaultFile(folder.resolve("meine.kdbx"), temporary.getRoot().toPath().resolve("Kopien"));
        Files.writeString(file.path(), "alt");
        file.read();
    }

    private void write(String text) throws Exception {
        file.write(text.getBytes(), NOW);
    }

    private List<String> copies() throws Exception {
        if (!Files.isDirectory(file.backups())) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(file.backups())) {
            return files.filter(one -> one.toString().endsWith(".kdbx")).sorted().map(VaultFileTest::text).toList();
        }
    }

    private static String text(Path path) {
        try {
            return Files.readString(path);
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
    }

    private static boolean isPosix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    @Test
    public void keepsCopiesOfTheOldAndTheNewState() throws Exception {
        write("neu");
        assertEquals("neu", text(file.path()));
        assertEquals(List.of("alt", "neu"), copies());
        write("neuer"); // its own change is no foreign one
        assertEquals("neuer", text(file.path()));
        assertEquals(List.of("alt", "neu", "neuer"), copies());
        assertEquals("nothing left over", 1, folder.toFile().list().length);
    }

    @Test
    public void noticesAnOlderStateThatComesBack() throws Exception {
        write("neu");
        assertFalse(file.keep("neu".getBytes(), NOW));
        assertFalse(file.keep("ganz anders".getBytes(), NOW));
        assertTrue(file.keep("alt".getBytes(), NOW));
        assertFalse("found once", file.keep("alt".getBytes(), NOW));
        assertTrue("but known until it has been said", file.hasComeBack());
        assertFalse(file.keep("darauf aufgebaut".getBytes(), NOW));
        assertTrue(file.hasComeBack());
        file.acknowledge();
        assertFalse(file.hasComeBack());
        assertEquals(
                "no state twice", List.of("neu", "ganz anders", "alt", "darauf aufgebaut"), copies());
    }

    @Test
    public void theNewestStateThatComesBackIsNoOlderOne() throws Exception {
        write("neu");
        assertTrue(file.keep("alt".getBytes(), NOW));
        assertFalse(file.keep("neu".getBytes(), NOW));
        assertFalse(file.hasComeBack());
    }

    /** Also one that is no longer among the copies. */
    @Test
    public void noticesAVeryOldState() throws Exception {
        for (int i = 0; i < 40; i++) {
            write("" + i);
        }
        assertTrue(file.keep("3".getBytes(), NOW));
    }

    @Test
    public void aWriteProtectedFileStaysAsItIs() throws Exception {
        assumeTrue(file.path().toFile().setWritable(false));
        Problem problem = assertThrows(Problem.class, () -> write("neu"));
        assertEquals(Problem.Kind.READ_ONLY, problem.kind());
        assertEquals("alt", text(file.path()));
        assertTrue(file.path().toFile().setWritable(true));
    }

    @Test
    public void theGroupStays() throws Exception {
        assumeTrue(isPosix());
        PosixFileAttributeView view =
                Files.getFileAttributeView(file.path(), PosixFileAttributeView.class);
        GroupPrincipal before = view.readAttributes().group();
        GroupPrincipal other = null;
        for (String name : List.of("everyone", "staff", "users", "docker", "adm")) {
            try {
                GroupPrincipal one =
                        FileSystems.getDefault()
                                .getUserPrincipalLookupService()
                                .lookupPrincipalByGroupName(name);
                if (!one.equals(before)) {
                    view.setGroup(one);
                    other = one;
                    break;
                }
            } catch (java.io.IOException e) {
                // not on this system, or not one of the user's
            }
        }
        assumeTrue(other != null);
        write("neu");
        assertEquals(
                other,
                Files.getFileAttributeView(file.path(), PosixFileAttributeView.class)
                        .readAttributes()
                        .group());
    }

    /** Databases with similar or the same names do not share their copies. */
    @Test
    public void everyFileHasItsOwnCopies() {
        Set<Path> folders = new HashSet<>();
        for (String name : List.of("Pass", "Pass alt", "a/Pass", "b/Pass")) {
            folders.add(new VaultFile(folder.resolve(name + ".kdbx"), folder).backups());
        }
        assertEquals(4, folders.size());
    }

    @Test
    public void neverOverwritesAForeignChange() throws Exception {
        assertFalse(file.hasChangedElsewhere());
        Files.writeString(file.path(), "fremd");
        assertTrue(file.hasChangedElsewhere());
        Problem problem = assertThrows(Problem.class, () -> write("neu"));
        assertEquals(Problem.Kind.CHANGED_ELSEWHERE, problem.kind());
        assertEquals("fremd", text(file.path()));
        assertEquals(List.of(), copies());
        assertEquals(1, folder.toFile().list().length);
    }

    /** Also if the clock runs backwards. */
    @Test
    public void keepsTheNewestThirtyCopies() throws Exception {
        for (int i = 0; i < 35; i++) {
            file.write(("" + i).getBytes(), NOW.minusSeconds(3600L * i));
        }
        assertEquals(30, copies().size());
        assertEquals("5", copies().getFirst());
        assertEquals("34", copies().getLast());
    }

    @Test
    public void saysThatNothingWasWritten() throws Exception {
        assumeTrue(isPosix());
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("r-x------"));
        try {
            Problem problem = assertThrows(Problem.class, () -> write("neu"));
            assertEquals(Problem.Kind.READ_ONLY, problem.kind());
            assertEquals("alt", text(file.path()));
        } finally {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }
    }

    /** No copy, no change. */
    @Test
    public void writesNothingIfTheCopyFails() throws Exception {
        Files.createDirectories(file.backups().getParent());
        Files.writeString(file.backups(), ""); // a file where the folder should be
        Problem problem = assertThrows(Problem.class, () -> write("neu"));
        assertEquals(Problem.Kind.NO_BACKUP, problem.kind());
        assertEquals("alt", text(file.path()));
    }

    @Test
    public void linksAndPermissionsStay() throws Exception {
        assumeTrue(isPosix());
        Path link = folder.resolve("link.kdbx");
        Files.createSymbolicLink(link, file.path());
        Files.setPosixFilePermissions(file.path(), PosixFilePermissions.fromString("rw-r-----"));
        VaultFile linked = new VaultFile(link, file.backups());
        linked.read();
        linked.write("neu".getBytes(), NOW);
        assertTrue(Files.isSymbolicLink(link));
        assertEquals("neu", text(file.path()));
        assertEquals(
                "rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.path())));
        assertEquals(
                "rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(linked.backups())));
    }

    /** A synchronisation writes while the copies are made, or while the file is held. */
    @Test
    public void neverOverwritesAChangeMadeWhileWriting() throws Exception {
        byte[] large = new byte[60_000_000];
        for (int wait : new int[] {20, 60, 120, 200}) {
            Files.writeString(file.path(), "alt");
            file.read();
            Thread other =
                    new Thread(
                            () -> {
                                try {
                                    Thread.sleep(wait);
                                    Files.writeString(file.path(), "fremd");
                                } catch (Exception e) {
                                    throw new AssertionError(e);
                                }
                            });
            other.start();
            boolean isWritten = false;
            try {
                file.write(large, NOW);
                isWritten = true;
            } catch (Problem e) {
                assertTrue(
                        "" + e.kind(),
                        e.kind() == Problem.Kind.CHANGED_ELSEWHERE
                                || e.kind() == Problem.Kind.UNCERTAIN);
            }
            other.join();
            assertTrue(isWritten || text(file.path()).equals("fremd"));
        }
    }

    @Test
    public void theNewestStateStaysUntilTheWarningIsConfirmed() throws Exception {
        write("neu");
        assertTrue(file.keep("alt".getBytes(), NOW));
        for (int i = 0; i < 40; i++) {
            file.keep(("fremd " + i).getBytes(), NOW);
        }
        assertTrue(copies().contains("neu"));
        file.acknowledge();
        file.keep("noch eins".getBytes(), NOW);
        file.keep("und noch eins".getBytes(), NOW);
        assertFalse(copies().contains("neu"));
    }

    /** After a power cut the list may be empty or cut off. */
    @Test
    public void aLostListIsMadeAgainFromTheCopies() throws Exception {
        write("neu");
        write("neuer");
        Files.write(file.backups().resolve("states.txt"), new byte[0]);
        assertTrue(file.keep("neu".getBytes(), NOW));
        assertTrue(file.isCertainlyOlder());
    }

    @Test
    public void anUnknownStateWithOlderDatesIsNoticed() throws Exception {
        file.describe("eins", NOW);
        write("neu");
        file.describe("eins", NOW.minusSeconds(60));
        assertTrue(file.keep("nie gesehen".getBytes(), NOW));
        assertFalse(file.isCertainlyOlder());
        file.acknowledge();
        file.describe("ein anderes", NOW.minusSeconds(60));
        assertFalse(file.keep("eine andere Datenbank".getBytes(), NOW));
    }

    @Test
    public void whatACrashLeftBehindIsRemoved() throws Exception {
        Path old = Files.writeString(folder.resolve(".keepakey1.tmp"), "x");
        Path young = Files.writeString(folder.resolve(".keepakey2.tmp"), "x");
        Path foreign = Files.writeString(folder.resolve("x.tmp"), "x");
        for (Path one : List.of(old, foreign)) {
            Files.setLastModifiedTime(
                    one, java.nio.file.attribute.FileTime.from(Instant.now().minusSeconds(7200)));
        }
        write("neu");
        assertFalse(Files.exists(old));
        assertTrue(Files.exists(young) && Files.exists(foreign));
    }

    private void read(String text, int seconds) throws Exception {
        file.describe("eins", NOW.plusSeconds(seconds));
        file.keep(text.getBytes(), NOW);
    }

    @Test
    public void theWarningEndsWhenTheRightFileIsBack() throws Exception {
        read("N", 0);
        read("X", -999);
        assertTrue(file.hasComeBack());
        read("N", 0);
        assertFalse(file.hasComeBack());
        read("X", -999);
        assertTrue("and begins again", file.hasComeBack());
        file.acknowledge();
        read("X", -999);
        assertFalse(file.hasComeBack());
        read("N", 0);
        assertFalse("the right one is never an older one", file.hasComeBack());
    }

    @Test
    public void anInterruptionDoesNotEndTheWarning() throws Exception {
        read("N", 0);
        byte[] last = Files.readAllBytes(file.backups().resolve("last.txt"));
        read("X", -999);
        Files.write(file.backups().resolve("last.txt"), last);
        read("X", -999);
        assertTrue(file.hasComeBack());
    }

    /** Their names say which databases there are, so not even the first moment is open. */
    @Test
    public void theFoldersForTheCopiesArePrivate() throws Exception {
        assumeTrue(isPosix());
        Path app = temporary.getRoot().toPath().resolve("App");
        VaultFile first = new VaultFile(file.path(), app.resolve("Backups"));
        first.read();
        first.keep("alt".getBytes(), NOW);
        for (Path one : List.of(app, app.resolve("Backups"), first.backups())) {
            assertEquals(
                    one.toString(),
                    "rwx------",
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(one)));
        }
        // One from a version before this one, made the way the system makes them.
        Files.setPosixFilePermissions(
                app.resolve("Backups"), PosixFilePermissions.fromString("rwxr-xr-x"));
        first.keep("neu".getBytes(), NOW);
        assertEquals(
                "rwx------",
                PosixFilePermissions.toString(
                        Files.getPosixFilePermissions(app.resolve("Backups"))));
    }

    @Test
    public void theKeyFileIsRememberedWithTheCopies() throws Exception {
        assertEquals(null, file.keyFileNeeded());
        file.setKeyFileNeeded("a.keyx"); // also before there is a copy
        assertEquals("a.keyx", file.keyFileNeeded());
        VaultFile again = new VaultFile(file.path(), file.backups().getParent());
        assertEquals("a.keyx", again.keyFileNeeded());
        VaultFile other = new VaultFile(folder.resolve("andere.kdbx"), file.backups().getParent());
        assertEquals("every database has its own", null, other.keyFileNeeded());
        file.setKeyFileNeeded(null);
        assertEquals(null, again.keyFileNeeded());
    }

    /** E.g. under another drive letter. */
    @Test
    public void theKeyFileIsRememberedInAnotherPlace() throws Exception {
        read("N", 0);
        file.setKeyFileNeeded("a.keyx");
        VaultFile moved = new VaultFile(folder.resolve("woanders.kdbx"), file.backups().getParent());
        assertEquals("not known to be the same yet", null, moved.keyFileNeeded());
        moved.describe("eins", NOW);
        assertEquals("a.keyx", moved.keyFileNeeded());
        moved.setKeyFileNeeded(null);
        assertEquals("removed is removed everywhere", null, file.keyFileNeeded());
    }
}
