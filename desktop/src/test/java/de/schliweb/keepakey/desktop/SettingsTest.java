package de.schliweb.keepakey.desktop;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class SettingsTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    private static List<String> names(Path folder) throws Exception {
        try (Stream<Path> files = Files.list(folder)) {
            return files.map(one -> one.getFileName().toString()).sorted().toList();
        }
    }

    @Test
    public void whatWasChosenIsThereTheNextTime() throws Exception {
        Path folder = temporary.getRoot().toPath().resolve("Neu/App");
        Path database = temporary.getRoot().toPath().resolve("a.kdbx");
        Path keyFile = temporary.getRoot().toPath().resolve("a.keyx");
        Settings settings = new Settings(folder);
        assertNull(settings.file());
        settings.setFile(database);
        settings.setKeyFile(keyFile);
        settings.setToldWeak();
        Settings next = new Settings(folder);
        assertEquals(database, next.file());
        assertEquals(keyFile, next.keyFile());
        assertTrue(next.toldWeak());
        assertEquals("nothing left over", List.of("settings.properties"), names(folder));
        next.setKeyFile(null);
        assertNull(new Settings(folder).keyFile());
        assertEquals(database, new Settings(folder).file());
    }

    @Test
    public void aKeyFileBelongsToOneDatabase() {
        Path folder = temporary.getRoot().toPath().resolve("App");
        Settings settings = new Settings(folder);
        settings.setFile(Path.of("a.kdbx"));
        settings.setKeyFile(Path.of("a.keyx"));
        settings.setFile(Path.of("a.kdbx"));
        assertEquals(Path.of("a.keyx"), new Settings(folder).keyFile());
        settings.setFile(Path.of("b.kdbx"));
        assertNull(new Settings(folder).keyFile());
    }

    @Test
    public void onlyTheUserMayLookIntoTheFolder() throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Path above = temporary.getRoot().toPath().resolve("Neu");
        Path folder = above.resolve("App");
        new Settings(folder).setFile(Path.of("a.kdbx"));
        for (Path one : List.of(above, folder)) {
            assertEquals(
                    "rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(one)));
        }
        assertEquals(
                "rw-------",
                PosixFilePermissions.toString(
                        Files.getPosixFilePermissions(folder.resolve("settings.properties"))));
    }

    @Test
    public void whatACrashLeftBehindIsRemoved() throws Exception {
        Path folder = temporary.newFolder("App").toPath();
        Path old = Files.writeString(folder.resolve("copy1.tmp"), "x");
        Files.setLastModifiedTime(old, FileTime.from(Instant.now().minusSeconds(7200)));
        new Settings(folder).setFile(Path.of("a.kdbx"));
        assertFalse(Files.exists(old));
    }
}
