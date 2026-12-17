package de.schliweb.keepakey;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.ContextWrapper;
import de.schliweb.keepakey.kdbx.Vault;
import java.io.File;
import java.nio.file.Files;
import java.time.Instant;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/** What the app remembers of the database last opened; in a folder of its own. */
public class LastCopyTest {
    private static final Instant THEN = Instant.ofEpochSecond(1_700_000_000);
    private static final Instant LATER = THEN.plusSeconds(60);

    private File folder;
    private LastCopy copy;

    private static byte[] key() {
        return Vault.key("test".toCharArray(), null);
    }

    @Before
    public void emptyFolder() {
        Context app = CoreOnAndroid.app;
        folder = new File(app.getNoBackupFilesDir(), "test");
        assertTrue(folder.isDirectory() || folder.mkdirs());
        copy =
                new LastCopy(
                        new ContextWrapper(app) {
                            @Override
                            public File getNoBackupFilesDir() {
                                return folder;
                            }
                        });
        copy.forget();
    }

    @After
    public void remove() {
        copy.forget();
        folder.delete();
    }

    @Test
    public void noticesAnOlderState() throws Exception {
        Vault vault = Vault.create("a", key(), THEN);
        byte[] first = vault.encoded();
        assertFalse(copy.isOlder(first, vault));
        copy.write(first, vault);
        vault.changeKey(key(), LATER);
        byte[] second = vault.encoded();
        assertFalse(copy.isOlder(second, vault));
        copy.write(second, vault);
        assertEquals(vault.id(), copy.id());
        assertArrayEquals(second, copy.read());

        Vault old = Vault.open(first, key());
        assertTrue("seen before the newest", copy.isOlder(first, old));
        assertTrue("never seen, but changed earlier", copy.isOlder(old.encoded(), old));
        assertFalse(copy.isOlder(second, vault));
        assertFalse("never seen, changed at the same time", copy.isOlder(vault.encoded(), vault));
    }

    @Test
    public void givesWayToAnotherDatabase() throws Exception {
        Vault one = Vault.create("a", key(), LATER);
        byte[] first = one.encoded();
        copy.write(first, one);
        one.changeKey(key(), LATER.plusSeconds(60));
        byte[] second = one.encoded();
        copy.write(second, one);

        Vault other = Vault.create("b", key(), THEN);
        byte[] data = other.encoded();
        assertFalse("its date says nothing about this one", copy.isOlder(data, other));
        copy.write(data, other);
        assertEquals(other.id(), copy.id());
        assertArrayEquals(data, copy.read());
        // What was seen of the first database is put aside, not lost: an older state of it is
        // still one, and the newest is not.
        assertTrue(copy.isOlder(first, Vault.open(first, key())));
        assertFalse(copy.isOlder(second, Vault.open(second, key())));
        assertEquals(3, folder.list().length);
        // Back to the first one: its states come back, and those of the other are put aside.
        copy.write(second, one);
        assertEquals(one.id(), copy.id());
        assertTrue(copy.isOlder(first, Vault.open(first, key())));
        assertFalse(copy.isOlder(data, other));
        assertEquals(3, folder.list().length);
        copy.forget();
        assertEquals(0, folder.list().length);
        assertFalse(copy.isOlder(first, Vault.open(first, key())));
    }

    @Test
    public void keepsWhatIsKnownOfTheLastTwentyDatabasesOnly() throws Exception {
        Vault first = Vault.create("first", key(), THEN);
        copy.write(first.encoded(), first);
        for (int i = 0; i < 25; i++) {
            Vault next = Vault.create("n" + i, key(), THEN);
            copy.write(next.encoded(), next);
        }
        assertEquals(22, folder.list().length); // the copy, its states, and twenty put aside
    }

    @Test
    public void forgetsAlsoWhatAnInterruptedWritingLeft() throws Exception {
        Vault vault = Vault.create("a", key(), THEN);
        copy.write(vault.encoded(), vault);
        Files.write(new File(folder, "last.kdbx.new").toPath(), new byte[] {1});
        Files.write(new File(folder, "states.txt.new").toPath(), new byte[] {1});
        copy.forget();
        assertEquals(0, folder.list().length);
        assertNull(copy.id());
    }
}
