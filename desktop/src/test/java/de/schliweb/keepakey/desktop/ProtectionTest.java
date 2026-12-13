package de.schliweb.keepakey.desktop;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.lang.foreign.Arena;
import java.nio.ByteBuffer;
import java.util.Locale;
import org.junit.Assume;
import org.junit.Test;

/** Whether the systems really do what the app goes on without if they do not. */
public class ProtectionTest {
    @Test
    public void aPageCanBeLocked() {
        assertTrue(Protection.lock(Arena.global().allocate(1 << 14, 1 << 14)));
        ByteBuffer page = Protection.lockedPage();
        page.putInt(0, 42);
        assertEquals(42, page.getInt(0));
    }

    @Test
    public void theSystemSaysWhenItSleeps() {
        boolean isLinux =
                System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("linux");
        Assume.assumeFalse("needs systemd, which a build server may lack", isLinux);
        assertTrue(Sleep.watch(Runnable::run));
    }
}
