package de.schliweb.keepakey.desktop;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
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

    /** Another program of the same user may not read the memory. */
    @Test
    public void otherProgramsMayNotLookIntoTheMemory() throws Exception {
        Assume.assumeTrue(isWindows());
        Protection.start();
        String script =
                "[int]([Security.Principal.WindowsPrincipal]"
                    + "[Security.Principal.WindowsIdentity]::GetCurrent())"
                    + ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);"
                    + "$s='[DllImport(\"kernel32\")]public static extern IntPtr OpenProcess(int a,bool b,int c);';"
                    + "$k=Add-Type -MemberDefinition $s -Name K -Namespace N -PassThru;"
                    + "foreach($a in 0x1000,0x10,0x8,0x40){[int]($k::OpenProcess($a,$false,"
                    + ProcessHandle.current().pid()
                    + ") -ne 0)}";
        String encoded =
                java.util.Base64.getEncoder()
                        .encodeToString(
                                script.getBytes(java.nio.charset.StandardCharsets.UTF_16LE));
        Process process =
                new ProcessBuilder("powershell", "-NoProfile", "-EncodedCommand", encoded)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
        String answer = new String(process.getInputStream().readAllBytes()).replaceAll("\\s+", " ");
        // Asking for little is allowed; reading, writing and copying handles is not.
        // An administrator with the right to debug may do all of it, as on a build server.
        Assume.assumeFalse("an administrator", answer.startsWith("1 "));
        assertEquals("0 1 0 0 0", answer.trim());
    }

    @Test
    public void windowsSaysWhetherTheScreenIsLocked() throws Throwable {
        Assume.assumeTrue(isWindows());
        Sleep.isScreenLockedOnWindows(); // throws if the system refuses
    }

    @Test
    public void macOsSaysWhetherTheScreenIsLocked() throws Throwable {
        Assume.assumeTrue(
                System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("mac"));
        Sleep.isScreenLockedOnMac(); // throws if a function is missing
    }

    private static boolean isWindows() {
        return System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("win");
    }

    /** E.g. at the system's limit for such pages, long after the start. */
    @Test
    public void aPageTheSystemRefusesIsSaid() {
        try {
            assertTrue(Protection.canLock());
            Protection.page(page -> false).putInt(0, 42); // used all the same
            assertFalse(Protection.locksAll());
            Protection.lockedPage();
            assertFalse("and stays said", Protection.locksAll());
        } finally {
            Protection.forgetOpenPages();
        }
    }
}
