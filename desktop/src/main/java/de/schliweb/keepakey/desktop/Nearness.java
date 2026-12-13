package de.schliweb.keepakey.desktop;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.SymbolLookup;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

/**
 * Whether whoever gets hold of the database would find the key file as well: in its folder, below
 * it, or on the same network share or external disk.
 */
final class Nearness {
    private static final boolean IS_WINDOWS =
            System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win");

    private static final int FIXED_DISK = 3;

    private Nearness() {}

    static boolean isNear(Path place, Path database) throws IOException {
        Path folder = (Files.isSymbolicLink(database) ? database.toRealPath() : database).getParent();
        Path target = place.getParent();
        for (Path at = target.toRealPath(); at != null; at = at.getParent()) {
            if (Files.isSameFile(at, folder)) {
                return true;
            }
        }
        FileStore store = Files.getFileStore(folder);
        FileStore home = Files.getFileStore(Path.of(System.getProperty("user.home")));
        return isSame(store, Files.getFileStore(target))
                && !isSame(store, home)
                && !isInternalDisk(folder);
    }

    /** On Windows the same share may have a drive letter once and a network path once. */
    private static boolean isSame(FileStore one, FileStore other) throws IOException {
        if (one.equals(other)) {
            return true;
        }
        return IS_WINDOWS
                && one.getAttribute("volume:vsn") instanceof Integer number
                && number != 0
                && number.equals(other.getAttribute("volume:vsn"));
    }

    /** A second disk such as D: is no closer than the user's own folder. */
    @SuppressWarnings("restricted") // one function of Windows, with its documented signature
    private static boolean isInternalDisk(Path folder) {
        Path root = folder.getRoot();
        if (!IS_WINDOWS || root == null) {
            return false;
        }
        try (Arena arena = Arena.ofConfined()) {
            SymbolLookup system = SymbolLookup.libraryLookup("kernel32", arena);
            int type =
                    (int)
                            Linker.nativeLinker()
                                    .downcallHandle(
                                            system.findOrThrow("GetDriveTypeW"),
                                            FunctionDescriptor.of(JAVA_INT, ADDRESS))
                                    .invokeExact(
                                            arena.allocateFrom(
                                                    root.toString(), StandardCharsets.UTF_16LE));
            return type == FIXED_DISK;
        } catch (Throwable e) { // what a method handle may throw; then rather too strict
            return false;
        }
    }
}
