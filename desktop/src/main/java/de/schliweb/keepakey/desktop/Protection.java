package de.schliweb.keepakey.desktop;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.util.Locale;

/**
 * What Linux and macOS offer against other programs of the same user. If something of it does not
 * work, the app goes on without.
 */
@SuppressWarnings("restricted") // only functions of the system, with their documented signatures
final class Protection {
    private static final String OS = System.getProperty("os.name").toLowerCase(Locale.ROOT);
    private static final boolean IS_MAC = OS.startsWith("mac");
    private static final boolean IS_LINUX = OS.startsWith("linux");
    private static final Linker LINKER = Linker.nativeLinker();

    private static boolean keyboardIsPrivate;

    private Protection() {}

    /** No debugger looks into the memory, and a crash does not write it to disk. */
    static void start() {
        if (!IS_MAC && !IS_LINUX) {
            return;
        }
        try (Arena arena = Arena.ofConfined()) {
            // setrlimit(RLIMIT_CORE, {0, 0}); both limits are 64 bits wide.
            MemorySegment none = arena.allocate(MemoryLayout.sequenceLayout(2, JAVA_LONG));
            int unused =
                    (int)
                            LINKER.downcallHandle(
                                            LINKER.defaultLookup().findOrThrow("setrlimit"),
                                            FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS))
                                    .invokeExact(4, none);
        } catch (Throwable e) { // what a method handle may throw
            // goes on without
        }
        try {
            if (IS_LINUX) {
                // prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
                int unused =
                        (int)
                                LINKER.downcallHandle(
                                                LINKER.defaultLookup().findOrThrow("prctl"),
                                                FunctionDescriptor.of(
                                                        JAVA_INT, JAVA_INT, JAVA_LONG, JAVA_LONG,
                                                        JAVA_LONG, JAVA_LONG),
                                                Linker.Option.firstVariadicArg(1))
                                        .invokeExact(4, 0L, 0L, 0L, 0L);
            } else {
                // ptrace(PT_DENY_ATTACH, 0, 0, 0)
                int unused =
                        (int)
                                LINKER.downcallHandle(
                                                LINKER.defaultLookup().findOrThrow("ptrace"),
                                                FunctionDescriptor.of(
                                                        JAVA_INT, JAVA_INT, JAVA_INT, ADDRESS,
                                                        JAVA_INT))
                                        .invokeExact(31, 0, MemorySegment.NULL, 0);
            }
        } catch (Throwable e) {
            // goes on without
        }
    }

    /**
     * On a Mac no other program sees what is typed into a password field, as in the system's own
     * fields. Always to be given back, because it holds for all programs.
     */
    static void keepKeyboardPrivate(boolean isPrivate) {
        if (!IS_MAC || isPrivate == keyboardIsPrivate) {
            return;
        }
        keyboardIsPrivate = isPrivate;
        try {
            SymbolLookup carbon =
                    SymbolLookup.libraryLookup(
                            "/System/Library/Frameworks/Carbon.framework/Carbon", Arena.global());
            String name = isPrivate ? "EnableSecureEventInput" : "DisableSecureEventInput";
            int unused =
                    (int)
                            LINKER.downcallHandle(
                                            carbon.findOrThrow(name),
                                            FunctionDescriptor.of(JAVA_INT))
                                    .invokeExact();
        } catch (Throwable e) {
            // goes on without
        }
    }
}
