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
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * What the systems offer against other programs of the same user, and against memory being written
 * to disk. If something of it does not work, the app goes on without.
 */
@SuppressWarnings("restricted") // only functions of the system, with their documented signatures
final class Protection {
    private static final String OS = System.getProperty("os.name").toLowerCase(Locale.ROOT);
    private static final boolean IS_MAC = OS.startsWith("mac");
    private static final boolean IS_LINUX = OS.startsWith("linux");
    private static final Linker LINKER = Linker.nativeLinker();

    /** The largest one among the systems; others have smaller ones. */
    private static final int PAGE = 1 << 14;

    private static boolean keyboardIsPrivate;

    /** Some page could not be locked; it stays so, because the page is used for good. */
    private static volatile boolean hasOpenPage;

    private Protection() {}

    /**
     * A page that stays in memory when the system writes others to disk because it is short. If
     * the system refuses, e.g. because its limit is reached, the page is used all the same, and
     * {@link #locksAll} says so.
     */
    static ByteBuffer lockedPage() {
        return page(Protection::lock);
    }

    /** @param system the tests put one in its place that refuses */
    static ByteBuffer page(Predicate<MemorySegment> system) {
        MemorySegment page = Arena.global().allocate(PAGE, PAGE);
        if (!system.test(page)) {
            hasOpenPage = true;
        }
        return page.asByteBuffer();
    }

    /** Whether the system lets this app have such a page at all; asked before the first key. */
    static boolean canLock() {
        lockedPage();
        return locksAll();
    }

    /** False as soon as a key lies where the system may write it to disk. */
    static boolean locksAll() {
        return !hasOpenPage;
    }

    /** For the tests. */
    static void forgetOpenPages() {
        hasOpenPage = false;
    }

    /** Returns false if the system does not allow it. */
    static boolean lock(MemorySegment page) {
        try {
            if (IS_MAC || IS_LINUX) {
                int error =
                        (int)
                                LINKER.downcallHandle(
                                                LINKER.defaultLookup().findOrThrow("mlock"),
                                                FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG))
                                        .invokeExact(page, page.byteSize());
                return error == 0;
            }
            int isLocked =
                    (int)
                            LINKER.downcallHandle(
                                            SymbolLookup.libraryLookup("kernel32", Arena.global())
                                                    .findOrThrow("VirtualLock"),
                                            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG))
                                    .invokeExact(page, page.byteSize());
            return isLocked != 0;
        } catch (Throwable e) { // what a method handle may throw
            return false;
        }
    }

    /** No debugger looks into the memory, and a crash does not write it to disk. */
    static void start() {
        if (!IS_MAC && !IS_LINUX) {
            startWindows();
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
     * Other programs of the same user may no longer look into the memory, only end the app and wait
     * for it. An administrator still can, and so can a program that is there before this one.
     */
    private static void startWindows() {
        try (Arena arena = Arena.ofConfined()) {
            SymbolLookup kernel = SymbolLookup.libraryLookup("kernel32", arena);
            SymbolLookup security = SymbolLookup.libraryLookup("advapi32", arena);
            MemorySegment place = arena.allocate(ADDRESS);
            // The system may do everything, the owner only SYNCHRONIZE, PROCESS_TERMINATE and
            // PROCESS_QUERY_LIMITED_INFORMATION.
            int isMade =
                    (int)
                            LINKER.downcallHandle(
                                            security.findOrThrow(
                                                    "ConvertStringSecurityDescriptorTo"
                                                            + "SecurityDescriptorW"),
                                            FunctionDescriptor.of(
                                                    JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS))
                                    .invokeExact(
                                            arena.allocateFrom(
                                                    "D:P(A;;0x1fffff;;;SY)(A;;0x101001;;;OW)",
                                                    StandardCharsets.UTF_16LE),
                                            1,
                                            place,
                                            MemorySegment.NULL);
            if (isMade != 0) {
                MemorySegment rights = place.get(ADDRESS, 0);
                MemorySegment process =
                        (MemorySegment)
                                LINKER.downcallHandle(
                                                kernel.findOrThrow("GetCurrentProcess"),
                                                FunctionDescriptor.of(ADDRESS))
                                        .invokeExact();
                int unused =
                        (int)
                                LINKER.downcallHandle(
                                                security.findOrThrow("SetKernelObjectSecurity"),
                                                FunctionDescriptor.of(
                                                        JAVA_INT, ADDRESS, JAVA_INT, ADDRESS))
                                        .invokeExact(process, 4, rights);
                MemorySegment unusedToo =
                        (MemorySegment)
                                LINKER.downcallHandle(
                                                kernel.findOrThrow("LocalFree"),
                                                FunctionDescriptor.of(ADDRESS, ADDRESS))
                                        .invokeExact(rights);
            }
            // WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP): a report of a crash without the memory.
            int unused =
                    (int)
                            LINKER.downcallHandle(
                                            kernel.findOrThrow("WerSetFlags"),
                                            FunctionDescriptor.of(JAVA_INT, JAVA_INT))
                                    .invokeExact(1);
        } catch (Throwable e) { // what a method handle may throw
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
