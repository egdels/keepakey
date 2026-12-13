package de.schliweb.keepakey.desktop;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;

/**
 * The Mac's clipboard without JavaFX, which garbles the sign for clipboard histories, does not
 * empty the clipboard and lets its content go to the user's other devices.
 */
@SuppressWarnings("restricted") // only functions of macOS, with their documented signatures
final class MacClipboard {
    private static final long ONLY_THIS_COMPUTER = 1;

    private final Linker linker = Linker.nativeLinker();
    private final SymbolLookup system =
            SymbolLookup.libraryLookup("/usr/lib/libobjc.A.dylib", Arena.global());

    /** The clipboard's number after the copying; it goes up with every change. */
    private long copied;

    /** Returns false if the system does not answer as expected. */
    boolean copy(String value) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment clipboard = clipboard(arena);
            MethodHandle prepare =
                    method(FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS, JAVA_LONG));
            long unused =
                    (long)
                            prepare.invokeExact(
                                    clipboard,
                                    selector(arena, "prepareForNewContentsWithOptions:"),
                                    ONLY_THIS_COMPUTER);
            set(arena, clipboard, "org.nspasteboard.ConcealedType", "");
            boolean isSet = set(arena, clipboard, "public.utf8-plain-text", value);
            copied = count(arena, clipboard);
            return isSet;
        } catch (Throwable e) { // what a method handle may throw
            return false;
        }
    }

    /**
     * Unless something else has been copied since, which the number tells without looking at it.
     * Returns false if the system does not answer as expected.
     */
    boolean clear() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment clipboard = clipboard(arena);
            if (count(arena, clipboard) == copied) {
                MethodHandle clear = method(FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS));
                long unused = (long) clear.invokeExact(clipboard, selector(arena, "clearContents"));
            }
            return true;
        } catch (Throwable e) {
            return false;
        }
    }

    private long count(Arena arena, MemorySegment clipboard) throws Throwable {
        MethodHandle count = method(FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS));
        return (long) count.invokeExact(clipboard, selector(arena, "changeCount"));
    }

    private boolean set(Arena arena, MemorySegment clipboard, String type, String value)
            throws Throwable {
        MethodHandle set =
                method(
                        FunctionDescriptor.of(
                                JAVA_BOOLEAN,
                                ADDRESS,
                                ADDRESS,
                                ADDRESS,
                                ADDRESS));
        return (boolean)
                set.invokeExact(
                        clipboard,
                        selector(arena, "setString:forType:"),
                        string(arena, value),
                        string(arena, type));
    }

    private MemorySegment clipboard(Arena arena) throws Throwable {
        MethodHandle get = method(FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        MemorySegment found =
                (MemorySegment)
                        get.invokeExact(
                                named(arena, "objc_getClass", "NSPasteboard"),
                                selector(arena, "generalPasteboard"));
        if (found.address() == 0) {
            throw new IllegalStateException("no clipboard");
        }
        return found;
    }

    private MemorySegment string(Arena arena, String text) throws Throwable {
        MethodHandle make = method(FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS));
        MemorySegment bytes = arena.allocateFrom(text);
        MemorySegment made =
                (MemorySegment)
                        make.invokeExact(
                                named(arena, "objc_getClass", "NSString"),
                                selector(arena, "stringWithUTF8String:"),
                                bytes);
        bytes.fill((byte) 0);
        if (made.address() == 0) {
            throw new IllegalStateException("no text");
        }
        return made;
    }

    private MemorySegment selector(Arena arena, String name) throws Throwable {
        return named(arena, "sel_registerName", name);
    }

    private MemorySegment named(Arena arena, String function, String name) throws Throwable {
        MethodHandle find = handle(function, FunctionDescriptor.of(ADDRESS, ADDRESS));
        return (MemorySegment) find.invokeExact(arena.allocateFrom(name));
    }

    private MethodHandle method(FunctionDescriptor descriptor) {
        return handle("objc_msgSend", descriptor);
    }

    private MethodHandle handle(String function, FunctionDescriptor descriptor) {
        return linker.downcallHandle(system.findOrThrow(function), descriptor);
    }
}
