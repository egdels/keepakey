package de.schliweb.keepakey.desktop;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * The clipboard of GTK, which JavaFX uses on Linux, without JavaFX: that never lets go of a text
 * another program has read from it. Only to be used on the JavaFX thread.
 */
@SuppressWarnings("restricted") // only functions of GTK 3, with their documented signatures
final class LinuxClipboard implements Clip.Native {
    private static final List<String> TEXTS =
            List.of("UTF8_STRING", "text/plain;charset=utf-8", "text/plain", "STRING", "TEXT");

    /** The agreed sign for clipboard histories not to keep it. */
    private static final String HINT = "x-kde-passwordManagerHint";

    private static final int HINT_NUMBER = 1;

    private final Linker linker = Linker.nativeLinker();
    private final Arena arena = Arena.global();

    /** Made when first needed: JavaFX has to have started GTK by then. */
    private SymbolLookup gtk;

    private MemorySegment clipboard;
    private MemorySegment targets;
    private MemorySegment give;
    private MemorySegment taken;
    private MethodHandle set;
    private MethodHandle setText;
    private MethodHandle setData;
    private MethodHandle getTarget;
    private MemorySegment secret;

    /** Null unless the clipboard holds it. */
    private Arena place;

    private MemorySegment text;

    /** Of the last copying, which GTK hands back. */
    private long number;

    @Override
    public boolean copy(String value) {
        try {
            if (gtk == null) {
                prepare();
            }
            wipe();
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            place = Arena.ofConfined();
            text = place.allocate(bytes.length + 1L);
            MemorySegment.copy(bytes, 0, text, JAVA_BYTE, 0, bytes.length);
            Arrays.fill(bytes, (byte) 0);
            number++;
            int isSet =
                    (int)
                            set.invokeExact(
                                    clipboard,
                                    targets,
                                    TEXTS.size() + 1,
                                    give,
                                    taken,
                                    MemorySegment.ofAddress(number));
            if (isSet == 0) {
                wipe();
            }
            return isSet != 0;
        } catch (Throwable e) { // what a method handle may throw
            wipe();
            return false;
        }
    }

    /** Only if it still holds what was copied here: otherwise GTK has said so. */
    @Override
    public boolean clear() {
        if (place == null) {
            return true;
        }
        try {
            handle(gtk, "gtk_clipboard_clear", FunctionDescriptor.ofVoid(ADDRESS))
                    .invokeExact(clipboard);
            return true;
        } catch (Throwable e) {
            return false;
        } finally {
            wipe();
        }
    }

    private void wipe() {
        if (place != null) {
            text.fill((byte) 0);
            place.close();
            place = null;
            text = null;
        }
    }

    private void prepare() throws Throwable {
        SymbolLookup library = SymbolLookup.libraryLookup("libgtk-3.so.0", arena);
        SymbolLookup gdk = SymbolLookup.libraryLookup("libgdk-3.so.0", arena);
        set =
                handle(
                        library,
                        "gtk_clipboard_set_with_data",
                        FunctionDescriptor.of(
                                JAVA_INT, ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
        setText =
                handle(
                        library,
                        "gtk_selection_data_set_text",
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));
        setData =
                handle(
                        library,
                        "gtk_selection_data_set",
                        FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT));
        getTarget =
                handle(
                        library,
                        "gtk_selection_data_get_target",
                        FunctionDescriptor.of(ADDRESS, ADDRESS));
        MemorySegment name =
                (MemorySegment)
                        handle(
                                        gdk,
                                        "gdk_atom_intern",
                                        FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT))
                                .invokeExact(arena.allocateFrom("CLIPBOARD"), 0);
        clipboard =
                (MemorySegment)
                        handle(
                                        library,
                                        "gtk_clipboard_get",
                                        FunctionDescriptor.of(ADDRESS, ADDRESS))
                                .invokeExact(name);
        if (clipboard.address() == 0) {
            throw new IllegalStateException("no clipboard");
        }
        // Each a name, a flag and a number: GtkTargetEntry.
        targets = arena.allocate(16L * (TEXTS.size() + 1), 8);
        for (int i = 0; i < TEXTS.size(); i++) {
            targets.set(ADDRESS, 16L * i, arena.allocateFrom(TEXTS.get(i)));
        }
        targets.set(ADDRESS, 16L * TEXTS.size(), arena.allocateFrom(HINT));
        targets.set(JAVA_INT, 16L * TEXTS.size() + 12, HINT_NUMBER);
        secret = arena.allocateFrom("secret");
        give =
                callback(
                        "give",
                        FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, JAVA_INT, ADDRESS));
        taken = callback("taken", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
        gtk = library;
    }

    /** Somebody pastes. */
    @SuppressWarnings("unused") // called by GTK
    private void give(
            MemorySegment from, MemorySegment selection, int kind, MemorySegment user) {
        try {
            if (kind == HINT_NUMBER) {
                MemorySegment target = (MemorySegment) getTarget.invokeExact(selection);
                setData.invokeExact(selection, target, 8, secret, 6);
            } else if (text != null && user.address() == number) {
                int unused =
                        (int) setText.invokeExact(selection, text, (int) text.byteSize() - 1);
            }
        } catch (Throwable e) {
            // nothing may get out of here: it would end the app
        }
    }

    /** Something else is in the clipboard now, perhaps the next value from here. */
    @SuppressWarnings("unused") // called by GTK
    private void taken(MemorySegment from, MemorySegment user) {
        if (user.address() == number) {
            wipe();
        }
    }

    private MemorySegment callback(String name, FunctionDescriptor type) throws Exception {
        MethodHandle method = MethodHandles.lookup().bind(this, name, type.toMethodType());
        return linker.upcallStub(method, type, arena);
    }

    private MethodHandle handle(SymbolLookup library, String name, FunctionDescriptor type) {
        return linker.downcallHandle(library.findOrThrow(name), type);
    }
}
