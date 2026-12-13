package de.schliweb.keepakey.desktop;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import javafx.animation.PauseTransition;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.DataFormat;
import javafx.util.Duration;

/**
 * Copies a value and empties the clipboard again after 30 seconds, unless something else has been
 * copied since. Text the user marks and copies goes the same way, see {@link Inputs}.
 */
final class Clip {
    private static final PauseTransition TIMER = new PauseTransition(Duration.seconds(30));

    private static final String OS = System.getProperty("os.name").toLowerCase(Locale.ROOT);

    /** A system's clipboard without JavaFX. Both return false if it does not answer as expected. */
    interface Native {
        boolean copy(String value);

        /** Unless something else has been copied since. */
        boolean clear();
    }

    /** Null where JavaFX does well enough. */
    private static final Native NATIVE =
            OS.startsWith("mac")
                    ? new MacClipboard()
                    : OS.startsWith("linux") ? new LinuxClipboard() : null;

    private static String ours;

    /** Copied by {@link #NATIVE}, which knows by itself whether it is still there. */
    private static boolean isNative;

    static {
        TIMER.setOnFinished(e -> clear());
    }

    private Clip() {}

    static void copy(String value) {
        isNative = NATIVE != null && NATIVE.copy(value);
        if (!isNative) {
            copyMarked(value);
        }
        ours = value;
        TIMER.playFromStart();
    }

    private static void copyMarked(String value) {
        ClipboardContent content = new ClipboardContent();
        content.putString(value);
        markAsSecret(content);
        Clipboard.getSystemClipboard().setContent(content);
    }

    /** The agreed signs for clipboard histories not to keep it. */
    private static void markAsSecret(ClipboardContent content) {
        if (OS.contains("win")) {
            content.put(format("ExcludeClipboardContentFromMonitorProcessing"), number(0));
            content.put(format("CanIncludeInClipboardHistory"), number(0));
            content.put(format("CanUploadToCloudClipboard"), number(0));
        } else {
            ByteBuffer secret = ByteBuffer.wrap("secret".getBytes(StandardCharsets.US_ASCII));
            content.put(format("x-kde-passwordManagerHint"), secret);
        }
    }

    private static ByteBuffer number(int value) {
        return ByteBuffer.allocate(4).putInt(0, value);
    }

    private static DataFormat format(String name) {
        DataFormat known = DataFormat.lookupMimeType(name);
        return known == null ? new DataFormat(name) : known;
    }

    /** Where the system does not let a program in the background look, it is emptied in any case. */
    static void clear() {
        TIMER.stop();
        if (ours != null && !(isNative && NATIVE.clear())) {
            Clipboard clipboard = Clipboard.getSystemClipboard();
            String now = clipboard.getString();
            if (now == null ? !hasOther(clipboard) : now.equals(ours)) {
                clipboard.clear();
            }
        }
        if (ours != null) {
            ours = null;
            Memory.wipe();
        }
    }

    private static boolean hasOther(Clipboard clipboard) {
        return clipboard.hasImage() || clipboard.hasFiles();
    }
}
