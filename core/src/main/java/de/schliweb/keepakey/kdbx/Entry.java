package de.schliweb.keepakey.kdbx;

import java.time.Instant;
import java.util.List;

/**
 * An entry as it is shown. Links to other entries are followed.
 *
 * @param previousPassword the last one before the present password, from the history; or empty
 * @param path the groups the entry is in, without the topmost, e.g. "Internet / E-Mail"
 * @param changed may be null
 */
public record Entry(
        String id,
        String title,
        String userName,
        Secret password,
        Secret previousPassword,
        String url,
        String notes,
        String path,
        List<Extra> extras,
        Instant changed) {

    /** A field the user added; {@code hidden} like a password, and only then encrypted. */
    public record Extra(String name, Secret value, boolean hidden) {
        public Extra(String name, String value, boolean hidden) {
            this(name, Secret.plain(value), hidden);
        }

        @Override
        public String toString() {
            return "Extra";
        }
    }

    /**
     * For showing a text in one line. What would turn the order of the letters around, hide or
     * break something is replaced by a mark, so that the line cannot look like another one.
     */
    public static String oneLine(String text) {
        StringBuilder result = new StringBuilder(text.length());
        text.codePoints().forEach(c -> result.appendCodePoint(isMisleading(c) ? 0xFFFD : c));
        return result.toString();
    }

    private static boolean isMisleading(int c) {
        return Character.isISOControl(c)
                || c == 0x2028 // line and paragraph
                || c == 0x2029
                || c == 0x061C // directions
                || c == 0x200E
                || c == 0x200F
                || (c >= 0x202A && c <= 0x202E)
                || (c >= 0x2066 && c <= 0x2069)
                || c == 0x00AD // invisible
                || c == 0x200B
                || c == 0x2060
                || c == 0xFEFF;
    }

    /** Never the content, which could end up in a log. */
    @Override
    public String toString() {
        return "Entry";
    }
}
