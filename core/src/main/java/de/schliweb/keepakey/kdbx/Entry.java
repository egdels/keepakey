package de.schliweb.keepakey.kdbx;

import java.time.Instant;
import java.util.List;

/**
 * An entry as it is shown. Links to other entries are followed.
 *
 * @param previousPassword the last one before the present password, from the history; or empty
 * @param path the groups the entry is in, without the topmost, e.g. "Internet / E-Mail"
 * @param attachments the files that lie with the entry; {@link Vault#attachment} hands one out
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
        List<Attachment> attachments,
        Instant changed) {

    /** A file that lies with the entry: its name as the database has it, and its size in bytes. */
    public record Attachment(String name, long size) {}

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
        int[] all = text.codePoints().toArray();
        StringBuilder result = new StringBuilder(text.length());
        for (int i = 0; i < all.length; i++) {
            int before = i == 0 ? -1 : all[i - 1];
            int after = i == all.length - 1 ? -1 : all[i + 1];
            result.appendCodePoint(isMisleading(all[i], before, after) ? 0xFFFD : all[i]);
        }
        return result.toString();
    }

    /**
     * @param before the character before it, and {@code after} the one after it; -1 for none
     */
    private static boolean isMisleading(int c, int before, int after) {
        if (c == 0x200C || c == 0x200D) {
            // Joins and separates letters in Persian and Indian writing and parts of an emoji;
            // nowhere else does it show.
            return isPlain(before) || isPlain(after);
        }
        if (c >= 0xE0020 && c <= 0xE007F) {
            return before != 0x1F3F4 && !(before >= 0xE0020 && before <= 0xE007F); // in flags
        }
        if ((c >= 0xFE00 && c <= 0xFE0F) || (c >= 0xE0100 && c <= 0xE01EF)) {
            return isPlain(before) && !Character.isDigit(before); // which look of a character
        }
        if (Character.getType(c) == Character.FORMAT) {
            // Directions, invisible ones and all that may come. These few are signs one sees.
            return !((c >= 0x0600 && c <= 0x0605) || c == 0x06DD || c == 0x070F || c == 0x08E2);
        }
        return Character.isISOControl(c)
                || c == 0x2028 // line and paragraph
                || c == 0x2029
                || c == 0x034F // invisible, though not of that kind
                || c == 0x115F
                || c == 0x1160
                || c == 0x17B4
                || c == 0x17B5
                || c == 0x3164
                || c == 0xFFA0;
    }

    /** None, a space, or a letter or digit of a writing that joins nothing invisibly. */
    private static boolean isPlain(int c) {
        if (c < 0 || Character.isWhitespace(c) || Character.isSpaceChar(c)) {
            return true;
        }
        if (!Character.isLetterOrDigit(c)) {
            return false;
        }
        Character.UnicodeScript script = Character.UnicodeScript.of(c);
        return script == Character.UnicodeScript.LATIN
                || script == Character.UnicodeScript.GREEK
                || script == Character.UnicodeScript.CYRILLIC
                || script == Character.UnicodeScript.COMMON;
    }

    /** Never the content, which could end up in a log. */
    @Override
    public String toString() {
        return "Entry";
    }
}
