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

    /** Never the content, which could end up in a log. */
    @Override
    public String toString() {
        return "Entry";
    }
}
