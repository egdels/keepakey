package de.schliweb.keepakey.desktop;

import java.time.DateTimeException;
import java.time.LocalDate;

/** Which version this is. The app has no network access, so it cannot look for a newer one. */
final class About {
    static final String PLACE = "github.com/egdels/keepakey/releases";

    /** Java brings corrections every three months. */
    private static final int OLD = 180;

    private About() {}

    static String version() {
        return About.class.getModule().getDescriptor() == null
                ? ""
                : About.class.getModule().getDescriptor().rawVersion().orElse("");
    }

    static String java() {
        return Runtime.version().toString();
    }

    /** Whether the Java in this package has surely been followed by a newer one. */
    static boolean isOld() {
        try {
            LocalDate made = LocalDate.parse(System.getProperty("java.version.date", ""));
            return made.plusDays(OLD).isBefore(LocalDate.now());
        } catch (DateTimeException e) {
            return false;
        }
    }
}
