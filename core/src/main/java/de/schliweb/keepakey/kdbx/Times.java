package de.schliweb.keepakey.kdbx;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Base64;

/** KDBX 4 counts the seconds since the year 1, KDBX 3 writes the date out. */
final class Times {
    private static final long YEAR_ONE = -62_135_596_800L;

    /** No date is longer, and looking through a huge one could take forever. */
    private static final int MAX_LENGTH = 64;

    private Times() {}

    static String seconds(Instant date) {
        return Base64.getEncoder().encodeToString(Bytes.le64(date.getEpochSecond() - YEAR_ONE));
    }

    /**
     * In whole seconds, as KDBX 4 has them. Null for a strange date, which is no reason not to show
     * the passwords.
     */
    static Instant parse(String text) {
        String date = text.trim();
        if (date.length() > MAX_LENGTH) {
            return null;
        }
        try {
            if (date.indexOf('-') > 0) {
                // KeePass writes UTC; a date that does not say so is meant the same.
                Instant exact =
                        date.matches(".*T.*(Z|z|[+-][0-9:]+)")
                                ? OffsetDateTime.parse(date).toInstant()
                                : LocalDateTime.parse(date).toInstant(ZoneOffset.UTC);
                return exact.truncatedTo(ChronoUnit.SECONDS);
            }
            byte[] seconds = Base64.getDecoder().decode(date);
            if (seconds.length != 8) {
                return null;
            }
            long count = ByteBuffer.wrap(seconds).order(ByteOrder.LITTLE_ENDIAN).getLong();
            return Instant.ofEpochSecond(Math.addExact(count, YEAR_ONE));
        } catch (DateTimeException | IllegalArgumentException | ArithmeticException e) {
            return null;
        }
    }
}
