package de.schliweb.keepakey.kdbx;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.function.Supplier;

/**
 * A text that stays encrypted in memory until it is asked for. It can be read as long as the
 * database it comes from is open, see {@link Vault#forget}.
 */
public final class Secret {
    /** Null if it is not encrypted, e.g. because the user is typing it. */
    private final Shield shield;

    private final long number;
    private final byte[] bytes;

    private Secret(Shield shield, long number, byte[] bytes) {
        this.shield = shield;
        this.number = number;
        this.bytes = bytes;
    }

    /** Not encrypted, for what is in memory anyway. Half a pair of characters is left out. */
    public static Secret plain(String text) {
        boolean isWhole = text.codePoints().noneMatch(Secret::isHalf);
        String whole = isWhole ? text : withoutHalves(text);
        return new Secret(null, 0, whole.getBytes(StandardCharsets.UTF_8));
    }

    private static String withoutHalves(String text) {
        StringBuilder result = new StringBuilder(text.length());
        text.codePoints().filter(c -> !isHalf(c)).forEach(result::appendCodePoint);
        return result.toString();
    }

    private static boolean isHalf(int c) {
        return c >= Character.MIN_SURROGATE && c <= Character.MAX_SURROGATE;
    }

    /** {@code clear} is overwritten. */
    static Secret seal(Shield shield, byte[] clear) {
        try {
            long number = shield.nextNumber();
            return new Secret(shield, number, shield.apply(number, clear));
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    static Secret seal(Shield shield, String text) {
        return seal(shield, text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Where the keys are kept that the texts are encrypted with. To be set before the first
     * database is opened; every place needs at least 32 bytes and is used for good.
     */
    public static void keepKeysIn(Supplier<ByteBuffer> places) {
        Shield.places = places;
    }

    /** To be let go of as soon as possible: Java cannot overwrite it. */
    public String text() {
        byte[] clear = bytes();
        try {
            return new String(clear, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    /** A copy, to be overwritten after use. */
    public byte[] bytes() {
        return shield == null ? bytes.clone() : shield.apply(number, bytes);
    }

    public boolean isEmpty() {
        return bytes.length == 0;
    }

    /** Looks for a word of ASCII letters and signs, large or small, without making a text of it. */
    boolean contains(String word) {
        byte[] clear = bytes();
        try {
            for (int at = 0; at + word.length() <= clear.length; at++) {
                int same = 0;
                while (same < word.length()
                        && Character.toUpperCase((char) clear[at + same]) == word.charAt(same)) {
                    same++;
                }
                if (same == word.length()) {
                    return true;
                }
            }
            return false;
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    private boolean isGone() {
        return shield != null && shield.isGone();
    }

    /** One that cannot be read any more is only equal to itself. */
    @Override
    public boolean equals(Object object) {
        if (this == object) {
            return true;
        }
        if (!(object instanceof Secret other) || bytes.length != other.bytes.length) {
            return false;
        }
        byte[] mine = {};
        byte[] theirs = {};
        try {
            mine = bytes();
            theirs = other.bytes();
            return MessageDigest.isEqual(mine, theirs);
        } catch (IllegalStateException e) {
            if (isGone() || other.isGone()) {
                return false;
            }
            throw e;
        } finally {
            Arrays.fill(mine, (byte) 0);
            Arrays.fill(theirs, (byte) 0);
        }
    }

    /** Tells no more than anybody can see. */
    @Override
    public int hashCode() {
        return isEmpty() ? 0 : 1;
    }

    @Override
    public String toString() {
        return "Secret";
    }
}
