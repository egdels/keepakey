package de.schliweb.keepakey.kdbx;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.Supplier;
import org.junit.Test;

/** The published test values of the algorithms this project implements itself. */
public class CipherTest {
    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }

    private static byte[] counting(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) i;
        }
        return bytes;
    }

    /** RFC 7693, appendix A. */
    @Test
    public void blake2b() {
        assertEquals(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                        + "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
                Bytes.hex(Blake2b.hash(64, "abc".getBytes(StandardCharsets.US_ASCII))));
    }

    /** RFC 9106, sections 5.1 and 5.3. */
    @Test
    public void argon2() {
        assertEquals(
                "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
                Bytes.hex(rfc9106(false)));
        assertEquals(
                "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
                Bytes.hex(rfc9106(true)));
    }

    private static byte[] rfc9106(boolean id) {
        return Argon2.hash(
                id, 0x13, filled(32, 1), filled(16, 2), filled(8, 3), filled(12, 4), 3, 4, 32, 32);
    }

    /** RFC 8439, section 2.4.2 (the first 32 bytes). */
    @Test
    public void chacha20() {
        byte[] nonce = {0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};
        byte[] text =
                "Ladies and Gentlemen of the class of '99: If I could offer you"
                        .getBytes(StandardCharsets.US_ASCII);
        assertEquals(
                "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b",
                Bytes.hex(
                        Arrays.copyOf(
                                StreamCipher.chacha20(counting(32), nonce, 1).apply(text), 32)));
    }

    /** eSTREAM, Salsa20 with 256 bits, set 1, vector 0 (the first 32 bytes). */
    @Test
    public void salsa20() {
        byte[] key = new byte[32];
        key[0] = (byte) 0x80;
        assertEquals(
                "e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844",
                Bytes.hex(StreamCipher.salsa20(key, new byte[8]).apply(new byte[32])));
    }

    /** The shield's own ChaCha20 gives the same as the one checked above. */
    @Test
    public void shield() {
        ByteBuffer place = ByteBuffer.allocateDirect(Shield.SIZE);
        Supplier<ByteBuffer> usual = Shield.places;
        Shield shield;
        do { // until none is left over from before
            Shield.places = () -> place;
            shield = new Shield();
        } while (place.getLong(0) == 0);
        Shield.places = usual;
        byte[] key = new byte[Shield.SIZE];
        place.duplicate().get(key);
        long number = 0x1122334455667788L;
        byte[] nonce = Bytes.join(Bytes.le64(number), new byte[4]);
        for (int length : new int[] {0, 1, 63, 64, 65, 1000}) {
            byte[] text = Bytes.random(length);
            byte[] sealed = shield.apply(number, text);
            assertArrayEquals(StreamCipher.chacha20(key, nonce, 0).apply(text), sealed);
            assertArrayEquals(text, shield.apply(number, sealed));
        }
        shield.use();
        shield.release();
        assertTrue(shield.isGone());
        assertEquals(0, place.getLong(0) | place.getLong(8) | place.getLong(16) | place.getLong(24));
    }
}
