package de.schliweb.keepakey.kdbx;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;
import java.util.function.Supplier;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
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

    // The values of the next three tests come from Bouncy Castle 1.85.

    @Test
    public void blake2bAroundTheEndOfABlock() {
        String[] expected = {
            "786a02f742015903c6c6fd852552d272",
            "b6292669ccd38d5f01caae96ba272c76",
            "2319e3789c47e2daa5fe807f61bec2a1",
            "f59711d44a031d5f97a9413c065d1e61",
            "1ecc896f34d3f9cac484c73f75f6a5fb",
            "d8bfe068de0b4f9fa876a3f8024eb9f7",
        };
        int[] lengths = {0, 127, 128, 129, 256, 257};
        for (int i = 0; i < lengths.length; i++) {
            byte[] hash = Blake2b.hash(64, counting(lengths[i]));
            assertEquals(expected[i], Bytes.hex(Arrays.copyOf(hash, 16)));
        }
    }

    /** The former version as well, and memory the lanes cannot share evenly. */
    @Test
    public void argon2WithOddSettings() {
        Object[][] all = {
            {false, 0x10, 2, 3, 50, "e49e8278850cfc0638190140c319aaca9c2486837d23feaa6aab6b67571e907d"},
            {true, 0x10, 2, 3, 50, "0127170622fa3e726f2cd59def3669871105398b84cb1f9e431f6c11ea18aa05"},
            {false, 0x13, 2, 3, 50, "52d9446b555c9fa50c482b5f0dc44ca3665970d1e31df0cb87d0ebe92f9ffef3"},
            {true, 0x13, 2, 3, 50, "48da3369af74a56520cd1a18a0606b9b3171f8bf681d82f839e70194b82feb81"},
            {true, 0x13, 1, 4, 8, "37daecb7179d792a0df532dcde1da263c254356bfe46a231e15e5ab743a2c8f5"},
        };
        byte[] none = {};
        for (Object[] one : all) {
            byte[] hash =
                    Argon2.hash(
                            (Boolean) one[0],
                            (Integer) one[1],
                            counting(32),
                            counting(16),
                            none,
                            none,
                            (Integer) one[2],
                            (Integer) one[3],
                            (Integer) one[4],
                            32);
            assertEquals(Arrays.toString(one), one[5], Bytes.hex(hash));
        }
    }

    /** In pieces that do not end with a block. */
    @Test
    public void salsa20OverManyBlocks() {
        StreamCipher cipher = StreamCipher.salsa20(counting(32), counting(8));
        byte[] text = counting(1000);
        byte[] sealed = new byte[0];
        for (int at = 0; at < text.length; at += 77) {
            byte[] piece = Arrays.copyOfRange(text, at, Math.min(at + 77, text.length));
            sealed = Bytes.join(sealed, cipher.apply(piece));
        }
        assertEquals(
                "e35d2a930d5375a853bb5545f3bd7f1c10348f5df6003606f05ac4b2edc6193b",
                Bytes.hex(Bytes.sha256(sealed)));
    }

    /** Android takes other settings than Java, and always begins with block 0. */
    @Test
    public void chacha20AsInTheSystem() throws Exception {
        boolean isAndroid = System.getProperty("java.vendor").contains("Android");
        Cipher theirs = Cipher.getInstance(isAndroid ? "ChaCha20/None/NoPadding" : "ChaCha20");
        for (int length : new int[] {1, 63, 64, 65, 5000}) {
            byte[] key = Bytes.random(32);
            byte[] nonce = Bytes.random(12);
            byte[] text = Bytes.random(length);
            AlgorithmParameterSpec settings =
                    isAndroid ? new IvParameterSpec(nonce) : javaSettings(nonce);
            theirs.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), settings);
            assertArrayEquals(
                    theirs.doFinal(text),
                    StreamCipher.chacha20(key, nonce, isAndroid ? 0 : 1).apply(text));
        }
    }

    /** By its name: older Android versions do not have the class. */
    private static AlgorithmParameterSpec javaSettings(byte[] nonce) throws Exception {
        return (AlgorithmParameterSpec)
                Class.forName("javax.crypto.spec.ChaCha20ParameterSpec")
                        .getConstructor(byte[].class, int.class)
                        .newInstance(nonce, 1);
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
