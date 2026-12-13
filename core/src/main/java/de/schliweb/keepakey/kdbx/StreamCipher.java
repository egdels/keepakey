package de.schliweb.keepakey.kdbx;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Salsa20 and ChaCha20 (RFC 8439), both with a 256-bit key and 20 rounds. KDBX hides the protected
 * values of an entry with one of them, and ChaCha20 may also encrypt the whole file.
 */
final class StreamCipher {
    private static final int[] SIGMA = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

    private final boolean chacha;
    private final int[] state = new int[16];
    private final int[] work = new int[16];
    private final ByteBuffer block = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN);
    private int used = 64;

    private StreamCipher(boolean chacha) {
        this.chacha = chacha;
    }

    static StreamCipher salsa20(byte[] key, byte[] nonce) {
        require(key.length == 32 && nonce.length == 8);
        StreamCipher cipher = new StreamCipher(false);
        ByteBuffer k = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN);
        ByteBuffer n = ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN);
        int[] s = cipher.state;
        for (int i = 0; i < 4; i++) {
            s[i * 5] = SIGMA[i];
            s[1 + i] = k.getInt(4 * i);
            s[11 + i] = k.getInt(16 + 4 * i);
        }
        s[6] = n.getInt(0);
        s[7] = n.getInt(4);
        return cipher;
    }

    static StreamCipher chacha20(byte[] key, byte[] nonce, int counter) {
        require(key.length == 32 && nonce.length == 12);
        StreamCipher cipher = new StreamCipher(true);
        ByteBuffer k = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN);
        ByteBuffer n = ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN);
        int[] s = cipher.state;
        System.arraycopy(SIGMA, 0, s, 0, 4);
        for (int i = 0; i < 8; i++) {
            s[4 + i] = k.getInt(4 * i);
        }
        s[12] = counter;
        for (int i = 0; i < 3; i++) {
            s[13 + i] = n.getInt(4 * i);
        }
        return cipher;
    }

    private static void require(boolean condition) {
        if (!condition) {
            throw new IllegalArgumentException("key or nonce length");
        }
    }

    /** Encrypts or decrypts (the same thing); each call goes on where the last one stopped. */
    byte[] apply(byte[] input) {
        byte[] output = new byte[input.length];
        for (int i = 0; i < input.length; i++) {
            if (used == 64) {
                nextBlock();
            }
            output[i] = (byte) (input[i] ^ block.get(used++));
        }
        return output;
    }

    private void nextBlock() {
        int[] w = work;
        System.arraycopy(state, 0, w, 0, 16);
        for (int round = 0; round < 10; round++) {
            if (chacha) {
                chachaQuarter(w, 0, 4, 8, 12);
                chachaQuarter(w, 1, 5, 9, 13);
                chachaQuarter(w, 2, 6, 10, 14);
                chachaQuarter(w, 3, 7, 11, 15);
                chachaQuarter(w, 0, 5, 10, 15);
                chachaQuarter(w, 1, 6, 11, 12);
                chachaQuarter(w, 2, 7, 8, 13);
                chachaQuarter(w, 3, 4, 9, 14);
            } else {
                salsaQuarter(w, 0, 4, 8, 12);
                salsaQuarter(w, 5, 9, 13, 1);
                salsaQuarter(w, 10, 14, 2, 6);
                salsaQuarter(w, 15, 3, 7, 11);
                salsaQuarter(w, 0, 1, 2, 3);
                salsaQuarter(w, 5, 6, 7, 4);
                salsaQuarter(w, 10, 11, 8, 9);
                salsaQuarter(w, 15, 12, 13, 14);
            }
        }
        for (int i = 0; i < 16; i++) {
            block.putInt(4 * i, w[i] + state[i]);
        }
        if (chacha) {
            state[12]++;
        } else if (++state[8] == 0) {
            state[9]++;
        }
        used = 0;
    }

    private static void chachaQuarter(int[] w, int a, int b, int c, int d) {
        w[a] += w[b];
        w[d] = Integer.rotateLeft(w[d] ^ w[a], 16);
        w[c] += w[d];
        w[b] = Integer.rotateLeft(w[b] ^ w[c], 12);
        w[a] += w[b];
        w[d] = Integer.rotateLeft(w[d] ^ w[a], 8);
        w[c] += w[d];
        w[b] = Integer.rotateLeft(w[b] ^ w[c], 7);
    }

    private static void salsaQuarter(int[] w, int a, int b, int c, int d) {
        w[b] ^= Integer.rotateLeft(w[a] + w[d], 7);
        w[c] ^= Integer.rotateLeft(w[b] + w[a], 9);
        w[d] ^= Integer.rotateLeft(w[c] + w[b], 13);
        w[a] ^= Integer.rotateLeft(w[d] + w[c], 18);
    }
}
