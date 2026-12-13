package de.schliweb.keepakey.kdbx;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.function.Supplier;

/**
 * Encrypts what has to stay in memory while a database is open, with ChaCha20 and a random key of
 * its own. The key lies outside of what Java moves around, so there is only one copy of it, and it
 * can be overwritten for certain.
 */
final class Shield {
    static final int SIZE = 32;

    /** Where the keys lie; the desktop app has places the system does not write to disk. */
    static volatile Supplier<ByteBuffer> places = () -> ByteBuffer.allocateDirect(SIZE);

    /** Overwritten and ready for the next. */
    private static final Deque<ByteBuffer> FREE = new ArrayDeque<>();

    private ByteBuffer key;
    private int users;
    private long number;

    Shield() {
        synchronized (FREE) {
            key = FREE.poll();
        }
        if (key == null) {
            key = places.get().order(ByteOrder.LITTLE_ENDIAN);
        }
        byte[] random = Bytes.random(SIZE);
        for (int i = 0; i < SIZE; i++) {
            key.put(i, random[i]);
        }
        Arrays.fill(random, (byte) 0);
    }

    synchronized void use() {
        users++;
    }

    /** With the last user the key goes, and with it everything that was encrypted. */
    synchronized void release() {
        if (--users > 0 || key == null) {
            return;
        }
        for (int i = 0; i < SIZE; i++) {
            key.put(i, (byte) 0);
        }
        synchronized (FREE) {
            FREE.add(key);
        }
        key = null;
    }

    /** No two texts may be encrypted with the same number. */
    synchronized long nextNumber() {
        return number++;
    }

    synchronized boolean isGone() {
        return key == null;
    }

    /** Encrypts or decrypts (the same thing) into a new array. */
    synchronized byte[] apply(long nonce, byte[] input) {
        if (key == null) {
            throw new IllegalStateException("locked");
        }
        byte[] output = new byte[input.length];
        int low = (int) nonce;
        int high = (int) (nonce >>> 32);
        for (int at = 0; at < input.length; at += 64) {
            block(at / 64, low, high, input, output, at);
        }
        return output;
    }

    /**
     * One block of ChaCha20 as in RFC 8439. {@link StreamCipher} does the same, but keeps the key in
     * arrays, of which Java may leave copies behind.
     */
    private void block(int counter, int low, int high, byte[] input, byte[] output, int at) {
        int a0 = 0x61707865;
        int a1 = 0x3320646e;
        int a2 = 0x79622d32;
        int a3 = 0x6b206574;
        int b0 = key.getInt(0);
        int b1 = key.getInt(4);
        int b2 = key.getInt(8);
        int b3 = key.getInt(12);
        int c0 = key.getInt(16);
        int c1 = key.getInt(20);
        int c2 = key.getInt(24);
        int c3 = key.getInt(28);
        int d0 = counter;
        int d1 = low;
        int d2 = high;
        int d3 = 0;
        for (int round = 0; round < 10; round++) {
            a0 += b0; d0 = Integer.rotateLeft(d0 ^ a0, 16);
            c0 += d0; b0 = Integer.rotateLeft(b0 ^ c0, 12);
            a0 += b0; d0 = Integer.rotateLeft(d0 ^ a0, 8);
            c0 += d0; b0 = Integer.rotateLeft(b0 ^ c0, 7);

            a1 += b1; d1 = Integer.rotateLeft(d1 ^ a1, 16);
            c1 += d1; b1 = Integer.rotateLeft(b1 ^ c1, 12);
            a1 += b1; d1 = Integer.rotateLeft(d1 ^ a1, 8);
            c1 += d1; b1 = Integer.rotateLeft(b1 ^ c1, 7);

            a2 += b2; d2 = Integer.rotateLeft(d2 ^ a2, 16);
            c2 += d2; b2 = Integer.rotateLeft(b2 ^ c2, 12);
            a2 += b2; d2 = Integer.rotateLeft(d2 ^ a2, 8);
            c2 += d2; b2 = Integer.rotateLeft(b2 ^ c2, 7);

            a3 += b3; d3 = Integer.rotateLeft(d3 ^ a3, 16);
            c3 += d3; b3 = Integer.rotateLeft(b3 ^ c3, 12);
            a3 += b3; d3 = Integer.rotateLeft(d3 ^ a3, 8);
            c3 += d3; b3 = Integer.rotateLeft(b3 ^ c3, 7);

            a0 += b1; d3 = Integer.rotateLeft(d3 ^ a0, 16);
            c2 += d3; b1 = Integer.rotateLeft(b1 ^ c2, 12);
            a0 += b1; d3 = Integer.rotateLeft(d3 ^ a0, 8);
            c2 += d3; b1 = Integer.rotateLeft(b1 ^ c2, 7);

            a1 += b2; d0 = Integer.rotateLeft(d0 ^ a1, 16);
            c3 += d0; b2 = Integer.rotateLeft(b2 ^ c3, 12);
            a1 += b2; d0 = Integer.rotateLeft(d0 ^ a1, 8);
            c3 += d0; b2 = Integer.rotateLeft(b2 ^ c3, 7);

            a2 += b3; d1 = Integer.rotateLeft(d1 ^ a2, 16);
            c0 += d1; b3 = Integer.rotateLeft(b3 ^ c0, 12);
            a2 += b3; d1 = Integer.rotateLeft(d1 ^ a2, 8);
            c0 += d1; b3 = Integer.rotateLeft(b3 ^ c0, 7);

            a3 += b0; d2 = Integer.rotateLeft(d2 ^ a3, 16);
            c1 += d2; b0 = Integer.rotateLeft(b0 ^ c1, 12);
            a3 += b0; d2 = Integer.rotateLeft(d2 ^ a3, 8);
            c1 += d2; b0 = Integer.rotateLeft(b0 ^ c1, 7);
        }
        mix(a0 + 0x61707865, input, output, at);
        mix(a1 + 0x3320646e, input, output, at + 4);
        mix(a2 + 0x79622d32, input, output, at + 8);
        mix(a3 + 0x6b206574, input, output, at + 12);
        mix(b0 + key.getInt(0), input, output, at + 16);
        mix(b1 + key.getInt(4), input, output, at + 20);
        mix(b2 + key.getInt(8), input, output, at + 24);
        mix(b3 + key.getInt(12), input, output, at + 28);
        mix(c0 + key.getInt(16), input, output, at + 32);
        mix(c1 + key.getInt(20), input, output, at + 36);
        mix(c2 + key.getInt(24), input, output, at + 40);
        mix(c3 + key.getInt(28), input, output, at + 44);
        mix(d0 + counter, input, output, at + 48);
        mix(d1 + low, input, output, at + 52);
        mix(d2 + high, input, output, at + 56);
        mix(d3, input, output, at + 60);
    }

    private static void mix(int word, byte[] input, byte[] output, int at) {
        for (int i = at; i < Math.min(at + 4, input.length); i++) {
            output[i] = (byte) (input[i] ^ word >>> 8 * (i - at));
        }
    }
}
