package de.schliweb.keepakey.kdbx;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/** Argon2d and Argon2id (RFC 9106), which KDBX 4 derives its key with; Android has neither. */
final class Argon2 {
    private static final int WORDS = 128; // one block: 1 KiB
    private static final int SLICES = 4;

    private final boolean id;
    private final int version;
    private final int passes;
    private final int lanes;
    private final int laneLength;
    private final int segmentLength;
    private final long[] memory;

    private Argon2(boolean id, int version, int passes, int lanes, int memoryKib) {
        this.id = id;
        this.version = version;
        this.passes = passes;
        this.lanes = lanes;
        segmentLength = Math.max(memoryKib, 8 * lanes) / (SLICES * lanes);
        laneLength = segmentLength * SLICES;
        memory = new long[Math.multiplyExact(Math.multiplyExact(laneLength, lanes), WORDS)];
    }

    static byte[] hash(
            boolean id,
            int version,
            byte[] password,
            byte[] salt,
            byte[] secret,
            byte[] associated,
            int passes,
            int lanes,
            int memoryKib,
            int length) {
        Argon2 argon2 = new Argon2(id, version, passes, lanes, memoryKib);
        byte[] h0 =
                Blake2b.hash(
                        64,
                        Bytes.le32(lanes),
                        Bytes.le32(length),
                        Bytes.le32(memoryKib),
                        Bytes.le32(passes),
                        Bytes.le32(version),
                        Bytes.le32(id ? 2 : 0),
                        Bytes.le32(password.length),
                        password,
                        Bytes.le32(salt.length),
                        salt,
                        Bytes.le32(secret.length),
                        secret,
                        Bytes.le32(associated.length),
                        associated);
        try {
            argon2.fill(h0);
            return argon2.finish(length);
        } finally {
            Arrays.fill(argon2.memory, 0);
            Bytes.wipe(h0);
        }
    }

    private void fill(byte[] h0) {
        for (int lane = 0; lane < lanes; lane++) {
            for (int i = 0; i < 2; i++) {
                byte[] block = longHash(WORDS * 8, h0, Bytes.le32(i), Bytes.le32(lane));
                ByteBuffer.wrap(block)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .asLongBuffer()
                        .get(memory, (lane * laneLength + i) * WORDS, WORDS);
            }
        }
        // Never more threads than processors, however many lanes a file asks for.
        int threads = Math.min(lanes, Runtime.getRuntime().availableProcessors());
        ExecutorService helpers = threads == 1 ? null : Executors.newFixedThreadPool(threads);
        try {
            for (int pass = 0; pass < passes; pass++) {
                for (int slice = 0; slice < SLICES; slice++) {
                    if (Thread.currentThread().isInterrupted()) {
                        throw new CancellationException();
                    }
                    fillSlice(pass, slice, helpers);
                }
            }
        } finally {
            end(helpers);
        }
    }

    /** Waits for them: the memory is overwritten next. */
    private static void end(ExecutorService helpers) {
        if (helpers == null) {
            return;
        }
        helpers.shutdownNow();
        boolean interrupted = false;
        while (true) {
            try {
                if (helpers.awaitTermination(1, TimeUnit.MINUTES)) {
                    break;
                }
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    /** The lanes of one slice do not depend on each other, so they are filled side by side. */
    private void fillSlice(int pass, int slice, ExecutorService helpers) {
        if (helpers == null) {
            for (int lane = 0; lane < lanes; lane++) {
                fillSegment(pass, lane, slice);
            }
            return;
        }
        List<Callable<Object>> segments = new ArrayList<>();
        for (int i = 0; i < lanes; i++) {
            int lane = i;
            segments.add(
                    () -> {
                        fillSegment(pass, lane, slice);
                        return null;
                    });
        }
        try {
            for (Future<Object> segment : helpers.invokeAll(segments)) {
                segment.get();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new CancellationException();
        } catch (ExecutionException e) {
            throw new IllegalStateException(e.getCause());
        }
    }

    private void fillSegment(int pass, int lane, int slice) {
        boolean independent = id && pass == 0 && slice < SLICES / 2;
        long[] r = new long[WORDS];
        long[] z = new long[WORDS];
        long[] zero = independent ? new long[WORDS] : null;
        long[] input = independent ? new long[WORDS] : null;
        long[] addresses = independent ? new long[WORDS] : null;
        if (independent) {
            input[0] = pass;
            input[1] = lane;
            input[2] = slice;
            input[3] = (long) laneLength * lanes;
            input[4] = passes;
            input[5] = 2;
        }
        int start = pass == 0 && slice == 0 ? 2 : 0;
        for (int i = start; i < segmentLength; i++) {
            int column = slice * segmentLength + i;
            int previous = lane * laneLength + (column == 0 ? laneLength - 1 : column - 1);
            long random;
            if (independent) {
                if (i == start || i % WORDS == 0) {
                    input[6]++;
                    Arrays.fill(addresses, 0);
                    compress(zero, 0, input, 0, addresses, 0, false, r, z);
                    long[] first = addresses.clone();
                    compress(zero, 0, first, 0, addresses, 0, false, r, z);
                }
                random = addresses[i % WORDS];
            } else {
                random = memory[previous * WORDS];
            }
            int refLane =
                    pass == 0 && slice == 0 ? lane : (int) ((random >>> 32) % lanes);
            int reference = refLane * laneLength + refColumn(pass, slice, i, refLane == lane, random);
            compress(
                    memory,
                    previous * WORDS,
                    memory,
                    reference * WORDS,
                    memory,
                    (lane * laneLength + column) * WORDS,
                    pass > 0 && version != 0x10,
                    r,
                    z);
        }
    }

    private int refColumn(int pass, int slice, int index, boolean sameLane, long random) {
        int area = pass == 0 ? slice * segmentLength : laneLength - segmentLength;
        if (sameLane) {
            area += index - 1;
        } else if (index == 0) {
            area--;
        }
        long x = random & 0xffffffffL;
        long y = (x * x) >>> 32;
        long relative = area - 1 - ((area * y) >>> 32);
        int start = pass == 0 || slice == SLICES - 1 ? 0 : (slice + 1) * segmentLength;
        return (int) ((start + relative) % laneLength);
    }

    private static void compress(
            long[] x, int xAt, long[] y, int yAt, long[] out, int outAt, boolean xor, long[] r, long[] z) {
        for (int i = 0; i < WORDS; i++) {
            r[i] = x[xAt + i] ^ y[yAt + i];
        }
        System.arraycopy(r, 0, z, 0, WORDS);
        for (int i = 0; i < WORDS; i += 16) {
            permute(
                    z, i, i + 1, i + 2, i + 3, i + 4, i + 5, i + 6, i + 7, i + 8, i + 9, i + 10, i + 11,
                    i + 12, i + 13, i + 14, i + 15);
        }
        for (int i = 0; i < 16; i += 2) {
            permute(
                    z, i, i + 1, i + 16, i + 17, i + 32, i + 33, i + 48, i + 49, i + 64, i + 65, i + 80,
                    i + 81, i + 96, i + 97, i + 112, i + 113);
        }
        if (xor) {
            for (int i = 0; i < WORDS; i++) {
                out[outAt + i] ^= r[i] ^ z[i];
            }
        } else {
            for (int i = 0; i < WORDS; i++) {
                out[outAt + i] = r[i] ^ z[i];
            }
        }
    }

    private static void permute(
            long[] v, int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int k,
            int l, int m, int n, int o, int p) {
        mix(v, a, e, i, m);
        mix(v, b, f, j, n);
        mix(v, c, g, k, o);
        mix(v, d, h, l, p);
        mix(v, a, f, k, p);
        mix(v, b, g, l, m);
        mix(v, c, h, i, n);
        mix(v, d, e, j, o);
    }

    private static void mix(long[] v, int ai, int bi, int ci, int di) {
        long a = v[ai];
        long b = v[bi];
        long c = v[ci];
        long d = v[di];
        a += b + 2 * (a & 0xffffffffL) * (b & 0xffffffffL);
        d = Long.rotateRight(d ^ a, 32);
        c += d + 2 * (c & 0xffffffffL) * (d & 0xffffffffL);
        b = Long.rotateRight(b ^ c, 24);
        a += b + 2 * (a & 0xffffffffL) * (b & 0xffffffffL);
        d = Long.rotateRight(d ^ a, 16);
        c += d + 2 * (c & 0xffffffffL) * (d & 0xffffffffL);
        b = Long.rotateRight(b ^ c, 63);
        v[ai] = a;
        v[bi] = b;
        v[ci] = c;
        v[di] = d;
    }

    private byte[] finish(int length) {
        ByteBuffer last = ByteBuffer.allocate(WORDS * 8).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < WORDS; i++) {
            long word = 0;
            for (int lane = 0; lane < lanes; lane++) {
                word ^= memory[((lane + 1) * laneLength - 1) * WORDS + i];
            }
            last.putLong(word);
        }
        try {
            return longHash(length, last.array());
        } finally {
            Arrays.fill(last.array(), (byte) 0); // the key is made of nothing else
        }
    }

    /** The variable-length hash H' of the RFC. */
    private static byte[] longHash(int length, byte[]... parts) {
        byte[][] all = new byte[parts.length + 1][];
        all[0] = Bytes.le32(length);
        System.arraycopy(parts, 0, all, 1, parts.length);
        if (length <= 64) {
            return Blake2b.hash(length, all);
        }
        byte[] result = new byte[length];
        byte[] v = Blake2b.hash(64, all);
        int at = 0;
        while (length - at > 64) {
            System.arraycopy(v, 0, result, at, 32);
            at += 32;
            v = Blake2b.hash(Math.min(64, length - at), v);
        }
        System.arraycopy(v, 0, result, at, length - at);
        return result;
    }
}
