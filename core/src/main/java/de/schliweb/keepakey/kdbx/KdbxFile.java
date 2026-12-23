package de.schliweb.keepakey.kdbx;

import de.schliweb.keepakey.kdbx.KdbxException.Reason;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Reads and writes the formats KDBX 3.1, 4.0 and 4.1. A file stays in the format it has.
 * Interrupting the thread ends the work with a {@link CancellationException}.
 */
final class KdbxFile {
    static final byte[] SIGNATURE =
            Bytes.join(Bytes.le32(0x9AA2D903), Bytes.le32(0xB54BFB67));

    private static final String AES = "31c1f2e6bf714350be5805216afc5aff";
    private static final String CHACHA20 = "d6038a2b8b6f4cb5a524339a31dbb59a";
    private static final Set<String> KDF_AES =
            Set.of("c9d9f39a628a4460bf740d08c18a4fea", "7c02bb8279a74ac0927d114a00648238");
    private static final String KDF_ARGON2D = "ef636ddf8c29444b91f7a9a403e30a0c";
    private static final String KDF_ARGON2ID = "9e298b1956db4773b23dfc3ec6f0a1e6";
    private static final byte[] SALSA_NONCE = {
        (byte) 0xE8, 0x30, 0x09, 0x4B, (byte) 0x97, 0x20, 0x5D, 0x2A
    };

    /** Beyond any sensible setting, where a file would only keep the computer busy for ages. */
    private static final long MAX_ROUNDS = 1_000_000_000;

    private static final long MAX_ARGON2_KIB = 16L << 20; // memory times passes
    private static final int MAX_LANES = 64;

    private static final int BLOCK = 1 << 20;

    /** A small file could otherwise grow until the memory is full. */
    private static final int MAX_UNPACKED = 512 << 20;

    // Numbers of the fields in the header.
    private static final int CIPHER = 2;
    private static final int COMPRESSION = 3;
    private static final int SEED = 4;
    private static final int TRANSFORM_SEED = 5;
    private static final int ROUNDS = 6;
    private static final int IV = 7;
    private static final int STREAM_KEY = 8;
    private static final int START_BYTES = 9;
    private static final int STREAM_CIPHER = 10;
    private static final int KDF = 11;

    // And in the second header inside KDBX 4.
    private static final int INNER_CIPHER = 1;
    private static final int INNER_KEY = 2;
    private static final int INNER_ATTACHMENT = 3;

    /**
     * @param secret what an attachment holds, instead of {@code value}; otherwise null
     */
    private record Field(int id, byte[] value, Secret secret) {
        Field(int id, byte[] value) {
            this(id, value, null);
        }

        byte[] content() {
            return secret == null ? value : secret.bytes();
        }
    }

    private static final class Fields {
        final List<Field> list = new ArrayList<>();
        byte[] end = {};

        Fields copy() {
            Fields copy = new Fields();
            copy.list.addAll(list);
            copy.end = end;
            return copy;
        }

        byte[] get(int id) {
            for (Field field : list) {
                if (field.id == id) {
                    return field.value;
                }
            }
            return null;
        }

        byte[] need(int id) {
            byte[] value = get(id);
            if (value == null) {
                throw new IllegalArgumentException("header field " + id);
            }
            return value;
        }

        void replace(int id, byte[] value) {
            list.replaceAll(field -> field.id == id ? new Field(id, value) : field);
        }

        static Fields read(ByteBuffer in, boolean wide) {
            Fields fields = new Fields();
            while (true) {
                int id = in.get() & 0xff;
                byte[] value = take(in, wide ? in.getInt() : in.getShort() & 0xffff);
                if (id == 0) {
                    fields.end = value;
                    return fields;
                }
                fields.list.add(new Field(id, value));
            }
        }

        byte[] write(boolean wide) {
            Bytes.Output out = new Bytes.Output();
            for (Field field : list) {
                write(out, field, wide);
            }
            write(out, new Field(0, end), wide);
            return out.toByteArray();
        }

        private static void write(Bytes.Output out, Field field, boolean wide) {
            out.write(field.id);
            byte[] content = field.content();
            out.write(Bytes.le32(content.length), 0, wide ? 4 : 2);
            out.add(content);
        }
    }

    private int major;
    private byte[] version;
    private Fields header;

    /** KDBX 4: the second header inside, with the attachments. */
    private Fields inner = new Fields();

    Node root;

    private final Shield shield;

    private KdbxFile(Shield shield) {
        this.shield = shield;
    }

    /** A new one in the format KDBX 4.0: AES-256, packed, and the key derivation of this app. */
    static KdbxFile make(Node root, Shield shield) {
        KdbxFile file = new KdbxFile(shield);
        file.major = 4;
        file.version = new byte[] {0, 0, 4, 0};
        Variants none = new Variants();
        none.add(0x42, "$UUID", new byte[16]);
        Fields header = new Fields();
        header.list.add(new Field(CIPHER, Bytes.fromHex(AES)));
        header.list.add(new Field(COMPRESSION, Bytes.le32(1)));
        header.list.add(new Field(SEED, Bytes.random(32)));
        header.list.add(new Field(IV, Bytes.random(16)));
        header.list.add(new Field(KDF, modern(none).bytes()));
        header.end = new byte[] {'\r', '\n', '\r', '\n'}; // as KeePass does
        file.header = header;
        file.inner.list.add(new Field(INNER_CIPHER, Bytes.le32(3)));
        file.inner.list.add(new Field(INNER_KEY, Bytes.random(64)));
        file.root = root;
        return file;
    }

    KdbxFile copy() {
        KdbxFile copy = new KdbxFile(shield);
        copy.major = major;
        copy.version = version;
        copy.header = header.copy();
        copy.inner = inner.copy();
        copy.root = root.copy();
        return copy;
    }

    boolean isVersion4() {
        return major == 4;
    }

    private static ByteBuffer little(byte[] bytes) {
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static byte[] take(ByteBuffer buffer, int length) {
        if (length < 0 || length > buffer.remaining()) {
            throw new BufferUnderflowException();
        }
        byte[] bytes = new byte[length];
        buffer.get(bytes);
        return bytes;
    }

    private interface Work<T> {
        T run() throws KdbxException, IOException, GeneralSecurityException;
    }

    /** Whatever a broken file leads to becomes a reason the app can name. */
    private static <T> T named(Work<T> work) throws KdbxException {
        try {
            return work.run();
        } catch (BufferUnderflowException | IllegalArgumentException | IndexOutOfBoundsException e) {
            throw new KdbxException(Reason.DAMAGED, "unexpected end or content", e);
        } catch (IOException e) {
            throw new KdbxException(Reason.DAMAGED, "cannot be unpacked", e);
        } catch (GeneralSecurityException e) {
            throw new KdbxException(Reason.UNSUPPORTED, "cipher not available", e);
        } catch (OutOfMemoryError | ArithmeticException e) {
            throw new KdbxException(Reason.TOO_MUCH_MEMORY, "key derivation", e);
        } catch (StackOverflowError e) {
            throw new KdbxException(Reason.DAMAGED, "too deep", e);
        }
    }

    // ------------------------------------------------------------ reading

    /** @param shield for everything secret in it */
    static KdbxFile read(byte[] data, byte[] key, Shield shield) throws KdbxException {
        return named(
                () -> {
                    KdbxFile file = new KdbxFile(shield);
                    file.load(data, key);
                    return file;
                });
    }

    private void load(byte[] data, byte[] key)
            throws KdbxException, IOException, GeneralSecurityException {
        ByteBuffer file = little(data);
        if (data.length < 12 || !Arrays.equals(take(file, SIGNATURE.length), SIGNATURE)) {
            throw new KdbxException(Reason.NOT_KDBX, "signature");
        }
        version = take(file, 4);
        major = little(version).getShort(2) & 0xffff;
        if (major != 3 && major != 4) {
            throw new KdbxException(Reason.UNSUPPORTED, "KDBX version " + major);
        }
        header = Fields.read(file, major == 4);
        byte[] headerBytes = Arrays.copyOf(data, file.position());
        if (major == 4) {
            loadVersion4(file, headerBytes, key);
        } else {
            loadVersion3(file, headerBytes, key);
        }
    }

    private void loadVersion4(ByteBuffer file, byte[] headerBytes, byte[] key)
            throws KdbxException, IOException, GeneralSecurityException {
        byte[] hash = take(file, 32);
        byte[] mac = take(file, 32);
        if (!MessageDigest.isEqual(hash, Bytes.sha256(headerBytes))) {
            throw new KdbxException(Reason.DAMAGED, "header hash");
        }
        byte[] transformed = deriveKey(key, new Variants(header.need(KDF)));
        byte[] macKey = Bytes.sha512(header.need(SEED), transformed, new byte[] {1});
        byte[] plain = {};
        byte[] content = {};
        try {
            if (!MessageDigest.isEqual(mac, mac(macKey, -1L, headerBytes))) {
                throw new KdbxException(Reason.WRONG_PASSWORD, "header mac");
            }
            Bytes.Output encrypted = new Bytes.Output();
            for (long number = 0; ; number++) {
                byte[] blockMac = take(file, 32);
                byte[] block = take(file, file.getInt());
                if (!MessageDigest.isEqual(blockMac, blockMac(macKey, number, block))) {
                    throw new KdbxException(Reason.DAMAGED, "block mac");
                }
                if (block.length == 0) {
                    break;
                }
                encrypted.add(block);
            }
            // Nothing proves what comes after the end. Somebody could add to a file there to
            // make an old state of it look like one that was never seen.
            if (file.hasRemaining()) {
                throw new KdbxException(Reason.DAMAGED, "something after the end");
            }
            plain = decrypt(encrypted.toByteArray(), transformed);
            content = unpack(plain);
            ByteBuffer in = little(content);
            inner = Fields.read(in, true);
            byte[] streamKey = inner.need(INNER_KEY);
            root =
                    Node.parse(
                            content,
                            in.position(),
                            streamCipher(inner.need(INNER_CIPHER), streamKey),
                            shield);
            Arrays.fill(streamKey, (byte) 0); // every writing takes a new one
            inner.list.replaceAll(
                    field -> field.id == INNER_ATTACHMENT ? sealed(field.value) : field);
        } finally {
            Bytes.wipe(plain, content, transformed, macKey);
        }
    }

    private void loadVersion3(ByteBuffer file, byte[] headerBytes, byte[] key)
            throws KdbxException, IOException, GeneralSecurityException {
        byte[] transformed =
                aesKdf(key, header.need(TRANSFORM_SEED), little(header.need(ROUNDS)).getLong());
        byte[] start = header.need(START_BYTES);
        byte[] encrypted = take(file, file.remaining());
        if (start.length == 0 || encrypted.length < start.length + 16) {
            throw new KdbxException(Reason.DAMAGED, "too short");
        }
        // First only the beginning: it says whether the key fits, also if the end is missing.
        byte[] beginning = Arrays.copyOf(encrypted, (start.length + 15) / 16 * 16);
        byte[] first = crypt(Cipher.DECRYPT_MODE, beginning, transformed, false);
        if (!MessageDigest.isEqual(Arrays.copyOf(first, start.length), start)) {
            Bytes.wipe(transformed);
            throw new KdbxException(Reason.WRONG_PASSWORD_OR_DAMAGED, "start bytes");
        }
        byte[] plain = {};
        byte[] content = {};
        try {
            plain = decrypt(encrypted, transformed);
            ByteBuffer blocks = little(plain);
            blocks.position(start.length);
            Bytes.Output joined = new Bytes.Output();
            for (int number = 0; ; number++) {
                if (blocks.getInt() != number) {
                    throw new KdbxException(Reason.DAMAGED, "block number");
                }
                byte[] hash = take(blocks, 32);
                byte[] block = take(blocks, blocks.getInt());
                if (block.length == 0) {
                    // As KeePass does: the last one has no content, so its hash is all zeros.
                    if (!MessageDigest.isEqual(hash, new byte[32])) {
                        throw new KdbxException(Reason.DAMAGED, "block hash");
                    }
                    // Repeating the end of the file would otherwise give the same content in a
                    // file that looks like another.
                    if (blocks.hasRemaining()) {
                        throw new KdbxException(Reason.DAMAGED, "something after the end");
                    }
                    break;
                }
                if (!MessageDigest.isEqual(hash, Bytes.sha256(block))) {
                    throw new KdbxException(Reason.DAMAGED, "block hash");
                }
                joined.add(block);
            }
            content = unpack(joined.toByteArray());
            root =
                    Node.parse(
                            content,
                            0,
                            streamCipher(header.need(STREAM_CIPHER), header.need(STREAM_KEY)),
                            shield);
        } finally {
            Bytes.wipe(plain, content, transformed);
        }
        // The only thing that shows a changed header in this format, e.g. another key for the
        // passwords, which would then be wrong ones.
        Node meta = root.child("Meta");
        String hash = meta == null ? "" : meta.text("HeaderHash").trim();
        if (!hash.isEmpty()
                && !hash.equals(Base64.getEncoder().encodeToString(Bytes.sha256(headerBytes)))) {
            throw new KdbxException(Reason.DAMAGED, "header hash");
        }
    }

    /** Only KDBX 3.1, and only if the program that wrote it left the hash of the header out. */
    boolean isUnproven() {
        Node meta = root.child("Meta");
        return major == 3 && (meta == null || meta.text("HeaderHash").isBlank());
    }

    private Field sealed(byte[] attachment) {
        return new Field(INNER_ATTACHMENT, new byte[0], Secret.seal(shield, attachment));
    }

    private byte[] decrypt(byte[] data, byte[] transformed)
            throws KdbxException, GeneralSecurityException {
        try {
            return crypt(Cipher.DECRYPT_MODE, data, transformed, true);
        } catch (GeneralSecurityException e) {
            throw new KdbxException(Reason.DAMAGED, "padding", e);
        }
    }

    // ------------------------------------------------------------ modernising

    /** RFC 9106 recommends for devices with little memory, as a phone opens the file as well: */
    private static final long ENOUGH_MEMORY = 64L << 20;

    private static final long ENOUGH_PASSES = 3;

    /**
     * About as many rounds of AES take as long as one pass of Argon2 over 64 MiB: measured, 100
     * million rounds took 1.7 s and a pass between 11 and 30 ms.
     */
    private static final long AES_ROUNDS_A_PASS = 1_000_000;

    /**
     * Brings the file to KDBX 4 if it is older, and its key derivation to Argon2id with at least 64
     * MiB and the work of 3 passes over them. The memory never becomes less, and neither does the
     * work, which is memory times passes: with more memory that may be fewer passes. Rounds of AES
     * become as many passes as take about as long. Nothing else changes.
     */
    void modernise() throws KdbxException {
        named(
                () -> {
                    if (major == 3) {
                        convertFromVersion3();
                    }
                    header.replace(KDF, modern(new Variants(header.need(KDF))).bytes());
                    return null;
                });
    }

    static Variants modern(Variants old) {
        boolean isStrong = isStrong(old);
        if (isStrong && id(old.need("$UUID")).equals(KDF_ARGON2ID)) {
            return old;
        }
        long memory = isArgon2(old) ? little(old.need("M")).getLong() : 0;
        long passes = isArgon2(old) ? little(old.need("I")).getLong() : 0;
        if (!isStrong) {
            // As much work as before, or more: with more memory that takes fewer passes.
            long work = memory * passes;
            memory = Math.max(memory, ENOUGH_MEMORY);
            passes = Math.max((work + memory - 1) / memory, ENOUGH_PASSES);
        }
        if (KDF_AES.contains(id(old.need("$UUID"))) && old.get("R") != null) {
            // Somebody who chose very many rounds of AES must not wait less than before, and so
            // neither must who guesses. More than the limit for reading is not possible.
            long rounds = Math.min(Math.max(little(old.need("R")).getLong(), 0), MAX_ROUNDS);
            long most = MAX_ARGON2_KIB / (memory >> 10);
            passes = Math.max(passes, Math.min((rounds + AES_ROUNDS_A_PASS - 1) / AES_ROUNDS_A_PASS, most));
        }
        Variants kdf = new Variants();
        kdf.add(0x42, "$UUID", Bytes.fromHex(KDF_ARGON2ID));
        kdf.add(0x42, "S", Bytes.random(32));
        kdf.add(0x04, "P", Bytes.le32(4));
        kdf.add(0x05, "M", Bytes.le64(memory));
        kdf.add(0x05, "I", Bytes.le64(passes));
        kdf.add(0x04, "V", Bytes.le32(0x13));
        return kdf;
    }

    /**
     * Whether a stolen copy is easier to guess at than one this app has written: AES alone is fast
     * on graphics cards, however many rounds it has, and so is Argon2 with little memory.
     */
    boolean isWeak() throws KdbxException {
        return named(() -> major == 3 || !isStrong(new Variants(header.need(KDF))));
    }

    /** Whether there is a place for the group an entry was in before: since KDBX 4.1. */
    boolean knowsPreviousGroup() {
        return major == 4 && (version[0] != 0 || version[1] != 0);
    }

    /** Every date, in the order of the document; null for a strange one. */
    List<Instant> dates() {
        List<Instant> dates = new ArrayList<>();
        collectDates(root, dates);
        return dates;
    }

    private static void collectDates(Node node, List<Instant> dates) {
        if (DATES.contains(node.name) && node.children.isEmpty()) {
            dates.add(Times.parse(node.text));
        }
        node.children.forEach(child -> collectDates(child, dates));
    }

    private static boolean isArgon2(Variants kdf) {
        String id = id(kdf.need("$UUID"));
        return id.equals(KDF_ARGON2D) || id.equals(KDF_ARGON2ID);
    }

    /** Much memory in few passes is as good as less in more. The file has been opened with it. */
    static boolean isStrong(Variants kdf) {
        if (!isArgon2(kdf)) {
            return false;
        }
        long memory = little(kdf.need("M")).getLong();
        long passes = little(kdf.need("I")).getLong();
        return memory >= ENOUGH_MEMORY && memory / 1024 * passes >= (ENOUGH_MEMORY >> 10) * ENOUGH_PASSES;
    }

    private static final Set<String> DATES =
            Set.of(
                    "CreationTime",
                    "LastModificationTime",
                    "LastAccessTime",
                    "ExpiryTime",
                    "LocationChanged",
                    "DeletionTime",
                    "DatabaseNameChanged",
                    "DatabaseDescriptionChanged",
                    "DefaultUserNameChanged",
                    "MasterKeyChanged",
                    "RecycleBinChanged",
                    "EntryTemplatesGroupChanged",
                    "SettingsChanged");

    /**
     * What differs in KDBX 4: some settings move from the header to one inside, which also takes
     * the attachments out of the XML, and dates are numbers.
     */
    private void convertFromVersion3() throws IOException, KdbxException {
        Fields inside = new Fields();
        inside.list.add(new Field(INNER_CIPHER, Bytes.le32(3)));
        inside.list.add(new Field(INNER_KEY, Bytes.random(64)));
        Map<String, Integer> places = new HashMap<>();
        Node meta = root.child("Meta");
        if (meta != null) {
            Node pool = meta.child("Binaries");
            for (Node node : pool == null ? List.<Node>of() : pool.children) {
                places.put(node.attributes.getOrDefault("ID", ""), addAttachment(inside, node));
            }
            meta.children.removeIf(
                    node -> node.name.equals("Binaries") || node.name.equals("HeaderHash"));
        }
        convert(root, inside, places, Times.seconds(Instant.now()));
        Set<Integer> gone = Set.of(TRANSFORM_SEED, ROUNDS, STREAM_KEY, START_BYTES, STREAM_CIPHER);
        byte[] rounds = header.need(ROUNDS);
        header.list.removeIf(field -> gone.contains(field.id));
        header.list.add(new Field(KDF, weakest(rounds)));
        inner = inside;
        version = new byte[] {0, 0, 4, 0};
        major = 4;
    }

    /**
     * Only so that there is one to be replaced by a strong one, which goes by the rounds. Nothing
     * can be read with it: it has no seed.
     */
    private static byte[] weakest(byte[] rounds) {
        Variants kdf = new Variants();
        kdf.add(0x42, "$UUID", Bytes.fromHex("c9d9f39a628a4460bf740d08c18a4fea"));
        kdf.add(0x05, "R", rounds.length == 8 ? rounds : new byte[8]);
        return kdf.bytes();
    }

    private int addAttachment(Fields inside, Node node) throws IOException, KdbxException {
        byte[] flag = {(byte) (node.isProtected() ? 1 : 0)};
        inside.list.add(sealed(Bytes.join(flag, attachment(node))));
        return inside.list.size() - 3;
    }

    private static byte[] attachment(Node node) throws IOException, KdbxException {
        if (node.secret != null && node.isProtected()) {
            return node.secret.bytes();
        }
        byte[] data = Base64.getMimeDecoder().decode(node.content());
        boolean packed = "true".equalsIgnoreCase(node.attributes.get("Compressed"));
        return packed && data.length > 0 ? gunzip(data) : data;
    }

    private void convert(Node node, Fields inside, Map<String, Integer> places, String now)
            throws IOException, KdbxException {
        if (node.name.equals("Binary") && node.child("Value") != null) {
            Node value = node.child("Value");
            String ref = value.attributes.get("Ref");
            Integer place = ref == null ? Integer.valueOf(addAttachment(inside, value)) : places.get(ref);
            if (place == null) {
                throw new IllegalArgumentException("attachment");
            }
            Node link = new Node("Value");
            link.attributes.put("Ref", place.toString());
            node.children.set(node.children.indexOf(value), link);
            return;
        }
        if (DATES.contains(node.name) && node.children.isEmpty()) {
            Instant date = Times.parse(node.text);
            node.text = date == null ? now : Times.seconds(date);
        }
        for (Node child : node.children) {
            convert(child, inside, places, now);
        }
    }

    /**
     * What one {@code Binary} of an entry holds, to be overwritten after use; empty if the file
     * does not have what it names.
     */
    byte[] attached(Node binary) throws KdbxException {
        return named(
                () -> {
                    Node value = binary.child("Value");
                    if (value == null) {
                        return new byte[0];
                    }
                    String ref = value.attributes.get("Ref");
                    if (ref == null) {
                        return attachment(value);
                    }
                    Node meta = root.child("Meta");
                    Node old = meta == null ? null : meta.child("Binaries");
                    for (Node node : old == null ? List.<Node>of() : old.children) {
                        if (ref.equals(node.attributes.get("ID"))) {
                            return attachment(node);
                        }
                    }
                    int number = 0;
                    for (Field field : inner.list) {
                        if (field.id == INNER_ATTACHMENT && ref.equals("" + number++)) {
                            byte[] content = field.content();
                            try {
                                return Arrays.copyOfRange(content, 1, content.length);
                            } finally {
                                Arrays.fill(content, (byte) 0);
                            }
                        }
                    }
                    return new byte[0];
                });
    }

    /** The attachments of every entry and old state, in the order of the document. */
    List<String> attachments() throws KdbxException {
        return named(
                () -> {
                    Map<String, byte[]> pool = new HashMap<>();
                    int number = 0;
                    for (Field field : inner.list) {
                        if (field.id == INNER_ATTACHMENT) {
                            byte[] value = field.content();
                            pool.put("" + number++, Arrays.copyOfRange(value, 1, value.length));
                        }
                    }
                    Node meta = root.child("Meta");
                    Node old = meta == null ? null : meta.child("Binaries");
                    for (Node node : old == null ? List.<Node>of() : old.children) {
                        pool.put(node.attributes.getOrDefault("ID", ""), attachment(node));
                    }
                    List<String> found = new ArrayList<>();
                    collect(root, pool, found);
                    return found;
                });
    }

    private static void collect(Node node, Map<String, byte[]> pool, List<String> found)
            throws IOException, KdbxException {
        Node value = node.name.equals("Binary") ? node.child("Value") : null;
        if (value != null) {
            String ref = value.attributes.get("Ref");
            byte[] data = ref == null ? attachment(value) : pool.getOrDefault(ref, new byte[0]);
            found.add(node.text("Key") + " " + Bytes.hex(Bytes.sha256(data)));
        }
        for (Node child : node.children) {
            collect(child, pool, found);
        }
    }

    // ------------------------------------------------------------ writing

    /** The whole file anew: every key, seed and initialisation vector is a fresh one. */
    byte[] encoded(byte[] key) throws KdbxException {
        return named(() -> major == 4 ? encodedVersion4(key) : encodedVersion3(key));
    }

    private KdbxFile withFreshKeys() {
        KdbxFile fresh = copy();
        boolean chacha = id(header.need(CIPHER)).equals(CHACHA20);
        fresh.header.replace(SEED, Bytes.random(32));
        fresh.header.replace(IV, Bytes.random(chacha ? 12 : 16));
        return fresh;
    }

    private byte[] encodedVersion4(byte[] key)
            throws KdbxException, IOException, GeneralSecurityException {
        KdbxFile fresh = withFreshKeys();
        Variants kdf = new Variants(header.need(KDF));
        kdf.replace("S", Bytes.random(32));
        fresh.header.replace(KDF, kdf.bytes());
        fresh.inner.replace(INNER_KEY, Bytes.random(64));
        byte[] transformed = deriveKey(key, kdf);
        byte[] headerBytes = Bytes.join(SIGNATURE, version, fresh.header.write(true));

        StreamCipher stream =
                streamCipher(fresh.inner.need(INNER_CIPHER), fresh.inner.need(INNER_KEY));
        byte[] inside = fresh.inner.write(true);
        byte[] xml = root.xml(stream);
        byte[] plain = Bytes.join(inside, xml);
        Bytes.wipe(inside, xml);
        byte[] packed = pack(plain);
        byte[] encrypted = fresh.crypt(Cipher.ENCRYPT_MODE, packed, transformed, true);
        Bytes.wipe(plain, packed, fresh.inner.need(INNER_KEY));

        byte[] macKey = Bytes.sha512(fresh.header.need(SEED), transformed, new byte[] {1});
        Bytes.Output out = new Bytes.Output();
        out.add(headerBytes);
        out.add(Bytes.sha256(headerBytes));
        out.add(mac(macKey, -1L, headerBytes));
        long number = 0;
        for (int at = 0; ; at += BLOCK) {
            byte[] block = piece(encrypted, at);
            out.add(blockMac(macKey, number++, block));
            out.add(Bytes.le32(block.length));
            out.add(block);
            if (block.length == 0) {
                Bytes.wipe(transformed, macKey);
                return out.toByteArray();
            }
        }
    }

    private byte[] encodedVersion3(byte[] key)
            throws KdbxException, IOException, GeneralSecurityException {
        KdbxFile fresh = withFreshKeys();
        fresh.header.replace(TRANSFORM_SEED, Bytes.random(32));
        fresh.header.replace(START_BYTES, Bytes.random(32));
        fresh.header.replace(STREAM_KEY, Bytes.random(32));
        byte[] headerBytes = Bytes.join(SIGNATURE, version, fresh.header.write(false));
        // Compared with the header when reading; also if it was missing until now.
        Node meta = fresh.root.child("Meta");
        if (meta != null) {
            meta.set("HeaderHash", Base64.getEncoder().encodeToString(Bytes.sha256(headerBytes)));
        }
        byte[] transformed =
                aesKdf(
                        key,
                        fresh.header.need(TRANSFORM_SEED),
                        little(header.need(ROUNDS)).getLong());
        byte[] content =
                pack(
                        fresh.root.xml(
                                streamCipher(
                                        header.need(STREAM_CIPHER), fresh.header.need(STREAM_KEY))));
        Bytes.Output plain = new Bytes.Output();
        plain.add(fresh.header.need(START_BYTES));
        int number = 0;
        for (int at = 0; ; at += BLOCK) {
            byte[] block = piece(content, at);
            plain.add(Bytes.le32(number++));
            plain.add(block.length == 0 ? new byte[32] : Bytes.sha256(block));
            plain.add(Bytes.le32(block.length));
            plain.add(block);
            if (block.length == 0) {
                break;
            }
        }
        byte[] encrypted =
                fresh.crypt(Cipher.ENCRYPT_MODE, plain.toByteArray(), transformed, true);
        Bytes.wipe(content, transformed);
        return Bytes.join(headerBytes, encrypted);
    }

    private static byte[] piece(byte[] bytes, int at) {
        return at >= bytes.length
                ? new byte[0]
                : Arrays.copyOfRange(bytes, at, Math.min(at + BLOCK, bytes.length));
    }

    /** Whether both files hold the same, apart from what is new in every writing. */
    boolean holdsTheSame(KdbxFile other) {
        if (!Arrays.equals(version, other.version) || !stable(this).same(stable(other))) {
            return false;
        }
        List<Field> mine = new ArrayList<>(inner.list);
        List<Field> theirs = new ArrayList<>(other.inner.list);
        mine.removeIf(field -> field.id == INNER_KEY);
        theirs.removeIf(field -> field.id == INNER_KEY);
        if (mine.size() != theirs.size()) {
            return false;
        }
        for (int i = 0; i < mine.size(); i++) {
            if (mine.get(i).id != theirs.get(i).id
                    || !Arrays.equals(mine.get(i).value, theirs.get(i).value)
                    || !Objects.equals(mine.get(i).secret, theirs.get(i).secret)) {
                return false;
            }
        }
        return true;
    }

    private static Node stable(KdbxFile file) {
        Node root = file.root.copy();
        Node meta = root.child("Meta");
        if (meta != null) {
            meta.children.removeIf(node -> node.name.equals("HeaderHash"));
        }
        return root;
    }

    // ------------------------------------------------------------ keys and ciphers

    private static byte[] blockKey(byte[] macKey, long number) {
        return Bytes.sha512(Bytes.le64(number), macKey);
    }

    private static byte[] blockMac(byte[] macKey, long number, byte[] block) {
        return mac(macKey, number, Bytes.le64(number), Bytes.le32(block.length), block);
    }

    private static byte[] mac(byte[] macKey, long number, byte[]... parts) {
        byte[] key = blockKey(macKey, number);
        try {
            return Bytes.hmacSha256(key, parts);
        } finally {
            Bytes.wipe(key);
        }
    }

    /** The id of a method. It stands before anything is proven, so it may be anything. */
    private static String id(byte[] bytes) {
        if (bytes.length != 16) {
            throw new IllegalArgumentException("id");
        }
        return Bytes.hex(bytes);
    }

    private byte[] crypt(int mode, byte[] data, byte[] transformed, boolean padding)
            throws KdbxException, GeneralSecurityException {
        byte[] key = Bytes.sha256(header.need(SEED), transformed);
        byte[] iv = header.need(IV);
        String id = id(header.need(CIPHER));
        try {
            switch (id) {
                case AES:
                    Cipher cipher =
                            Cipher.getInstance(
                                    padding ? "AES/CBC/PKCS5Padding" : "AES/CBC/NoPadding");
                    cipher.init(mode, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
                    return cipher.doFinal(data);
                case CHACHA20:
                    return StreamCipher.chacha20(key, iv, 0).apply(data);
                default:
                    throw new KdbxException(Reason.UNSUPPORTED, "cipher " + id);
            }
        } finally {
            Bytes.wipe(key);
        }
    }

    private static StreamCipher streamCipher(byte[] id, byte[] key) throws KdbxException {
        int number = little(id).getInt();
        if (number == 2) {
            byte[] hash = Bytes.sha256(key);
            StreamCipher cipher = StreamCipher.salsa20(hash, SALSA_NONCE);
            Bytes.wipe(hash);
            return cipher;
        }
        if (number == 3) {
            byte[] hash = Bytes.sha512(key);
            byte[] half = Arrays.copyOf(hash, 32);
            StreamCipher cipher =
                    StreamCipher.chacha20(half, Arrays.copyOfRange(hash, 32, 44), 0);
            Bytes.wipe(hash, half);
            return cipher;
        }
        throw new KdbxException(Reason.UNSUPPORTED, "inner cipher " + number);
    }

    private byte[] pack(byte[] data) throws IOException {
        if (little(header.need(COMPRESSION)).getInt() == 0) {
            return data;
        }
        Bytes.Output out = new Bytes.Output();
        try (GZIPOutputStream gzip = new GZIPOutputStream(out)) {
            gzip.write(data);
        }
        return out.toByteArray();
    }

    private byte[] unpack(byte[] data) throws IOException, KdbxException {
        return little(header.need(COMPRESSION)).getInt() == 0 ? data : gunzip(data);
    }

    private static byte[] gunzip(byte[] data) throws IOException, KdbxException {
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(data))) {
            Bytes.Output out = new Bytes.Output();
            byte[] buffer = new byte[16384];
            for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
                Bytes.checkCancelled();
                out.write(buffer, 0, n);
                if (out.size() > MAX_UNPACKED) {
                    throw new KdbxException(Reason.TOO_MUCH_MEMORY, "unpacked size");
                }
            }
            return out.toByteArray();
        }
    }

    private static byte[] deriveKey(byte[] key, Variants kdf)
            throws KdbxException, GeneralSecurityException {
        String id = id(kdf.need("$UUID"));
        if (KDF_AES.contains(id)) {
            return aesKdf(key, kdf.need("S"), little(kdf.need("R")).getLong());
        }
        boolean isId = id.equals(KDF_ARGON2ID);
        if (!isId && !id.equals(KDF_ARGON2D)) {
            throw new KdbxException(Reason.UNSUPPORTED, "key derivation " + id);
        }
        long passes = little(kdf.need("I")).getLong();
        long memory = little(kdf.need("M")).getLong() / 1024;
        int lanes = little(kdf.need("P")).getInt();
        int version = little(kdf.need("V")).getInt();
        // 4 GiB and more, or more than 64 lanes, is no setting but a broken or hostile file.
        if (passes < 1
                || passes > Integer.MAX_VALUE
                || lanes < 1
                || lanes > MAX_LANES
                || memory < 1
                || memory >= 4 << 20
                || (version != 0x10 && version != 0x13)) {
            throw new KdbxException(Reason.UNSUPPORTED, "Argon2 settings");
        }
        // However little a file says, every lane takes 8 KiB.
        if (Math.max(memory, 8L * lanes) > MAX_ARGON2_KIB / passes) {
            throw new KdbxException(Reason.UNSUPPORTED, "Argon2 takes too long");
        }
        return Argon2.hash(
                isId,
                version,
                key,
                kdf.need("S"),
                kdf.get("K") == null ? new byte[0] : kdf.get("K"),
                kdf.get("A") == null ? new byte[0] : kdf.get("A"),
                (int) passes,
                lanes,
                (int) memory,
                32);
    }

    /**
     * Encrypts both halves of the key {@code rounds} times with AES. One block after the other is
     * the same as CBC over zeros, which takes many rounds at once instead of one per call.
     */
    private static byte[] aesKdf(byte[] key, byte[] seed, long rounds)
            throws KdbxException, GeneralSecurityException {
        if (rounds < 0 || rounds > MAX_ROUNDS) {
            throw new KdbxException(Reason.UNSUPPORTED, "AES rounds");
        }
        byte[] result = key.clone();
        byte[] zeros = new byte[16 * 4096];
        byte[] output = new byte[zeros.length];
        for (int half = 0; half < 32 && rounds > 0; half += 16) {
            Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(seed, "AES"),
                    new IvParameterSpec(key, half, 16));
            int last = 0;
            for (long left = rounds; left > 0; ) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new CancellationException();
                }
                int blocks = (int) Math.min(left, 4096);
                last = cipher.update(zeros, 0, blocks * 16, output, 0);
                left -= blocks;
            }
            System.arraycopy(output, last - 16, result, half, 16);
        }
        byte[] hash = Bytes.sha256(result);
        Bytes.wipe(result, output);
        return hash;
    }

    /** The settings of the key derivation: names with values of different types. */
    static final class Variants {
        private record Value(int type, String name, byte[] bytes) {}

        private final List<Value> list = new ArrayList<>();
        private final byte[] version;

        Variants() {
            version = new byte[] {0x00, 0x01};
        }

        Variants(byte[] bytes) {
            ByteBuffer in = little(bytes);
            version = take(in, 2);
            for (int type = in.get(); type != 0; type = in.get()) {
                String name = new String(take(in, in.getInt()), StandardCharsets.UTF_8);
                list.add(new Value(type, name, take(in, in.getInt())));
            }
        }

        void add(int type, String name, byte[] value) {
            list.add(new Value(type, name, value));
        }

        byte[] get(String name) {
            for (Value value : list) {
                if (value.name.equals(name)) {
                    return value.bytes;
                }
            }
            return null;
        }

        byte[] need(String name) {
            byte[] value = get(name);
            if (value == null) {
                throw new IllegalArgumentException("key derivation without " + name);
            }
            return value;
        }

        void replace(String name, byte[] bytes) {
            list.replaceAll(v -> v.name.equals(name) ? new Value(v.type, name, bytes) : v);
        }

        byte[] bytes() {
            Bytes.Output out = new Bytes.Output();
            out.add(version);
            for (Value value : list) {
                byte[] name = value.name.getBytes(StandardCharsets.UTF_8);
                out.write(value.type);
                out.add(Bytes.le32(name.length));
                out.add(name);
                out.add(Bytes.le32(value.bytes.length));
                out.add(value.bytes);
            }
            out.write(0);
            return out.toByteArray();
        }
    }
}
