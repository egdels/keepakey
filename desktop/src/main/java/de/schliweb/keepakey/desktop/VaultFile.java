package de.schliweb.keepakey.desktop;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The file on disk. Writing never leaves it half done, never overwrites what somebody else has
 * changed, and keeps copies of what was there before and of what is there now.
 */
public final class VaultFile {
    public static final class Problem extends IOException {
        private static final long serialVersionUID = 1L;

        public enum Kind {
            /** The file is not the one that was read any more. */
            CHANGED_ELSEWHERE,
            /** The file is as it was. */
            NOT_WRITTEN,
            /** The file is as it was: it may only be read. */
            READ_ONLY,
            /** The file is as it was, because there could not be a copy of it. */
            NO_BACKUP,
            /** The connection was lost at the wrong moment: it may be the old file or the new one. */
            UNCERTAIN
        }

        private final Kind kind;

        Problem(Kind kind, Throwable cause) {
            super(kind.name(), cause);
            this.kind = kind;
        }

        public Kind kind() {
            return kind;
        }
    }

    private static final int KEPT_BACKUPS = 30;

    /** The hashes of more states than there are copies, so that also a very old one is noticed. */
    private static final int KNOWN_STATES = 10_000;

    private static final String STATES = "states.txt";
    private static final String CAME_BACK = "older.txt";
    private static final String SUFFIX = ".kdbx";
    private static final DateTimeFormatter NAME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH.mm.ss", Locale.ROOT)
                    .withZone(ZoneId.systemDefault());

    /** No database is that large, but a file picked by mistake may be. */
    private static final int MAX_SIZE = 200 << 20;

    private final Path path;
    private final Path backups;
    private byte[] known;

    /** What was written without knowing whether it arrived. */
    private byte[] unconfirmed;

    /** @param allBackups the folder for the copies of all files */
    public VaultFile(Path path, Path allBackups) {
        this.path = path.toAbsolutePath().normalize();
        String name = this.path.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String full = Normalizer.normalize(this.path.toString(), Normalizer.Form.NFC);
        String mark = HexFormat.of().formatHex(sha256(full.getBytes(StandardCharsets.UTF_8))).substring(0, 8);
        backups = allBackups.resolve((dot > 0 ? name.substring(0, dot) : name).strip() + " " + mark);
    }

    public Path path() {
        return path;
    }

    /** Where the copies of this file go; every file has its own folder. */
    public Path backups() {
        return backups;
    }

    /** Only what was read can be written again. */
    public byte[] read() throws IOException {
        byte[] data = load(path);
        known = sha256(data);
        unconfirmed = null;
        return data;
    }

    private static byte[] load(Path path) throws IOException {
        try (InputStream in = Files.newInputStream(path)) {
            byte[] data = in.readNBytes(MAX_SIZE + 1);
            if (data.length > MAX_SIZE) {
                throw new IOException("too large");
            }
            return data;
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The hash of what is there now, or null if it cannot be read. */
    private static byte[] hash(Path path) {
        try {
            return sha256(load(path));
        } catch (IOException e) {
            return null;
        }
    }

    public boolean hasChangedElsewhere() {
        byte[] now = hash(path);
        return known != null && now != null && !Arrays.equals(now, known);
    }

    public void write(byte[] data, Instant now) throws Problem {
        byte[] wanted = sha256(data);
        Path fresh = null;
        byte[] before;
        Path target;
        try {
            target = Files.isSymbolicLink(path) ? path.toRealPath() : path; // a link stays a link
            byte[] old = load(target);
            before = sha256(old);
            requireKnown(before);
            requireWritable(target);
            try {
                keep(old, now);
            } catch (IOException e) {
                throw new Problem(Problem.Kind.NO_BACKUP, e);
            }
            fresh = Files.createTempFile(target.getParent(), ".keepakey", ".tmp");
            try (FileChannel out = FileChannel.open(fresh, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(data);
                while (buffer.hasRemaining()) {
                    out.write(buffer);
                }
                out.force(true);
            }
            if (!Arrays.equals(load(fresh), data)) {
                throw new Problem(Problem.Kind.NOT_WRITTEN, null);
            }
            copyPermissions(target, fresh);
            // Once more, as late as possible: the copies may have taken their time.
            requireKnown(sha256(load(target)));
        } catch (Problem e) {
            delete(fresh);
            throw e;
        } catch (AccessDeniedException e) {
            delete(fresh);
            throw new Problem(Problem.Kind.READ_ONLY, e);
        } catch (IOException e) {
            delete(fresh);
            throw new Problem(Problem.Kind.NOT_WRITTEN, e);
        }
        IOException failure = replace(fresh, target);
        // From here on only the file itself can tell what has happened to it.
        byte[] after = hash(target);
        delete(fresh);
        if (Arrays.equals(after, before) && !Arrays.equals(before, wanted)) {
            throw new Problem(Problem.Kind.NOT_WRITTEN, failure);
        }
        try {
            keep(data, now);
        } catch (IOException e) {
            // The file itself is written, and the former state is kept.
        }
        if (!Arrays.equals(after, wanted)) {
            unconfirmed = wanted;
            throw new Problem(Problem.Kind.UNCERTAIN, failure);
        }
        known = wanted;
        unconfirmed = null;
    }

    private void requireKnown(byte[] hash) throws Problem {
        if (known == null
                || !(Arrays.equals(hash, known)
                        || unconfirmed != null && Arrays.equals(hash, unconfirmed))) {
            throw new Problem(Problem.Kind.CHANGED_ELSEWHERE, null);
        }
    }

    /** Another file could take its place all the same, but that is not what its owner wants. */
    private static void requireWritable(Path file) throws IOException {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
            channel.position();
        }
    }

    /** On Windows a virus scanner or a synchronisation may hold the file for a moment. */
    private static IOException replace(Path fresh, Path target) {
        IOException failure = null;
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                Files.move(
                        fresh,
                        target,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
                return null;
            } catch (IOException e) {
                failure = e;
            }
            if (!Files.exists(fresh)) {
                return failure;
            }
            try {
                Thread.sleep(200);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return failure;
            }
        }
        return failure;
    }

    private static void copyPermissions(Path from, Path to) {
        try {
            PosixFileAttributes old = Files.readAttributes(from, PosixFileAttributes.class);
            PosixFileAttributeView fresh =
                    Files.getFileAttributeView(to, PosixFileAttributeView.class);
            Set<PosixFilePermission> permissions = EnumSet.noneOf(PosixFilePermission.class);
            permissions.addAll(old.permissions());
            if (!fresh.readAttributes().group().equals(old.group())) {
                try {
                    fresh.setGroup(old.group());
                } catch (IOException e) {
                    // What was meant for one group is not for another.
                    permissions.removeIf(one -> one.name().startsWith("GROUP_"));
                }
            }
            fresh.setPermissions(permissions);
        } catch (IOException | UnsupportedOperationException e) {
            // Windows, or a share without them: the folder's apply
        }
    }

    private static void delete(Path file) {
        try {
            if (file != null) {
                Files.deleteIfExists(file);
            }
        } catch (IOException e) {
            // an encrypted copy that stays behind
        }
    }

    private record Copy(int number, Path path) {
        boolean holds(byte[] data) {
            try {
                return Files.size(path) == data.length
                        && Arrays.equals(Files.readAllBytes(path), data);
            } catch (IOException e) {
                return false;
            }
        }
    }

    /** The copies, oldest first. The number at the front gives the order, whatever the clock says. */
    private List<Copy> copies() throws IOException {
        List<Copy> copies = new ArrayList<>();
        try (Stream<Path> files = Files.list(backups)) {
            for (Path file : (Iterable<Path>) files::iterator) {
                String name = file.getFileName().toString();
                String number = name.split(" ", 2)[0];
                if (name.endsWith(SUFFIX) && number.matches("[0-9]{1,9}")) {
                    copies.add(new Copy(Integer.parseInt(number), file));
                }
            }
        }
        copies.sort((a, b) -> Integer.compare(a.number, b.number));
        return copies;
    }

    /**
     * Keeps a copy, unless it is the same as the newest one.
     *
     * @return whether this is an older state than one that was here before, i.e. has come back
     */
    public boolean keep(byte[] data, Instant now) throws IOException {
        synchronized (VaultFile.class) { // one that was given up may not be done yet
            return keepAlone(data, now);
        }
    }

    private boolean keepAlone(byte[] data, Instant now) throws IOException {
        makePrivateFolder(backups);
        List<Copy> copies = copies();
        if (!copies.isEmpty() && copies.getLast().holds(data)) {
            return false;
        }
        List<String> states = states(copies);
        String state = HexFormat.of().formatHex(sha256(data));
        int known = states.lastIndexOf(state);
        boolean cameBack = known >= 0 && known < states.size() - 1;
        // First of all: if this is interrupted, the copy alone would make it look like the newest.
        if (cameBack) {
            Files.write(backups.resolve(CAME_BACK), new byte[0]);
        } else if (known >= 0) {
            acknowledge(); // the newest one is there again
        }

        Copy same = null;
        for (Copy copy : copies) {
            if (copy.holds(data)) {
                same = copy;
            }
        }
        int number = copies.isEmpty() ? 1 : copies.getLast().number + 1;
        String name = String.format(Locale.ROOT, "%05d %s%s", number, NAME.format(now), SUFFIX);
        if (same != null) {
            // The newest again, instead of a second one that would push out another state.
            Files.move(same.path, backups.resolve(name), StandardCopyOption.ATOMIC_MOVE);
        } else {
            writeNew(backups.resolve(name), data);
            for (int i = 0; i < copies.size() - (KEPT_BACKUPS - 1); i++) {
                delete(copies.get(i).path);
            }
        }
        if (known < 0) {
            states.add(state);
        }
        int surplus = Math.max(0, states.size() - KNOWN_STATES);
        writeNew(
                backups.resolve(STATES),
                String.join("\n", states.subList(surplus, states.size()))
                        .getBytes(StandardCharsets.US_ASCII));
        return cameBack;
    }

    /** In the order in which they were first seen here. */
    private List<String> states(List<Copy> copies) throws IOException {
        Path list = backups.resolve(STATES);
        if (Files.exists(list)) {
            List<String> states = new ArrayList<>(Files.readAllLines(list, StandardCharsets.US_ASCII));
            states.removeIf(String::isBlank);
            return states;
        }
        Set<String> states = new LinkedHashSet<>();
        for (Copy copy : copies) {
            states.add(HexFormat.of().formatHex(sha256(Files.readAllBytes(copy.path))));
        }
        return new ArrayList<>(states);
    }

    /** There in one step and complete, or not at all. */
    private static void writeNew(Path place, byte[] data) throws IOException {
        Path fresh = Files.createTempFile(place.getParent(), "copy", ".tmp");
        try {
            Files.write(fresh, data);
            if (!Arrays.equals(Files.readAllBytes(fresh), data)) {
                throw new IOException("copy differs");
            }
            Files.move(
                    fresh,
                    place,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } finally {
            delete(fresh);
        }
    }

    /** Whether an older state has come back since the last {@link #acknowledge}. */
    public boolean hasComeBack() {
        return Files.exists(backups.resolve(CAME_BACK));
    }

    /** The user has been told. */
    public void acknowledge() {
        delete(backups.resolve(CAME_BACK));
    }

    /** Creates a folder that only the user may look into. */
    public static void makePrivateFolder(Path folder) throws IOException {
        Files.createDirectories(folder);
        try {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        } catch (UnsupportedOperationException e) {
            // Windows: what is in the user's profile is private already
        }
    }
}
