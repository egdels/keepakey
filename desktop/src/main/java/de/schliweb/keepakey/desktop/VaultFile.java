package de.schliweb.keepakey.desktop;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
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
        private final boolean wasAttempted;

        Problem(Kind kind, Throwable cause) {
            this(kind, cause, false);
        }

        Problem(Kind kind, Throwable cause, boolean wasAttempted) {
            super(kind.name(), cause);
            this.kind = kind;
            this.wasAttempted = wasAttempted;
        }

        /**
         * Whether the system was asked to put the new file in its place. If a share then says no, or
         * shows the old file, that may be wrong, so nothing the new file needs may be deleted.
         */
        public boolean wasAttempted() {
            return wasAttempted;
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
    private static final String LAST = "last.txt";
    private static final String ORIGIN = "database.txt";
    private static final String KEY_FILE = "keyfile.txt";
    private static final String LOCK = "lock";

    /** The last line of the list; without it the list was cut off. */
    private static final String END = "end";

    private static final String TEMPORARY = ".keepakey";
    static final String TEMPORARY_COPY = "copy";

    /** After that time nobody is writing into it any more. */
    private static final Duration LEFT_OVER = Duration.ofHours(1);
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

    /** See {@link #describe}. */
    private String database = "";

    private Instant changed;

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

    /**
     * What the content says of itself, for recognising an older state that was never seen here, or
     * that lies in another place now.
     *
     * @param database the same for every state of it
     * @param changed when something in it was last changed, or null
     */
    public void describe(String database, Instant changed) {
        this.database = database;
        this.changed = changed;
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

    /** The hash of what is there now, or null if it cannot be read. Takes hardly any memory. */
    private static byte[] hash(Path path) {
        try (InputStream in = Files.newInputStream(path)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[1 << 16];
            for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
                digest.update(buffer, 0, n);
            }
            return digest.digest();
        } catch (IOException e) {
            return null;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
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
                keep(old, now, Occasion.BEFORE);
            } catch (IOException e) {
                throw new Problem(Problem.Kind.NO_BACKUP, e);
            }
            removeLeftOvers(target.getParent(), TEMPORARY);
            fresh = Files.createTempFile(target.getParent(), TEMPORARY, ".tmp");
            Object identity = identity(fresh);
            writeThrough(fresh, data);
            if (!Arrays.equals(hash(fresh), wanted)) {
                throw new Problem(Problem.Kind.NOT_WRITTEN, null);
            }
            copyPermissions(target, fresh);
            if (!Objects.equals(identity(fresh), identity)) {
                throw new IOException("another file has taken its place");
            }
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
        boolean isCertain = false;
        try {
            replace(fresh, target, data, before, wanted, now);
            isCertain = true;
        } catch (Problem e) {
            isCertain = true;
            throw e;
        } catch (IOException | RuntimeException | OutOfMemoryError e) {
            throw new Problem(Problem.Kind.UNCERTAIN, e, true);
        } finally {
            if (!isCertain) {
                unconfirmed = wanted;
            }
            delete(fresh);
        }
    }

    /** From here on only the file itself can tell what has happened to it. */
    private void replace(
            Path fresh, Path target, byte[] data, byte[] before, byte[] wanted, Instant now)
            throws IOException {
        IOException failure = move(fresh, target, wanted);
        syncFolder(target.getParent());
        byte[] after = hash(target);
        if (Arrays.equals(after, before) && !Arrays.equals(before, wanted)) {
            if (failure == null) { // "done", but the old one is still shown
                unconfirmed = wanted;
                throw new Problem(Problem.Kind.UNCERTAIN, null, true);
            }
            throw new Problem(Problem.Kind.NOT_WRITTEN, failure, true);
        }
        try {
            keep(data, now, Occasion.AFTER);
        } catch (IOException e) {
            // The file itself is written, and the former state is kept.
        }
        if (!Arrays.equals(after, wanted)) {
            unconfirmed = wanted;
            throw new Problem(Problem.Kind.UNCERTAIN, failure, true);
        }
        known = wanted;
        unconfirmed = null;
    }

    private void requireKnown(byte[] hash) throws Problem {
        if (!isKnown(hash)) {
            throw new Problem(Problem.Kind.CHANGED_ELSEWHERE, null);
        }
    }

    private boolean isKnown(byte[] hash) {
        return known != null
                && (Arrays.equals(hash, known)
                        || unconfirmed != null && Arrays.equals(hash, unconfirmed));
    }

    /** Another file could take its place all the same, but that is not what its owner wants. */
    private static void requireWritable(Path file) throws IOException {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
            channel.position();
        }
    }

    /** The one step whose answer may get lost; the tests put something in its place. */
    interface Renaming {
        void rename(Path from, Path to) throws IOException;
    }

    Renaming renaming =
            (from, to) ->
                    Files.move(
                            from,
                            to,
                            StandardCopyOption.ATOMIC_MOVE,
                            StandardCopyOption.REPLACE_EXISTING);

    /**
     * On Windows a virus scanner or a synchronisation may hold the file for a moment. The latter
     * may just have written something new into it, so it is looked at before every attempt.
     */
    private IOException move(Path fresh, Path target, byte[] wanted) throws Problem {
        IOException failure = null;
        for (int attempt = 0; attempt < 5; attempt++) {
            byte[] there = attempt == 0 ? null : hash(target);
            if (Arrays.equals(there, wanted)) {
                return failure; // it has arrived, only the answer has not
            }
            if (there != null && !isKnown(there)) {
                throw new Problem(Problem.Kind.CHANGED_ELSEWHERE, failure, true);
            }
            if (attempt == 0 || there != null) {
                try {
                    renaming.rename(fresh, target);
                    return null;
                } catch (IOException e) {
                    failure = e;
                }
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

    private static void writeThrough(Path file, byte[] data) throws IOException {
        try (FileChannel out =
                FileChannel.open(file, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer buffer = ByteBuffer.wrap(data);
            while (buffer.hasRemaining()) {
                out.write(buffer);
            }
            out.force(true);
        }
    }

    /** So that a renaming survives a power cut as well; Windows does not need or allow it. */
    private static void syncFolder(Path folder) {
        try (FileChannel channel = FileChannel.open(folder, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException e) {
            // as good as it gets
        }
    }

    /** What tells one file from another that has taken its name; null on Windows. */
    private static Object identity(Path file) throws IOException {
        BasicFileAttributes attributes =
                Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()) {
            throw new IOException("no file");
        }
        return attributes.fileKey();
    }

    /** Of a crash: encrypted, but to be opened with a password that may have been changed since. */
    static void removeLeftOvers(Path folder, String beginning) {
        Instant limit = Instant.now().minus(LEFT_OVER);
        try (DirectoryStream<Path> files =
                Files.newDirectoryStream(folder, beginning + "*.tmp")) {
            for (Path file : files) {
                BasicFileAttributes attributes =
                        Files.readAttributes(
                                file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (attributes.isRegularFile()
                        && attributes.lastModifiedTime().toInstant().isBefore(limit)) {
                    delete(file);
                }
            }
        } catch (IOException | DirectoryIteratorException e) {
            // the next time
        }
    }

    /** Linux's additional access lists are beyond what Java can copy. */
    private static void copyPermissions(Path from, Path to) {
        try {
            AclFileAttributeView old = Files.getFileAttributeView(from, AclFileAttributeView.class);
            AclFileAttributeView fresh = Files.getFileAttributeView(to, AclFileAttributeView.class);
            if (old != null && fresh != null) {
                List<AclEntry> wanted = old.getAcl();
                if (!wanted.equals(fresh.getAcl())) {
                    fresh.setAcl(wanted);
                }
                return;
            }
        } catch (IOException | UnsupportedOperationException e) {
            return; // a share without them: the folder's apply
        }
        // Not by its path: in a folder that others may write to, a link could have taken its place.
        try (DirectoryStream<Path> folder = Files.newDirectoryStream(to.getParent())) {
            PosixFileAttributeView fresh =
                    folder instanceof SecureDirectoryStream<Path> secure
                            ? secure.getFileAttributeView(
                                    to.getFileName(),
                                    PosixFileAttributeView.class,
                                    LinkOption.NOFOLLOW_LINKS)
                            : Files.getFileAttributeView(to, PosixFileAttributeView.class);
            if (fresh == null) {
                return;
            }
            PosixFileAttributes old = Files.readAttributes(from, PosixFileAttributes.class);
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
            // a share without them: the folder's apply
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

    /** Why a state is kept. */
    private enum Occasion {
        /** It was found there. */
        READ,
        /** It is about to be overwritten: without a copy it would be lost. */
        BEFORE,
        /** It has just been written. */
        AFTER
    }

    /**
     * Keeps a copy of what was read, unless there is one, or it is an older state: many of them
     * would push the newer ones out.
     *
     * @return whether this is an older state than one that was here before, i.e. has come back
     */
    public boolean keep(byte[] data, Instant now) throws IOException {
        return keep(data, now, Occasion.READ);
    }

    private boolean keep(byte[] data, Instant now, Occasion occasion) throws IOException {
        synchronized (VaultFile.class) { // one that was given up may not be done yet
            makePrivateFolder(backups.getParent()); // its name says which databases there are
            makePrivateFolder(backups);
            try (FileChannel channel =
                    FileChannel.open(
                            backups.resolve(LOCK),
                            StandardOpenOption.CREATE,
                            StandardOpenOption.WRITE)) {
                lock(channel); // until it is closed
                return keepAlone(data, now, occasion);
            }
        }
    }

    /** The app may run twice. */
    private static void lock(FileChannel channel) {
        try {
            channel.lock();
        } catch (IOException e) {
            // a folder on a share that has nothing like it
        }
    }

    private boolean keepAlone(byte[] data, Instant now, Occasion occasion) throws IOException {
        List<Copy> copies = copies();
        List<String> states = states(copies);
        String state = HexFormat.of().formatHex(sha256(data));
        boolean isLast = state.equals(line(LAST));
        boolean isFirst = states.isEmpty();
        int known = states.lastIndexOf(state);
        boolean isOld = known >= 0 && known < states.size() - 1;
        boolean cameBack = occasion == Occasion.READ && !isLast && isOld;
        Origin origin = origin(backups);
        boolean isOlder = false;
        if (occasion == Occasion.READ && !isLast) {
            isOlder =
                    isFirst
                            ? wasNewerElsewhere(state)
                            : known < 0
                                    && origin.database.equals(database)
                                    && isBefore(changed, origin.changed);
        }
        // First of all: if this is interrupted, the list alone would make it look like the newest.
        if (cameBack || isOlder) {
            if (!hasComeBack()) {
                String newest = isFirst ? "" : states.getLast();
                write(CAME_BACK, List.of(cameBack ? "known" : "older", newest));
            }
        } else if (hasComeBack() && state.equals(newestBeforeThat())) {
            delete(backups.resolve(CAME_BACK)); // the newest one is there again
        }
        if (known < 0) {
            // An older one is not the newest until the user says so.
            states.add(isOlder && !isFirst ? states.size() - 1 : states.size(), state);
        }
        writeStates(states);
        if (occasion != Occasion.BEFORE && !database.isEmpty()) {
            boolean isLater = !origin.database.equals(database) || !isBefore(changed, origin.changed);
            Instant latest = isLater ? changed : origin.changed;
            write(ORIGIN, List.of(database, latest == null ? "" : latest.toString()));
        }
        if (occasion != Occasion.READ || !isOld || holds(copies, data) != null) {
            keepCopy(copies, data, now);
        }
        write(LAST, List.of(state));
        return cameBack || isOlder;
    }

    private void writeStates(List<String> states) throws IOException {
        int surplus = Math.max(0, states.size() - KNOWN_STATES);
        List<String> lines = new ArrayList<>(states.subList(surplus, states.size()));
        lines.add(END);
        write(STATES, lines);
    }

    private static Copy holds(List<Copy> copies, byte[] data) {
        Copy same = null;
        for (Copy copy : copies) {
            if (copy.holds(data)) {
                same = copy;
            }
        }
        return same;
    }

    private void keepCopy(List<Copy> copies, byte[] data, Instant now) throws IOException {
        Copy same = holds(copies, data);
        if (same != null && same == copies.getLast()) {
            return;
        }
        int number = copies.isEmpty() ? 1 : copies.getLast().number + 1;
        String name = String.format(Locale.ROOT, "%05d %s%s", number, NAME.format(now), SUFFIX);
        if (same != null) {
            // The newest again, instead of a second one that would push out another state.
            Files.move(same.path, backups.resolve(name), StandardCopyOption.ATOMIC_MOVE);
            return;
        }
        writeNew(backups.resolve(name), data);
        removeLeftOvers(backups, TEMPORARY_COPY);
        // The one the user is told to look for among the copies stays until that is confirmed.
        String needed = newestBeforeThat();
        int surplus = copies.size() - (KEPT_BACKUPS - 1);
        for (Copy copy : copies) {
            if (surplus <= 0) {
                return;
            }
            byte[] hash = needed.isEmpty() ? null : hash(copy.path);
            if (hash == null || !needed.equals(HexFormat.of().formatHex(hash))) {
                delete(copy.path);
                surplus--;
            }
        }
    }

    /** In the order in which they were first seen here. */
    private List<String> states(List<Copy> copies) throws IOException {
        List<String> states = new ArrayList<>(lines(backups.resolve(STATES)));
        if (!states.isEmpty() && states.getLast().equals(END)) {
            states.removeLast();
            return states;
        }
        // Missing or cut off: what is gone from it is at the end.
        states.removeIf(line -> line.length() != 64);
        for (Copy copy : copies) {
            byte[] hash = hash(copy.path);
            String state = hash == null ? "" : HexFormat.of().formatHex(hash);
            if (!state.isEmpty() && !states.contains(state)) {
                states.add(state);
            }
        }
        return states;
    }

    // ------------------------------------------------------------ the same one in other places

    private record Origin(String database, Instant changed) {}

    private static Origin origin(Path folder) {
        List<String> lines = lines(folder.resolve(ORIGIN));
        try {
            boolean hasDate = lines.size() > 1 && !lines.get(1).isEmpty();
            return new Origin(
                    lines.isEmpty() ? "" : lines.getFirst(),
                    hasDate ? Instant.parse(lines.get(1)) : null);
        } catch (DateTimeException e) {
            return new Origin("", null);
        }
    }

    private static boolean isBefore(Instant one, Instant other) {
        return other != null && (one == null || one.isBefore(other));
    }

    /** The other folders with copies of this database, e.g. from before a drive letter changed. */
    private List<Path> relatives() {
        List<Path> found = new ArrayList<>();
        if (!database.isEmpty()) {
            try (DirectoryStream<Path> folders = Files.newDirectoryStream(backups.getParent())) {
                for (Path folder : folders) {
                    if (!folder.equals(backups) && origin(folder).database.equals(database)) {
                        found.add(folder);
                    }
                }
            } catch (IOException | DirectoryIteratorException e) {
                // then none
            }
        }
        return found;
    }

    private boolean wasNewerElsewhere(String state) {
        for (Path folder : relatives()) {
            List<String> states = new ArrayList<>(lines(folder.resolve(STATES)));
            states.remove(END);
            int known = states.lastIndexOf(state);
            if ((known >= 0 && known < states.size() - 1)
                    || (known < 0 && isBefore(changed, origin(folder).changed))) {
                return true;
            }
        }
        return false;
    }

    /** Whether some of the copies are in another folder. */
    public boolean hasRelatives() {
        return !relatives().isEmpty();
    }

    // ------------------------------------------------------------ small files

    private static List<String> lines(Path file) {
        try {
            return Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return List.of();
        }
    }

    private String line(String name) {
        List<String> lines = lines(backups.resolve(name));
        return lines.isEmpty() ? "" : lines.getFirst();
    }

    private void write(String name, List<String> lines) throws IOException {
        writeNew(backups.resolve(name), String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
    }

    /** There in one step and complete, or not at all; also after a power cut. */
    static void writeNew(Path place, byte[] data) throws IOException {
        Path fresh = Files.createTempFile(place.getParent(), TEMPORARY_COPY, ".tmp");
        try {
            writeThrough(fresh, data);
            if (!Arrays.equals(hash(fresh), sha256(data))) {
                throw new IOException("copy differs");
            }
            Files.move(
                    fresh,
                    place,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
            syncFolder(place.getParent());
        } finally {
            delete(fresh);
        }
    }

    /** The newest copy, or null. */
    public Path newestCopy() {
        try {
            List<Copy> copies = copies();
            return copies.isEmpty() ? null : copies.getLast().path;
        } catch (IOException e) {
            return null;
        }
    }

    private String newestBeforeThat() {
        List<String> lines = lines(backups.resolve(CAME_BACK));
        return lines.size() < 2 ? "" : lines.get(1);
    }

    /** Whether that is certain, or only its dates look like it. */
    public boolean isCertainlyOlder() {
        return line(CAME_BACK).equals("known");
    }

    /** Whether an older state has come back since the last {@link #acknowledge}. */
    public boolean hasComeBack() {
        return Files.exists(backups.resolve(CAME_BACK));
    }

    /**
     * The user has been told. That does not make it the newest: if the right file comes back, that
     * is no older state.
     */
    public void acknowledge() {
        delete(backups.resolve(ORIGIN)); // from now on the dates of this one count
        delete(backups.resolve(CAME_BACK));
    }

    // ------------------------------------------------------------ the key file

    /**
     * The name of the key file this database needed when it was last opened here, or null. Kept
     * with the copies and not only in the settings: those forget it with every other database.
     */
    public String keyFileNeeded() {
        String own = line(KEY_FILE);
        if (!own.isEmpty()) {
            return own;
        }
        for (Path folder : relatives()) {
            List<String> lines = lines(folder.resolve(KEY_FILE));
            if (!lines.isEmpty() && !lines.getFirst().isEmpty()) {
                return lines.getFirst();
            }
        }
        return null;
    }

    /**
     * @param name of the key file that opened it; null once the user has said that it was removed
     */
    public void setKeyFileNeeded(String name) {
        try {
            if (name == null) {
                delete(backups.resolve(KEY_FILE));
                for (Path folder : relatives()) {
                    delete(folder.resolve(KEY_FILE));
                }
            } else if (!name.isBlank() && !name.equals(line(KEY_FILE))) {
                makePrivateFolder(backups.getParent());
                makePrivateFolder(backups);
                write(KEY_FILE, List.of(name.lines().findFirst().orElse(name)));
            }
        } catch (IOException e) {
            // then only the settings know
        }
    }

    /**
     * Creates a folder that only the user may look into. Those above it that are not there yet
     * are made the same way, and none of them is open to others for a moment.
     */
    public static void makePrivateFolder(Path folder) throws IOException {
        Set<PosixFilePermission> own = PosixFilePermissions.fromString("rwx------");
        FileAttribute<Set<PosixFilePermission>> fromTheStart =
                PosixFilePermissions.asFileAttribute(own);
        try {
            Files.createDirectories(folder, fromTheStart);
            Files.setPosixFilePermissions(folder, own); // one that was there before
        } catch (UnsupportedOperationException e) {
            // Windows: what is in the user's profile is private already
            Files.createDirectories(folder);
        }
    }
}
