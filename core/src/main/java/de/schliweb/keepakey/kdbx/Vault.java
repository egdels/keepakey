package de.schliweb.keepakey.kdbx;

import de.schliweb.keepakey.kdbx.Entry.Extra;
import de.schliweb.keepakey.kdbx.KdbxException.Reason;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.Collator;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * An open database. Changes are made in memory, best on a {@link #copy} that takes the place of
 * this one once it is written; {@link #encoded} gives the new file.
 */
public final class Vault {
    /** The fields every entry has; the user's own cannot have these names. */
    public static final List<String> STANDARD =
            List.of("Title", "UserName", "Password", "URL", "Notes");

    /** "The password of the entry with this id": how KeePass links one entry to another. */
    private static final Pattern REFERENCE =
            Pattern.compile("\\{REF:([TUPAN])@I:([0-9A-F]{32})\\}", Pattern.CASE_INSENSITIVE);

    private static final Map<String, String> REFERENCED =
            Map.of("T", "Title", "U", "UserName", "P", "Password", "A", "URL", "N", "Notes");

    private static final String NO_ID = Base64.getEncoder().encodeToString(new byte[16]);

    public record Group(String id, String path) {}

    private static final String BAD_ID = "";

    /**
     * What links may bring into all entries together, in characters. Many links to a long text
     * would fill the memory; those beyond that are shown as they are written.
     */
    private static final int MAX_LINKED = 8 << 20;

    /** No database is that large, but a file picked by mistake may be. */
    private static final int MAX_SIZE = 200 << 20;

    private final KdbxFile file;

    /** Shared with the copies, until the last one is forgotten. */
    private final Shield shield;

    /** Null once forgotten. */
    private volatile Secret key;

    private boolean isForgotten;

    private Vault(KdbxFile file, Shield shield, Secret key) {
        this.file = file;
        this.shield = shield;
        this.key = key;
        shield.use();
    }

    /** See {@link #key(char[], byte[])}. */
    public static Vault open(byte[] data, byte[] key) throws KdbxException {
        Shield shield = new Shield();
        shield.use();
        try {
            KdbxFile file = KdbxFile.read(data, key, shield);
            Vault vault = new Vault(file, shield, Secret.seal(shield, key.clone()));
            vault.separateDoubles();
            return vault;
        } finally {
            shield.release(); // the vault holds it from now on
        }
    }

    /**
     * A new database without entries, in memory only.
     *
     * @param name what other programs show as its name
     * @param key see {@link #key(char[], byte[])}
     */
    public static Vault create(String name, byte[] key, Instant now) {
        String stamp = Times.seconds(now.truncatedTo(ChronoUnit.SECONDS));
        Node meta =
                new Node(
                        "Meta",
                        "",
                        new Node("Generator", "KeepAKey"),
                        new Node("DatabaseName", name),
                        new Node("DatabaseNameChanged", stamp),
                        new Node("DatabaseDescription"),
                        new Node("DatabaseDescriptionChanged", stamp),
                        new Node("DefaultUserName"),
                        new Node("DefaultUserNameChanged", stamp),
                        new Node("MaintenanceHistoryDays", "365"),
                        new Node("MasterKeyChanged", stamp),
                        new Node("MasterKeyChangeRec", "-1"),
                        new Node("MasterKeyChangeForce", "-1"),
                        new Node(
                                "MemoryProtection",
                                "",
                                new Node("ProtectTitle", "False"),
                                new Node("ProtectUserName", "False"),
                                new Node("ProtectPassword", "True"),
                                new Node("ProtectURL", "False"),
                                new Node("ProtectNotes", "False")),
                        new Node("RecycleBinEnabled", "True"),
                        new Node("RecycleBinUUID", NO_ID),
                        new Node("RecycleBinChanged", stamp),
                        new Node("EntryTemplatesGroup", NO_ID),
                        new Node("EntryTemplatesGroupChanged", stamp),
                        new Node("SettingsChanged", stamp),
                        new Node("HistoryMaxItems", "10"),
                        new Node("HistoryMaxSize", "6291456"),
                        new Node("LastSelectedGroup", NO_ID),
                        new Node("LastTopVisibleGroup", NO_ID));
        Node top =
                new Node(
                        "Group",
                        "",
                        new Node("UUID", newId()),
                        new Node("Name", name),
                        new Node("Notes"),
                        new Node("IconID", "48"),
                        times(stamp),
                        new Node("IsExpanded", "True"),
                        new Node("DefaultAutoTypeSequence"),
                        new Node("EnableAutoType", "null"),
                        new Node("EnableSearching", "null"),
                        new Node("LastTopVisibleEntry", NO_ID));
        Node root = new Node("KeePassFile", "", meta, new Node("Root", "", top, new Node("DeletedObjects")));
        Shield shield = new Shield();
        shield.use();
        try {
            return new Vault(
                    KdbxFile.make(root, shield), shield, Secret.seal(shield, key.clone()));
        } finally {
            shield.release(); // the vault holds it from now on
        }
    }

    /** Reads the bytes of a database; anything else is refused before it fills the memory. */
    public static byte[] load(InputStream in) throws IOException, KdbxException {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16384];
            boolean checked = false;
            for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
                out.write(buffer, 0, n);
                if (!checked && out.size() >= KdbxFile.SIGNATURE.length) {
                    byte[] start = Arrays.copyOf(out.toByteArray(), KdbxFile.SIGNATURE.length);
                    if (!Arrays.equals(start, KdbxFile.SIGNATURE)) {
                        throw new KdbxException(Reason.NOT_KDBX, "signature");
                    }
                    checked = true;
                }
                if (out.size() > MAX_SIZE) {
                    throw new KdbxException(Reason.TOO_MUCH_MEMORY, "file size");
                }
            }
            return out.toByteArray();
        } catch (OutOfMemoryError e) {
            throw new KdbxException(Reason.TOO_MUCH_MEMORY, "file size", e);
        }
    }

    public Vault copy() {
        return new Vault(file.copy(), shield, key);
    }

    /**
     * After that nothing secret can be read any more, neither here nor in the entries that came from
     * here, unless there is still a copy.
     */
    public synchronized void forget() {
        key = null;
        if (!isForgotten) {
            isForgotten = true;
            shield.release();
        }
    }

    /** For looking only: after that the vault cannot be written or copied any more. */
    public void forgetKey() {
        key = null;
    }

    /** The key the database was opened with: a copy, to be overwritten after use. */
    public byte[] key() {
        Secret known = key;
        if (known == null) {
            throw new IllegalStateException("locked");
        }
        return known.bytes();
    }

    /** For something else that is to stay in memory as long as this. It is overwritten. */
    public Secret seal(byte[] clear) {
        return Secret.seal(shield, clear);
    }

    /**
     * A slow key made of a fast one, for what is kept in memory while the database is locked.
     *
     * @param salt 16 random bytes or more
     */
    public static byte[] stretch(byte[] key, byte[] salt) {
        byte[] none = {};
        return Argon2.hash(true, 0x13, key, salt, none, none, 3, 4, 64 << 10, 32);
    }

    /**
     * Two entries or groups with the same id, e.g. copied by a careless program, could be mistaken
     * for each other. As in KeePass the second gets another one, here always the same one.
     */
    private void separateDoubles() {
        Node root = file.root.child("Root");
        if (root != null) {
            separateDoubles(root, new HashSet<>(), new HashMap<>());
        }
    }

    /** @param next the number to go on with for an id, as all before it are taken */
    private static void separateDoubles(
            Node parent, Set<String> known, Map<String, Integer> next) {
        for (Node node : parent.children) {
            boolean isGroup = node.name.equals("Group");
            if (!isGroup && !node.name.equals("Entry")) {
                continue;
            }
            String id = node.text("UUID");
            Bytes.checkCancelled();
            String free = id;
            int number = next.getOrDefault(node.name + id, 2);
            for (; !known.add(node.name + free); number++) {
                byte[] hash = Bytes.sha256((id + " " + number).getBytes(StandardCharsets.UTF_8));
                free = Base64.getEncoder().encodeToString(Arrays.copyOf(hash, 16));
            }
            if (!free.equals(id)) {
                next.put(node.name + id, number);
                node.set("UUID", free);
                Node history = node.child("History");
                for (Node old : history == null ? List.<Node>of() : history.children) {
                    old.set("UUID", free);
                }
            }
            if (isGroup) {
                separateDoubles(node, known, next);
            }
        }
    }

    /**
     * What the password becomes before a database's own settings come in. It opens the database
     * just as well, but does not reveal the password. {@code password} is overwritten.
     *
     * @param keyFile what {@link KeyFile} reads from a key file, or null if there is none
     */
    public static byte[] key(char[] password, byte[] keyFile) {
        ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        byte[] hash = Bytes.sha256(bytes);
        try {
            return Bytes.sha256(hash, keyFile == null ? new byte[0] : keyFile);
        } finally {
            Arrays.fill(password, '\0');
            Bytes.wipe(bytes, hash, encoded.array());
        }
    }

    /** The file to write. It has been read back and compared with what was meant. */
    public byte[] encoded() throws KdbxException {
        byte[] key = key();
        byte[] bytes;
        KdbxFile again;
        try {
            bytes = file.encoded(key);
            again = readAgain(bytes, key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        if (!again.holdsTheSame(file)) {
            throw new KdbxException(Reason.VERIFICATION, "is not the same");
        }
        return bytes;
    }

    private KdbxFile readAgain(byte[] bytes, byte[] key) throws KdbxException {
        try {
            return KdbxFile.read(bytes, key, shield);
        } catch (KdbxException e) {
            throw new KdbxException(Reason.VERIFICATION, "cannot be read back", e);
        }
    }

    /** Whether this is the key the database was opened with. */
    public boolean isKey(byte[] other) {
        if (key == null) {
            return false;
        }
        byte[] mine = key();
        try {
            return MessageDigest.isEqual(mine, other);
        } finally {
            Arrays.fill(mine, (byte) 0);
        }
    }

    /** Whether a new key also brings the file to the format KDBX 4. */
    public boolean isOldFormat() {
        return !file.isVersion4();
    }

    /**
     * Whether the file has nothing that would show a change made to it without the password. From
     * the next writing on it has.
     */
    public boolean isUnproven() {
        return file.isUnproven();
    }

    /** The same for every state of a database, wherever it lies; empty if it says none. */
    public String id() {
        Node root = file.root.child("Root");
        Node top = root == null ? null : root.child("Group");
        return top == null ? "" : top.text("UUID").trim();
    }

    /** Whether a stolen copy of the file would be easier to guess at than it has to be. */
    public boolean isWeak() throws KdbxException {
        return file.isWeak();
    }

    /**
     * From now on {@link #encoded} gives a file for this key, modernised as well. If it fails, this
     * copy is of no use any more.
     */
    public void changeKey(byte[] key, Instant now) throws KdbxException {
        modernise();
        if (meta() != null) {
            meta().set("MasterKeyChanged", timestamp(now));
        }
        this.key = Secret.seal(shield, key.clone());
    }

    /**
     * Brings the file to the format KDBX 4 and a strong key derivation, for the same key. If it
     * fails, this copy is of no use any more.
     */
    public void modernise() throws KdbxException {
        List<Entry> entries = entries();
        List<Group> groups = groups();
        List<String> attachments = file.attachments();
        List<Object> states = states();
        List<Instant> dates = file.dates();
        file.modernise();
        if (!entries.equals(entries())
                || !groups.equals(groups())
                || !attachments.equals(file.attachments())
                || !states.equals(states())
                || !isSame(dates, file.dates())) {
            throw new KdbxException(Reason.VERIFICATION, "conversion");
        }
    }

    /** Strange dates, which the new format could not hold, have become today's. */
    private static boolean isSame(List<Instant> before, List<Instant> after) {
        if (before.size() != after.size()) {
            return false;
        }
        for (int i = 0; i < before.size(); i++) {
            if (before.get(i) != null && !before.get(i).equals(after.get(i))) {
                return false;
            }
        }
        return true;
    }

    /** Every entry with its history, also those in the recycle bin. */
    private List<Object> states() {
        List<Object> result = new ArrayList<>();
        Node root = file.root.child("Root");
        if (root != null) {
            collectStates(root, result);
        }
        return result;
    }

    private static void collectStates(Node node, List<Object> result) {
        if (node.name.equals("Entry")) {
            result.add(draft(node));
            result.add(String.valueOf(changed(node)));
        }
        node.children.forEach(child -> collectStates(child, result));
    }

    // ------------------------------------------------------------ looking

    private Node meta() {
        return file.root.child("Meta");
    }

    private String recycleBin() {
        String id = meta() == null ? "" : meta().text("RecycleBinUUID").trim();
        boolean off = meta() != null && meta().text("RecycleBinEnabled").equalsIgnoreCase("False");
        return id.isEmpty() || id.equals(NO_ID) || off ? null : id;
    }

    private interface Visitor {
        void visit(Node group, String path, boolean deleted);
    }

    private void walk(Visitor visitor) {
        Node root = file.root.child("Root");
        if (root != null) {
            String bin = recycleBin();
            for (Node group : root.children) {
                if (group.name.equals("Group")) {
                    walk(group, "", false, bin, visitor);
                }
            }
        }
    }

    private static void walk(
            Node group, String path, boolean inBin, String bin, Visitor visitor) {
        boolean deleted = inBin || group.text("UUID").equals(bin);
        visitor.visit(group, path, deleted);
        for (Node child : group.children) {
            if (child.name.equals("Group")) {
                String name = shortened(child.text("Name"), MAX_NAME, false);
                String longer = path.isEmpty() ? name : path + " / " + name;
                walk(child, shortened(longer, MAX_PATH, true), deleted, bin, visitor);
            }
        }
    }

    /** Nobody reads more of it, and many groups with long names in each other fill the memory. */
    private static final int MAX_NAME = 120;

    private static final int MAX_PATH = 600;

    /** @param atStart whether the beginning is left out, or else the end */
    private static String shortened(String text, int length, boolean atStart) {
        if (text.length() <= length) {
            return text;
        }
        int from = atStart ? text.length() - length : 0;
        String kept = text.substring(from, from + length);
        // Half a pair of characters at the cut would be no character at all.
        if (atStart && Character.isLowSurrogate(kept.charAt(0))) {
            kept = kept.substring(1);
        } else if (!atStart && Character.isHighSurrogate(kept.charAt(length - 1))) {
            kept = kept.substring(0, length - 1);
        }
        return atStart ? "\u2026" + kept : kept + "\u2026";
    }

    /** The groups an entry can be put into; the topmost has an empty path. */
    public List<Group> groups() {
        List<Group> result = new ArrayList<>();
        walk(
                (group, path, deleted) -> {
                    if (!deleted) {
                        result.add(new Group(group.text("UUID"), path));
                    }
                });
        return result;
    }

    /** By title; those in the recycle bin are left out. */
    public List<Entry> entries() {
        record Found(Node node, String path) {}
        List<Found> found = new ArrayList<>();
        Map<String, Node> byId = new HashMap<>();
        walk(
                (group, path, deleted) -> {
                    for (Node node : group.children) {
                        if (node.name.equals("Entry")) {
                            byId.putIfAbsent(hexId(node), node);
                            if (!deleted) {
                                found.add(new Found(node, path));
                            }
                        }
                    }
                });
        List<Entry> result = new ArrayList<>();
        int[] left = {MAX_LINKED};
        for (Found one : found) {
            Bytes.checkCancelled();
            Draft draft = draft(one.node);
            List<Extra> extras = new ArrayList<>();
            for (Extra extra : draft.extras()) {
                extras.add(new Extra(extra.name(), follow(extra.value(), byId, left), extra.hidden()));
            }
            result.add(
                    new Entry(
                            one.node.text("UUID"),
                            follow(draft.title(), byId, left),
                            follow(draft.userName(), byId, left),
                            follow(draft.password(), byId, left),
                            follow(previousPassword(one.node), byId, left),
                            follow(draft.url(), byId, left),
                            follow(draft.notes(), byId, left),
                            one.path,
                            List.copyOf(extras),
                            attachments(one.node),
                            changed(one.node)));
        }
        Collator collator = Collator.getInstance();
        result.sort((a, b) -> collator.compare(a.title(), b.title()));
        return result;
    }

    /** One that cannot be read counts as empty here; the file keeps it as it is. */
    private List<Entry.Attachment> attachments(Node entry) {
        List<Entry.Attachment> result = new ArrayList<>();
        for (Node node : entry.children) {
            if (node.name.equals("Binary")) {
                long size = 0;
                try {
                    byte[] content = file.attached(node);
                    size = content.length;
                    Arrays.fill(content, (byte) 0);
                } catch (KdbxException e) {
                    // shown with nothing in it
                }
                result.add(new Entry.Attachment(node.text("Key"), size));
            }
        }
        return List.copyOf(result);
    }

    /**
     * What is attached to an entry, by its place in {@link Entry#attachments}; to be overwritten
     * after use. Null if there is no such entry or attachment any more.
     */
    public byte[] attachment(String id, int place) throws KdbxException {
        Node entry = entry(id);
        int at = 0;
        for (Node node : entry == null ? List.<Node>of() : entry.children) {
            if (node.name.equals("Binary") && at++ == place) {
                return file.attached(node);
            }
        }
        return null;
    }

    /** As links name it; or something no link can name. */
    private static String hexId(Node entry) {
        try {
            return Bytes.hex(Base64.getMimeDecoder().decode(entry.text("UUID")));
        } catch (IllegalArgumentException e) {
            return BAD_ID;
        }
    }

    /**
     * When an entry was last changed or moved, also into the recycle bin, or the key of the
     * database changed; or null. It comes from inside the database, so unlike the file's date no
     * copying can change it.
     */
    public Instant lastChange() {
        List<Instant> dates = new ArrayList<>();
        if (meta() != null) {
            dates.add(Times.parse(meta().text("MasterKeyChanged")));
        }
        walk(
                (group, path, deleted) -> {
                    for (Node node : group.children) {
                        Node times = node.name.equals("Entry") ? node.child("Times") : null;
                        if (times != null) {
                            dates.add(Times.parse(times.text("LastModificationTime")));
                            dates.add(Times.parse(times.text("LocationChanged")));
                        }
                    }
                });
        dates.removeIf(Objects::isNull);
        return dates.isEmpty() ? null : Collections.max(dates);
    }

    private static Instant changed(Node entry) {
        Node times = entry.child("Times");
        return times == null ? null : Times.parse(times.text("LastModificationTime"));
    }

    /** Only what holds a link is decrypted to a text for that. */
    private Secret follow(Secret secret, Map<String, Node> byId, int[] left) {
        return secret.contains("{REF:")
                ? Secret.seal(shield, follow(secret.text(), byId, left))
                : secret;
    }

    private static String follow(String text, Map<String, Node> byId, int[] left) {
        Matcher matcher = REFERENCE.matcher(text);
        StringBuilder result = new StringBuilder();
        int at = 0;
        while (matcher.find()) {
            Node target = byId.get(matcher.group(2).toLowerCase(Locale.ROOT));
            String field = REFERENCED.get(matcher.group(1).toUpperCase(Locale.ROOT));
            result.append(text, at, matcher.start());
            String linked = target == null ? null : value(target, field);
            if (linked == null || linked.length() > left[0]) {
                result.append(matcher.group());
            } else {
                result.append(linked);
                left[0] -= linked.length();
            }
            at = matcher.end();
        }
        return result.append(text, at, text.length()).toString();
    }

    private static String value(Node entry, String name) {
        for (Node node : entry.children) {
            if (node.name.equals("String") && node.text("Key").equals(name)) {
                return node.text("Value");
            }
        }
        return "";
    }

    private static Secret password(Node entry) {
        for (Node node : entry.children) {
            if (node.name.equals("String") && node.text("Key").equals("Password")) {
                return node.secret("Value");
            }
        }
        return Secret.plain("");
    }

    private static Secret previousPassword(Node entry) {
        Node history = entry.child("History");
        Secret now = password(entry);
        Secret previous = Secret.plain("");
        for (Node old : history == null ? List.<Node>of() : history.children) { // oldest first
            Secret before = password(old);
            if (!before.isEmpty() && !before.equals(now)) {
                previous = before;
            }
        }
        return previous;
    }

    private static Draft draft(Node entry) {
        List<Extra> extras = new ArrayList<>();
        for (Node node : entry.children) {
            if (node.name.equals("String") && !STANDARD.contains(node.text("Key"))) {
                Node value = node.child("Value");
                boolean hidden = value != null && value.isProtected();
                extras.add(new Extra(node.text("Key"), node.secret("Value"), hidden));
            }
        }
        return new Draft(
                value(entry, "Title"),
                value(entry, "UserName"),
                password(entry),
                value(entry, "URL"),
                value(entry, "Notes"),
                extras);
    }

    /** Null if there is no such entry; one in the recycle bin counts as gone. */
    public Draft draft(String id) {
        Node entry = entry(id);
        return entry == null ? null : draft(entry);
    }

    private Node entry(String id) {
        Node group = groupOf(id);
        return group == null ? null : group.children.get(indexOf(group, id));
    }

    private Node groupOf(String id) {
        return group(node -> indexOf(node, id) >= 0);
    }

    private static int indexOf(Node group, String id) {
        for (int i = 0; i < group.children.size(); i++) {
            Node node = group.children.get(i);
            if (node.name.equals("Entry") && node.text("UUID").equals(id)) {
                return i;
            }
        }
        return -1;
    }

    /** Outside the recycle bin. */
    private Node group(Predicate<Node> wanted) {
        Node[] found = {null};
        walk(
                (group, path, deleted) -> {
                    if (found[0] == null && !deleted && wanted.test(group)) {
                        found[0] = group;
                    }
                });
        return found[0];
    }

    // ------------------------------------------------------------ changing

    /**
     * The entry's state until now goes into its history, as in other KeePass programs.
     *
     * @return false if there is no such entry
     */
    public boolean update(String id, Draft draft, Instant now) {
        Node entry = entry(id);
        if (entry == null) {
            return false;
        }
        if (draft(entry).equals(draft)) {
            return true;
        }
        Node old = entry.copy();
        old.children.removeIf(node -> node.name.equals("History"));
        write(draft, entry);
        stamp(entry, timestamp(now), "LastModificationTime", "LastAccessTime");
        Node history = entry.child("History");
        if (history == null) {
            history = new Node("History");
            entry.children.add(history);
        }
        history.children.add(old);
        int limit = historyLimit();
        while (limit >= 0 && history.children.size() > limit) {
            history.children.remove(0);
        }
        return true;
    }

    private int historyLimit() {
        try {
            return Integer.parseInt(meta().text("HistoryMaxItems").trim());
        } catch (NumberFormatException | NullPointerException e) {
            return 10;
        }
    }

    /** For an entry that is going to be added. */
    public static String newId() {
        return Base64.getEncoder().encodeToString(Bytes.random(16));
    }

    /**
     * @param id from {@link #newId}
     * @return false if there is no such group, or the entry is there already
     */
    public boolean add(String id, Draft draft, String groupId, Instant now) {
        Node group = group(node -> node.text("UUID").equals(groupId));
        if (group == null || entry(id) != null) {
            return false;
        }
        Node entry =
                new Node(
                        "Entry",
                        "",
                        new Node("UUID", id),
                        new Node("IconID", "0"),
                        times(timestamp(now)));
        write(draft, entry);
        insert(entry, group);
        return true;
    }

    /**
     * Moves the entry to the recycle bin, which is created if there is none. Nothing is ever
     * deleted for good here.
     *
     * @return false if there is no such entry or no place for it
     */
    public boolean trash(String id, Instant now) {
        String stamp = timestamp(now);
        Node from = groupOf(id);
        if (from == null) {
            return false;
        }
        Node bin = anyGroup(recycleBin());
        if (bin == null) {
            bin = switchOnRecycleBin(stamp);
        }
        if (bin == null) {
            bin = makeRecycleBin(stamp);
        }
        if (bin == null) {
            return false;
        }
        Node entry = from.children.remove(indexOf(from, id));
        stamp(entry, stamp, "LocationChanged");
        if (file.knowsPreviousGroup()) {
            entry.set("PreviousParentGroup", from.text("UUID"));
        }
        insert(entry, bin);
        return true;
    }

    private Node anyGroup(String id) {
        Node[] found = {null};
        walk(
                (group, path, deleted) -> {
                    if (found[0] == null && group.text("UUID").equals(id)) {
                        found[0] = group;
                    }
                });
        return found[0];
    }

    /** There may be one that is only out of use, so that another one would be confusing. */
    private Node switchOnRecycleBin(String stamp) {
        String id = meta() == null ? "" : meta().text("RecycleBinUUID").trim();
        Node bin = id.isEmpty() || id.equals(NO_ID) ? null : anyGroup(id);
        if (bin != null && bin != group(node -> true)) {
            meta().set("RecycleBinEnabled", "True");
            meta().set("RecycleBinChanged", stamp);
            return bin;
        }
        return null;
    }

    private Node makeRecycleBin(String stamp) {
        Node top = group(node -> true);
        if (top == null || meta() == null) {
            return null;
        }
        String id = newId();
        Node bin =
                new Node(
                        "Group",
                        "",
                        new Node("UUID", id),
                        new Node("Name", "Recycle Bin"),
                        new Node("Notes"),
                        new Node("IconID", "43"),
                        times(stamp),
                        new Node("IsExpanded", "False"),
                        new Node("EnableAutoType", "False"),
                        new Node("EnableSearching", "False"));
        top.children.add(bin);
        meta().set("RecycleBinEnabled", "True");
        meta().set("RecycleBinUUID", id);
        meta().set("RecycleBinChanged", stamp);
        return bin;
    }

    /** Entries stand before the groups in a group. */
    private static void insert(Node entry, Node group) {
        int at = 0;
        while (at < group.children.size() && !group.children.get(at).name.equals("Group")) {
            at++;
        }
        group.children.add(at, entry);
    }

    private void write(Draft draft, Node entry) {
        Node protection = meta() == null ? null : meta().child("MemoryProtection");
        boolean protects =
                protection == null || !protection.text("ProtectPassword").equalsIgnoreCase("False");
        List<Extra> fields = new ArrayList<>();
        fields.add(new Extra("Title", draft.title(), false));
        fields.add(new Extra("UserName", draft.userName(), false));
        fields.add(new Extra("Password", draft.password(), protects));
        fields.add(new Extra("URL", draft.url(), false));
        fields.add(new Extra("Notes", draft.notes(), false));
        fields.addAll(draft.extras());

        List<Node> old = new ArrayList<>(entry.children);
        old.removeIf(node -> !node.name.equals("String"));
        int at = position(entry);
        entry.children.removeIf(node -> node.name.equals("String"));
        for (Extra field : fields) {
            Node node = null;
            for (Node known : old) {
                if (known.text("Key").equals(field.name())) {
                    node = known;
                    break;
                }
            }
            boolean isStandard = STANDARD.contains(field.name());
            if (node == null
                    && (field.name().isEmpty() || (field.value().isEmpty() && !isStandard))) {
                continue;
            }
            boolean hidden = field.hidden();
            if (node == null) {
                node = new Node("String", "", new Node("Key", Node.clean(field.name())));
            } else {
                old.remove(node);
                Node value = node.child("Value");
                // Known fields stay protected or not as they were; for the user's own, the user
                // decides.
                hidden = isStandard ? value != null && value.isProtected() : hidden;
            }
            setValue(node, field.value(), hidden);
            entry.children.add(at++, node);
        }
        // What a draft cannot hold, from a careless program: nobody has asked to delete it.
        for (Node node : old) {
            String name = node.text("Key");
            if (name.isEmpty() || STANDARD.contains(name)) {
                entry.children.add(at++, node);
            }
        }
    }

    private static int position(Node entry) {
        for (int i = 0; i < entry.children.size(); i++) {
            if (entry.children.get(i).name.equals("String")) {
                return i;
            }
        }
        return entry.children.indexOf(entry.child("Times")) + 1;
    }

    private void setValue(Node field, Secret content, boolean hidden) {
        Node value = field.child("Value");
        if (value == null) {
            value = new Node("Value");
            field.children.add(value);
        }
        if (hidden) {
            value.attributes.put("Protected", "True");
            value.secret = Secret.seal(shield, content.bytes());
            value.text = "";
            return;
        }
        value.attributes.remove("Protected");
        value.secret = null;
        value.text = Node.clean(content.text());
        if (field.text("Key").equals("Password")) {
            value.seal(shield);
        }
    }

    // ------------------------------------------------------------ times

    private String timestamp(Instant now) {
        Instant second = now.truncatedTo(ChronoUnit.SECONDS);
        return file.isVersion4() ? Times.seconds(second) : second.toString();
    }

    private static Node times(String stamp) {
        return new Node(
                "Times",
                "",
                new Node("CreationTime", stamp),
                new Node("LastModificationTime", stamp),
                new Node("LastAccessTime", stamp),
                new Node("ExpiryTime", stamp),
                new Node("Expires", "False"),
                new Node("UsageCount", "0"),
                new Node("LocationChanged", stamp));
    }

    private static void stamp(Node entry, String stamp, String... names) {
        Node times = entry.child("Times");
        for (String name : times == null ? Set.<String>of() : List.of(names)) {
            times.set(name, stamp);
        }
    }
}
