package de.schliweb.keepakey.kdbx;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import de.schliweb.keepakey.kdbx.Entry.Extra;
import de.schliweb.keepakey.kdbx.KdbxException.Reason;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.stream.Collectors;
import org.junit.Before;
import org.junit.Test;

/** On databases written by other software, see tools/make_test_databases.py. */
public class VaultTest {
    private static final String PASSWORD = "Prüf-Passwort 1 €";
    private static final List<String> ALL =
            List.of(
                    "kdbx3_gzip",
                    "kdbx3_plain",
                    "kdbx4_argon2d",
                    "kdbx4_argon2id",
                    "kdbx4_chacha20",
                    "kdbx4_attachments",
                    "kdbx3_attachments");
    private static final Instant NOW = Instant.ofEpochSecond(1_700_000_000);
    private static final Shield SHIELD = new Shield();
    private static final String OUT = System.getenv("VAULT_OUT");

    @Before
    public void language() {
        Locale.setDefault(Locale.GERMANY);
    }

    private static byte[] data(String name) throws Exception {
        try (InputStream in = VaultTest.class.getResourceAsStream("/" + name + ".kdbx")) {
            return Vault.load(in);
        }
    }

    private static byte[] key(String password) {
        return Vault.key(password.toCharArray(), null);
    }

    private static Vault vault(String name) throws Exception {
        return Vault.open(data(name), key(PASSWORD));
    }

    private static <T> T last(List<T> list) {
        return list.get(list.size() - 1);
    }

    private static Vault again(Vault vault) throws Exception {
        return Vault.open(vault.encoded(), key(PASSWORD));
    }

    private static Entry entry(Vault vault, String title) {
        return vault.entries().stream().filter(e -> e.title().equals(title)).findFirst().get();
    }

    private static Reason failure(byte[] data, String password) {
        return assertThrows(KdbxException.class, () -> Vault.open(data, key(password))).reason();
    }

    private static void check(Vault vault) {
        assertEquals(
                List.of("Äpfel", "Beispiel-Shop", "Postfach", "Verweis"),
                vault.entries().stream().map(Entry::title).collect(Collectors.toList()));
        Entry shop = entry(vault, "Beispiel-Shop");
        assertEquals("erika", shop.userName());
        assertEquals("Geh€im & <sicher> \"1\"", shop.password().text());
        assertEquals("Zeile 1\nZeile 2", shop.notes());
        assertEquals("Internet", shop.path());
        Entry mail = entry(vault, "Postfach");
        assertEquals("päßwörd ✓", mail.password().text());
        assertEquals("altes Passwort", mail.previousPassword().text());
        assertEquals("", shop.previousPassword().text());
        assertEquals("Internet / E-Mail", mail.path());
        assertEquals(2, mail.extras().size());
        assertTrue(mail.extras().contains(new Extra("PIN", "4711", true)));
        assertTrue(mail.extras().contains(new Extra("Kundennummer", "K-1", false)));
        assertEquals("päßwörd ✓", entry(vault, "Verweis").password().text());
        assertEquals(
                List.of("", "Internet", "Internet / E-Mail"),
                vault.groups().stream().map(Vault.Group::path).collect(Collectors.toList()));
    }

    private static Draft with(Draft d, String password, String notes, List<Extra> extras) {
        return new Draft(d.title(), d.userName(), password, d.url(), notes, extras);
    }

    @Test
    public void reads() throws Exception {
        for (String name : ALL) {
            check(vault(name));
        }
    }

    @Test
    public void unchangedWritingKeepsEverything() throws Exception {
        for (String name : ALL) {
            Vault vault = vault(name);
            byte[] first = vault.encoded();
            byte[] second = vault.encoded();
            assertFalse("fresh keys every time", Arrays.equals(first, second));
            check(Vault.open(first, key(PASSWORD)));
            // Through several generations, down to the last unknown element.
            KdbxFile original = KdbxFile.read(data(name), key(PASSWORD), SHIELD);
            byte[] third = Vault.open(second, key(PASSWORD)).encoded();
            assertTrue(name, KdbxFile.read(third, key(PASSWORD), SHIELD).holdsTheSame(original));
        }
    }

    @Test
    public void updates() throws Exception {
        for (String name : ALL) {
            Vault vault = vault(name);
            String id = entry(vault, "Postfach").id();
            Draft before = vault.draft(id);
            List<Extra> extras = new ArrayList<>(before.extras());
            extras.removeIf(extra -> extra.name().equals("Kundennummer"));
            extras.add(new Extra("Frage", "Antwort", true));
            Vault changed = vault.copy();
            assertTrue(
                    changed.update(
                            id,
                            with(
                                    before,
                                    "neu & <besser>\r\n\t😀",
                                    "a\r\nb\tc\u0001d\ud83d",
                                    extras),
                            NOW));
            check(vault); // the copy has a life of its own

            Vault again = again(changed);
            Entry after = entry(again, "Postfach");
            assertEquals("neu & <besser>\r\n\t😀", after.password().text());
            assertEquals("line ends stay, what XML cannot hold goes", "a\r\nb\tcd", after.notes());
            assertEquals(extras, after.extras());
            assertEquals(NOW, after.changed());
            assertEquals("the link follows", after.password().text(), entry(again, "Verweis").password().text());
            assertEquals(entry(vault, "Beispiel-Shop"), entry(again, "Beispiel-Shop"));
            assertEquals(List.of("altes Passwort", "päßwörd ✓"), history(again, id));
            assertFalse(again.update("gibt es nicht", before, NOW));
        }
    }

    private static List<String> history(Vault vault, String id) throws Exception {
        Node entry = find(KdbxFile.read(vault.encoded(), key(PASSWORD), SHIELD).root, id);
        List<String> passwords = new ArrayList<>();
        for (Node old : entry.child("History").children) {
            for (Node field : old.children) {
                if (field.name.equals("String") && field.text("Key").equals("Password")) {
                    passwords.add(field.text("Value"));
                }
            }
        }
        return passwords;
    }

    private static Node root(Vault vault) throws Exception {
        return KdbxFile.read(vault.encoded(), key(PASSWORD), SHIELD).root;
    }

    private static void add(Vault vault, Draft draft, String group) {
        assertTrue(vault.add(Vault.newId(), draft, group, NOW));
    }

    private static List<Node> all(Node node, String name) {
        List<Node> found = new ArrayList<>();
        if (node.name.equals(name)) {
            found.add(node);
        }
        node.children.forEach(child -> found.addAll(all(child, name)));
        return found;
    }

    /** With something another program might have written. */
    private static Vault odd(String name, java.util.function.Consumer<KdbxFile> change)
            throws Exception {
        KdbxFile file = KdbxFile.read(data(name), key(PASSWORD), SHIELD);
        change.accept(file);
        return Vault.open(file.encoded(key(PASSWORD)), key(PASSWORD));
    }

    @Test
    public void datesOfOtherPrograms() throws Exception {
        for (String date :
                List.of(
                        "2020-01-02T03:04:05.987Z",
                        "2020-01-02T03:04:05",
                        "2020-01-02T05:04:05+02:00",
                        "2020-01-02T03:04:05Z")) {
            Vault vault =
                    odd(
                            "kdbx3_gzip",
                            file ->
                                    all(file.root, "Times")
                                            .forEach(
                                                    times -> {
                                                        times.set("LastModificationTime", date);
                                                        times.set("ExpiryTime", date);
                                                    }));
            vault.changeKey(key(PASSWORD), NOW);
            for (Node times : all(root(vault), "Times")) {
                for (String name : List.of("LastModificationTime", "ExpiryTime")) {
                    assertEquals(
                            date,
                            Instant.parse("2020-01-02T03:04:05Z"),
                            Times.parse(times.text(name)));
                }
            }
        }
        Vault strange =
                odd(
                        "kdbx3_gzip",
                        file -> all(file.root, "ExpiryTime").forEach(node -> node.text = "bald"));
        strange.changeKey(key(PASSWORD), NOW); // no reason not to
        check(again(strange));
    }

    @Test
    public void twoEntriesWithTheSameId() throws Exception {
        for (int round = 0; round < 2; round++) {
            Vault vault =
                    odd(
                            "kdbx4_argon2d",
                            file -> {
                                Node group = all(file.root, "Group").get(1);
                                Node twin = all(file.root, "Entry").get(0).copy();
                                for (Node field : twin.children) {
                                    if (field.text("Key").equals("Title")) {
                                        field.set("Value", "Zwilling");
                                    }
                                }
                                group.children.add(0, twin);
                            });
            assertEquals(5, vault.entries().stream().map(Entry::id).distinct().count());
            String id = entry(vault, "Zwilling").id();
            assertEquals("Zwilling", vault.draft(id).title());
            assertEquals("the same one every time", id, entry(again(vault), "Zwilling").id());
            assertTrue(vault.trash(id, NOW));
            check(again(vault));
        }
    }

    @Test
    public void anUnreadableIdIsNoObstacle() throws Exception {
        Vault vault =
                odd("kdbx4_argon2d", file -> last(all(file.root, "Entry")).set("UUID", "!"));
        assertEquals(4, vault.entries().size());
    }

    /** Switched off, it is taken again instead of adding a second one. */
    @Test
    public void aSwitchedOffRecycleBin() throws Exception {
        Vault vault =
                odd(
                        "kdbx4_odd",
                        file -> file.root.child("Meta").set("RecycleBinEnabled", "False"));
        int groups = all(root(vault), "Group").size();
        String id = entry(vault, "Zum Papierkorb").id();
        assertTrue(vault.trash(id, NOW));
        assertEquals(groups, all(root(vault), "Group").size());
        assertNull(vault.draft(id));
    }

    @Test
    public void remembersTheGroupBeforeTheRecycleBin() throws Exception {
        for (String name : ALL) {
            byte[] data = data(name);
            Vault vault = vault(name);
            String id = entry(vault, "Postfach").id();
            String group = last(vault.groups()).id();
            vault.trash(id, NOW);
            boolean isKnown = data[10] == 4 && data[8] == 1;
            assertEquals(name, isKnown ? group : "", find(root(vault), id).text("PreviousParentGroup"));
        }
    }

    @Test
    public void knowsWeakKeyDerivations() throws Exception {
        for (String name : ALL) {
            Vault vault = vault(name);
            if (name.startsWith("kdbx3")) {
                assertTrue(name, vault.isWeak());
            }
            vault.changeKey(key("völlig neues Passwort"), NOW);
            assertFalse(name, vault.isWeak());
        }
    }

    @Test
    public void aNewDatabaseIsAStrongOneThatCanBeUsed() throws Exception {
        Vault made = Vault.create("Neu & <schön>", key(PASSWORD), NOW);
        Vault vault = again(made);
        assertTrue(vault.entries().isEmpty());
        assertEquals(1, vault.groups().size());
        assertFalse(vault.isWeak() || vault.isOldFormat() || vault.isUnproven());
        assertFalse(vault.id().isEmpty());
        assertFalse(vault.id().equals(Vault.create("", key(PASSWORD), NOW).id()));
        String id = Vault.newId();
        Draft draft = new Draft("Eins", "ich", Secret.plain("geheim"), "", "", List.of());
        assertTrue(vault.add(id, draft, vault.groups().get(0).id(), NOW));
        vault = again(vault);
        assertEquals("geheim", vault.entries().get(0).password().text());
        assertTrue(vault.trash(vault.entries().get(0).id(), NOW));
        vault = again(vault);
        assertTrue(vault.entries().isEmpty());
        assertEquals("without the recycle bin", 1, vault.groups().size());
        KdbxException e =
                assertThrows(
                        KdbxException.class, () -> Vault.open(made.encoded(), key("falsch")));
        assertEquals(KdbxException.Reason.WRONG_PASSWORD, e.reason());
    }

    private static KdbxFile.Variants argon2(boolean id, long mebibytes, long passes) {
        KdbxFile.Variants kdf = new KdbxFile.Variants();
        String name = id ? "9e298b1956db4773b23dfc3ec6f0a1e6" : "ef636ddf8c29444b91f7a9a403e30a0c";
        kdf.add(0x42, "$UUID", Bytes.fromHex(name));
        kdf.add(0x05, "M", Bytes.le64(mebibytes << 20));
        kdf.add(0x05, "I", Bytes.le64(passes));
        return kdf;
    }

    /** A new password must not make the guessing easier than it was. */
    @Test
    public void strongSettingsNeverBecomeWeaker() {
        long[][] all = { // memory and passes before, and after
            {2048, 1, 2048, 1},
            {1024, 2, 1024, 2},
            {512, 1, 512, 1},
            {64, 3, 64, 3},
            {64, 2, 64, 3},
            {16, 1, 64, 3},
            {16, 10, 64, 3},
            {16, 100, 64, 25},
            {1, 500, 64, 8},
            {1, 9000, 64, 141},
            {128, 1, 128, 3},
        };
        for (long[] one : all) {
            for (boolean id : new boolean[] {true, false}) {
                KdbxFile.Variants kdf = KdbxFile.modern(argon2(id, one[0], one[1]));
                assertArrayEquals(argon2(true, 0, 0).need("$UUID"), kdf.need("$UUID"));
                assertArrayEquals(Arrays.toString(one), Bytes.le64(one[2] << 20), kdf.need("M"));
                assertArrayEquals(Arrays.toString(one), Bytes.le64(one[3]), kdf.need("I"));
                assertTrue(KdbxFile.isStrong(kdf));
            }
        }
    }

    /** Nothing a database with the right password holds may keep the app busy for good. */
    @Test(timeout = 60_000)
    public void hostileContentIsDealtWithQuickly() throws Exception {
        Vault twins =
                odd(
                        "kdbx4_argon2d",
                        file -> {
                            Node group = all(file.root, "Group").get(1);
                            for (int i = 0; i < 50_000; i++) {
                                group.children.add(new Node("Entry", "", new Node("UUID", "AA==")));
                            }
                        });
        assertEquals(50_004, twins.entries().stream().map(Entry::id).distinct().count());

        Vault date =
                odd(
                        "kdbx4_argon2d",
                        file ->
                                all(file.root, "LastModificationTime")
                                        .forEach(node -> node.text = "1-" + "T".repeat(400_000)));
        assertEquals(4, date.entries().size());

        Vault links =
                odd(
                        "kdbx4_argon2d",
                        file -> {
                            Node entry = all(file.root, "Entry").get(0);
                            String id = Bytes.hex(new byte[16]);
                            entry.set("UUID", "AAAAAAAAAAAAAAAAAAAAAA==");
                            String link = "{REF:N@I:" + id + "}";
                            for (Node field : entry.children) {
                                if (field.text("Key").equals("Notes")) {
                                    field.set("Value", link.repeat(20_000));
                                }
                            }
                        });
        long length = links.entries().stream().mapToLong(entry -> entry.notes().length()).max().getAsLong();
        assertTrue("" + length, length < 10_000_000);
    }

    @Test
    public void tooDeepIsDamaged() {
        String xml = "<KeePassFile>" + "<Group>".repeat(50_000) + "</Group>".repeat(50_000)
                + "</KeePassFile>";
        byte[] bytes = xml.getBytes(StandardCharsets.UTF_8);
        assertEquals(
                Reason.DAMAGED,
                assertThrows(KdbxException.class, () -> Node.parse(bytes, 0, null, SHIELD)).reason());
    }

    /** What an editor cannot show must not be gone after a change of something else. */
    @Test
    public void strangeFieldsSurviveAChange() throws Exception {
        Vault vault =
                odd(
                        "kdbx4_argon2d",
                        file -> {
                            Node entry = all(file.root, "Entry").get(0);
                            for (String name : List.of("Title", "", "")) {
                                entry.children.add(
                                        new Node(
                                                "String",
                                                "",
                                                new Node("Key", name),
                                                new Node("Value", "übrig " + name)));
                            }
                        });
        for (Entry entry : vault.entries()) {
            Node before = find(root(vault), entry.id());
            List<String> fields = fields(before);
            Draft draft = vault.draft(entry.id());
            // As an editor gives it back that leaves out what has no name.
            List<Extra> named = new ArrayList<>(draft.extras());
            named.removeIf(extra -> extra.name().isEmpty());
            vault.update(entry.id(), with(draft, "neu", "neu", named), NOW);
            for (String still : fields(find(root(vault), entry.id()))) {
                fields.remove(still);
            }
            assertEquals(List.of(), fields);
        }
    }

    private static List<String> fields(Node entry) {
        return all(entry, "String").stream()
                .filter(node -> entry.children.contains(node))
                .map(node -> node.text("Key"))
                .collect(Collectors.toCollection(ArrayList::new));
    }

    /** In KDBX 3.1 only a hash inside shows a change of the header. */
    @Test
    public void aMissingHeaderHashIsToldAndAdded() throws Exception {
        for (String name : List.of("kdbx3_gzip", "kdbx3_plain")) {
            KdbxFile file = KdbxFile.read(data(name), key(PASSWORD), SHIELD);
            assertFalse(file.isUnproven());
            file.root.child("Meta").children.removeIf(node -> node.name.equals("HeaderHash"));
            assertTrue(file.isUnproven());
            byte[] written = file.encoded(key(PASSWORD));
            assertFalse(KdbxFile.read(written, key(PASSWORD), SHIELD).isUnproven());
        }
        assertFalse(vault("kdbx4_argon2d").isUnproven());
    }

    @Test
    public void everyStateHasTheSameId() throws Exception {
        Vault vault = vault("kdbx4_argon2d");
        String id = vault.id();
        assertFalse(id.isEmpty());
        vault.trash(entry(vault, "Äpfel").id(), NOW);
        assertEquals(id, again(vault).id());
    }

    @Test
    public void misleadingSignsAreShown() {
        assertEquals("a\uFFFDb\uFFFDc", Entry.oneLine("a\u202Eb\nc"));
        assertEquals("Ähre 👩‍💻", Entry.oneLine("Ähre 👩‍💻"));
        // Invisible ones, which would make two different texts look the same.
        for (String sign :
                List.of(
                        "\u200C", "\u200D", "\u180E", "\u2061", "\u2064", "\u034F", "\u115F",
                        "\u3164", "\uFFF9", "\u206A", "\uFE0F", "\uDB40\uDC01", "\uDB40\uDC41")) {
            assertEquals("pay\uFFFDpal", Entry.oneLine("pay" + sign + "pal"));
            assertEquals("\uFFFDpaypal", Entry.oneLine(sign + "paypal"));
            assertEquals("paypal\uFFFD", Entry.oneLine("paypal" + sign));
        }
        // And where the same ones are part of the writing.
        for (String text :
                List.of(
                        "می\u200Cخواهم", // Persian
                        "क्\u200Dष", // Hindi
                        "\uD83C\uDFF4\uDB40\uDC67\uDB40\uDC62\uDB40\uDC65\uDB40\uDC6E\uDB40\uDC67\uDB40\uDC7F", // the flag of England
                        "1\uFE0F\u20E3 ❤\uFE0F",
                        "👨‍👩‍👧 👍🏽")) {
            assertEquals(text, Entry.oneLine(text));
        }
    }

    /** Whoever can put a file in the database's place could make an old one look unknown. */
    @Test
    public void nothingMayFollowTheEnd() throws Exception {
        for (String name : List.of("kdbx4_argon2id", "kdbx4_chacha20", "kdbx4_attachments")) {
            byte[] data = data(name);
            for (int more : new int[] {1, 16, 100}) {
                assertEquals(name, Reason.DAMAGED, failure(Arrays.copyOf(data, data.length + more), PASSWORD));
            }
            byte[] written = vault(name).encoded();
            assertEquals(Reason.DAMAGED, failure(Arrays.copyOf(written, written.length + 1), PASSWORD));
        }
        // The older format proves less, but its end repeated must not open either.
        for (String name : List.of("kdbx3_gzip", "kdbx3_plain", "kdbx3_attachments")) {
            byte[] data = data(name);
            for (int blocks : new int[] {1, 2, 3}) {
                byte[] longer = Arrays.copyOf(data, data.length + 16 * blocks);
                System.arraycopy(data, data.length - 16 * blocks, longer, data.length, 16 * blocks);
                assertEquals(name, Reason.DAMAGED, failure(longer, PASSWORD));
            }
        }
    }

    private static KdbxFile.Variants aes(long rounds) {
        KdbxFile.Variants kdf = new KdbxFile.Variants();
        kdf.add(0x42, "$UUID", Bytes.fromHex("c9d9f39a628a4460bf740d08c18a4fea"));
        kdf.add(0x05, "R", Bytes.le64(rounds));
        kdf.add(0x42, "S", new byte[32]);
        return kdf;
    }

    /** Very many rounds of AES took long, also for who guesses; that must stay so. */
    @Test
    public void manyRoundsOfAesBecomeManyPasses() throws Exception {
        long[][] all = { // rounds before, passes after
            {0, 3}, {6000, 3}, {60_000, 3}, {3_000_000, 3}, {3_000_001, 4}, {100_000_000, 100},
            {1_000_000_000, 256}, {-1, 3}, {Long.MAX_VALUE, 256},
        };
        for (long[] one : all) {
            KdbxFile.Variants kdf = KdbxFile.modern(aes(one[0]));
            assertArrayEquals(Arrays.toString(one), Bytes.le64(64 << 20), kdf.need("M"));
            assertArrayEquals(Arrays.toString(one), Bytes.le64(one[1]), kdf.need("I"));
            assertTrue(KdbxFile.isStrong(kdf));
        }
        // What the app writes must be something it reads: the most passes, with the least memory.
        Vault made = Vault.create("x", key(PASSWORD), NOW);
        assertEquals(0, again(made).entries().size());
    }

    @Test
    public void aKeyFileWithADocumentTypeIsNoXml() throws Exception {
        String made = new String(KeyFile.make(), StandardCharsets.UTF_8);
        String start = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n";
        assertTrue(made.startsWith(start));
        for (String type :
                List.of(
                        "<!DOCTYPE KeyFile>",
                        "<!DOCTYPE KeyFile SYSTEM \"file:///etc/hosts\">",
                        "<!DOCTYPE KeyFile [<!ENTITY a \"AAAA\"><!ENTITY b \"&a;&a;&a;\">]>")) {
            byte[] file = (start + type + made.substring(start.length())).getBytes(StandardCharsets.UTF_8);
            assertArrayEquals(type, Bytes.sha256(file), KeyFile.key(file)); // as any other file
        }
        // Many laughs in few bytes: it must neither take long nor much memory.
        StringBuilder bomb = new StringBuilder(start + "<!DOCTYPE KeyFile [<!ENTITY a0 \"AAAAAAAAAA\">");
        for (int i = 1; i < 12; i++) {
            bomb.append("<!ENTITY a").append(i).append(" \"");
            for (int j = 0; j < 10; j++) {
                bomb.append("&a").append(i - 1).append(';');
            }
            bomb.append("\">");
        }
        bomb.append("]><KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>&a11;</Data></Key></KeyFile>");
        byte[] file = bomb.toString().getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(Bytes.sha256(file), KeyFile.key(file));
    }

    /** A small file with long names of groups in each other filled the memory. */
    @Test
    public void longNamesOfGroupsAreShortened() throws Exception {
        KdbxFile file = KdbxFile.read(data("kdbx4_argon2id"), key(PASSWORD), SHIELD);
        Node group = file.root.child("Root").child("Group");
        String name = "\uD83D\uDE00".repeat(10_000);
        for (int i = 0; i < 150; i++) {
            Node inner = new Node("Group", "", new Node("UUID", Vault.newId()), new Node("Name", name));
            group.children.add(inner);
            group = inner;
        }
        Vault vault = Vault.open(file.encoded(key(PASSWORD)), key(PASSWORD));
        check(vault.groups().size() == 153, "groups");
        for (Vault.Group one : vault.groups()) {
            assertTrue(one.path().length() <= 601);
            assertEquals(one.path(), Entry.oneLine(one.path())); // no half characters
        }
        assertEquals(4, vault.entries().size());
        assertTrue(vault.lastChange().isAfter(NOW));
        assertEquals(153, again(vault).groups().size());
    }

    private static void check(boolean condition, String what) {
        assertTrue(what, condition);
    }

    @Test
    public void aLineFeedInAnAttributeStays() throws Exception {
        Node node = new Node("KeePassFile", "x");
        node.attributes.put("A", "a\nb\tc\rd \"e\" <f>");
        Node read = Node.parse(node.xml(null), 0, null, SHIELD);
        assertEquals(node.attributes, read.attributes);
        assertTrue(node.same(read));
    }

    /** The date both apps tell older states by. */
    @Test
    public void aNewKeyIsAChange() throws Exception {
        Vault vault = vault("kdbx4_argon2id");
        Instant later = vault.lastChange().plusSeconds(3600);
        vault.changeKey(key("anderes"), later);
        assertEquals(later, Vault.open(vault.encoded(), key("anderes")).lastChange());
        assertEquals(NOW, Vault.create("x", key(PASSWORD), NOW).lastChange());
    }

    /** Whatever is changed in a file, there is an answer and no other exception. */
    @Test
    public void brokenContentNeverEndsTheApp() throws Exception {
        Random random = new Random(1);
        byte[] key = key(PASSWORD);
        for (String name : List.of("kdbx4_argon2d", "kdbx3_gzip")) {
            for (int round = 0; round < 60; round++) {
                KdbxFile file = KdbxFile.read(data(name), key, SHIELD);
                List<Node> nodes = new ArrayList<>();
                collect(file.root, nodes);
                for (int i = 0; i < 5; i++) {
                    Node node = nodes.get(random.nextInt(nodes.size()));
                    switch (random.nextInt(4)) {
                        case 0 -> node.children.clear();
                        case 1 -> node.text = "\uFFFD-T+".repeat(random.nextInt(9));
                        case 2 -> node.attributes.put("Protected", "True");
                        default -> node.children.addAll(node.copy().children);
                    }
                }
                try {
                    Vault vault = Vault.open(file.encoded(key), key);
                    for (Entry entry : vault.entries()) {
                        Draft draft = vault.draft(entry.id());
                        vault.update(entry.id(), with(draft, "x", "y", draft.extras()), NOW);
                    }
                    vault.lastChange();
                    vault.encoded();
                    vault.changeKey(key, NOW);
                    vault.encoded();
                } catch (KdbxException e) {
                    // an answer as well
                }
            }
        }
    }

    private static void collect(Node node, List<Node> all) {
        all.add(node);
        node.children.forEach(child -> collect(child, all));
    }

    /** A hostile file could otherwise keep the computer busy for days. */
    @Test
    public void excessiveKeyDerivationsAreRefused() throws Exception {
        byte[] good = data("kdbx4_argon2d");
        for (Object[] one :
                new Object[][] {
                    {"I", Bytes.le64(1L << 30)},
                    {"P", Bytes.le32(65)},
                    {"M", Bytes.le64(4L << 30)},
                }) {
            byte[] name = ((String) one[0]).getBytes(StandardCharsets.US_ASCII);
            byte[] value = (byte[]) one[1];
            byte[] bad = good.clone();
            byte[] mark = Bytes.join(Bytes.le32(1), name, Bytes.le32(value.length));
            int at = 0;
            while (!Arrays.equals(mark, Arrays.copyOfRange(bad, at, at + mark.length))) {
                at++;
            }
            System.arraycopy(value, 0, bad, at + mark.length, value.length);
            int end = 12;
            while (bad[end] != 0) {
                end += 5 + java.nio.ByteBuffer.wrap(bad, end + 1, 4)
                        .order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt();
            }
            end += 5 + bad[end + 1];
            byte[] hash = Bytes.sha256(Arrays.copyOf(bad, end));
            System.arraycopy(hash, 0, bad, end, 32);
            assertEquals((String) one[0], Reason.UNSUPPORTED, failure(bad, PASSWORD));
        }
    }

    @Test
    public void secretsAreOnlyReadableWhileOpen() throws Exception {
        Vault vault = vault("kdbx4_argon2d");
        Entry mail = entry(vault, "Postfach");
        Entry same = entry(vault("kdbx4_argon2d"), "Postfach");
        assertEquals(mail, same);
        assertEquals(mail.password(), Secret.plain("päßwörd ✓"));
        assertNotEquals(mail.password(), Secret.plain("päßwörd ✗"));
        Draft typed = vault.draft(mail.id()).plain();
        assertEquals(typed, vault.draft(mail.id()));
        Vault copy = vault.copy();
        vault.forget();
        vault.forget(); // counts once
        assertEquals("päßwörd ✓", mail.password().text());
        copy.forget();
        assertThrows(IllegalStateException.class, () -> mail.password().text());
        assertThrows(IllegalStateException.class, copy::encoded);
        assertNotEquals(mail, same);
        assertEquals(mail, mail);
        assertEquals("päßwörd ✓", typed.password().text());
    }

    @Test
    public void everythingSecretIsSealed() throws Exception {
        for (String name : List.of("kdbx4_argon2d", "kdbx3_attachments")) {
            Node root = KdbxFile.read(data(name), key(PASSWORD), SHIELD).root;
            assertSealed(root);
        }
        // Also what another program has written without protection; and it stays that way there.
        String xml =
                "<KeePassFile><String><Key>Password</Key><Value>a&amp;b</Value></String>"
                        + "<String><Key>URL</Key><Value>c</Value></String></KeePassFile>";
        Node root = Node.parse(xml.getBytes(StandardCharsets.UTF_8), 0, null, SHIELD);
        assertSealed(root);
        assertEquals("a&b", root.child("String").child("Value").secret.text());
        assertEquals("a&b", root.child("String").text("Value"));
        String written = new String(root.xml(null), StandardCharsets.UTF_8);
        assertTrue(written, written.endsWith(xml));
    }

    private static void assertSealed(Node node) {
        Node value = node.child("Value");
        boolean isPassword = node.name.equals("String") && node.text("Key").equals("Password");
        if (value != null && (isPassword || value.isProtected() || node.name.equals("Binary"))) {
            assertEquals("", value.text);
        }
        node.children.forEach(VaultTest::assertSealed);
    }

    @Test
    public void aCopyHasItsOwnKey() throws Exception {
        Vault vault = vault("kdbx4_argon2d");
        Vault copy = vault.copy();
        vault.forget();
        assertFalse(vault.isKey(key(PASSWORD)));
        check(again(copy));
    }

    private static Node find(Node node, String id) {
        if (node.name.equals("Entry") && node.text("UUID").equals(id)) {
            return node;
        }
        for (Node child : node.children) {
            Node found = find(child, id);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    @Test
    public void historyIsLimitedAndOnlyForChanges() throws Exception {
        Vault vault = vault("kdbx4_argon2d");
        String mail = entry(vault, "Postfach").id();
        vault.update(mail, vault.draft(mail), NOW);
        assertEquals(List.of("altes Passwort"), history(vault, mail));
        String id = entry(vault, "Beispiel-Shop").id();
        for (int i = 0; i < 15; i++) {
            vault.update(id, with(vault.draft(id), "" + i, "", List.of()), NOW);
        }
        assertEquals(
                List.of("4", "5", "6", "7", "8", "9", "10", "11", "12", "13"), history(vault, id));
    }

    @Test
    public void aLinkStaysALinkWhenAnotherFieldChanges() throws Exception {
        Vault vault = vault("kdbx4_argon2d");
        String id = entry(vault, "Verweis").id();
        Draft draft = vault.draft(id);
        assertTrue(draft.password().text().startsWith("{REF:P@I:"));
        vault.update(id, with(draft, draft.password().text(), "x", draft.extras()), NOW);
        assertEquals(draft.password(), vault.draft(id).password());
    }

    @Test
    public void addsAndTrashes() throws Exception {
        for (String name : ALL) {
            Vault vault = vault(name);
            Draft draft = new Draft("Neu", "", "geheim", "", "", List.of());
            String from = last(vault.groups()).id();
            String id = Vault.newId();
            assertTrue(vault.add(id, draft, from, NOW));
            assertFalse("only once", vault.add(id, draft, from, NOW));
            vault = again(vault);
            assertEquals("Internet / E-Mail", entry(vault, "Neu").path());
            assertEquals("geheim", entry(vault, "Neu").password().text());
            assertTrue(vault.trash(id, NOW));
            vault = again(vault);
            check(vault);
            Node entry = find(root(vault), id);
            assertEquals("in the recycle bin", "geheim", entry.children.stream()
                    .filter(n -> n.name.equals("String") && n.text("Key").equals("Password"))
                    .findFirst().get().text("Value"));
            // There it cannot be changed by mistake.
            assertNull(vault.draft(id));
            assertFalse(vault.update(id, draft, NOW));
            assertFalse(vault.trash(id, NOW));
        }
    }

    @Test
    public void wrongPassword() throws Exception {
        for (String name : ALL) {
            Reason expected =
                    name.startsWith("kdbx3")
                            ? Reason.WRONG_PASSWORD_OR_DAMAGED
                            : Reason.WRONG_PASSWORD;
            assertEquals(name, expected, failure(data(name), "falsch"));
        }
    }

    @Test
    public void notADatabase() {
        assertEquals(Reason.NOT_KDBX, failure(new byte[0], PASSWORD));
        assertEquals(Reason.NOT_KDBX, failure("Titel;Passwort;Adresse".getBytes(), PASSWORD));
    }

    /** Wherever a file is cut off or changed, there is an error and never a result or a crash. */
    @Test
    public void damagedFilesAreRefused() throws Exception {
        byte[] good = data("kdbx4_argon2d");
        for (int length = 0; length < good.length; length += 7) {
            failure(Arrays.copyOf(good, length), PASSWORD);
        }
        for (int i = 8; i < good.length; i += 5) {
            byte[] bad = good.clone();
            bad[i] ^= 0x10;
            failure(bad, PASSWORD);
        }
    }

    /** Cut off by an interrupted copy, also the old format must not blame the password. */
    @Test
    public void cutOffIsNotAWrongPassword() throws Exception {
        for (String name : List.of("kdbx3_gzip", "kdbx3_plain")) {
            byte[] good = data(name);
            for (int length = 12; length < good.length; length += 13) {
                assertEquals(name, Reason.DAMAGED, failure(Arrays.copyOf(good, length), PASSWORD));
            }
        }
    }

    /** In the old format only the hash inside protects the header, e.g. the passwords' key. */
    @Test
    public void aChangedHeaderIsRefused() throws Exception {
        byte[] good = data("kdbx3_gzip");
        int end = 12;
        while (good[end] != 0) {
            end += 3 + (good[end + 1] & 0xff);
        }
        for (int i = 8; i < end + 7; i++) {
            if (i != 10) {
                byte[] bad = good.clone();
                bad[i] ^= 1;
                failure(bad, PASSWORD);
            }
        }
    }

    @Test
    public void linksIntoTheRecycleBinAndFieldsWithoutValue() throws Exception {
        Vault vault = vault("kdbx4_odd");
        Entry entry = entry(vault, "Zum Papierkorb");
        assertEquals("weg", entry.password().text());
        Draft draft = vault.draft(entry.id());
        Extra empty = draft.extras().get(0);
        Extra full = new Extra(empty.name(), "voll", empty.hidden());
        vault.update(entry.id(), with(draft, draft.password().text(), "", List.of(full)), NOW);
        assertEquals(List.of(full), entry(again(vault), "Zum Papierkorb").extras());
    }

    @Test
    public void attachmentsAreNamedAndHandedOut() throws Exception {
        byte[] large = new byte[256 * 20];
        for (int i = 0; i < large.length; i++) {
            large[i] = (byte) i;
        }
        for (String name : List.of("kdbx4_attachments", "kdbx3_attachments")) {
            Vault modern = vault(name);
            modern.modernise();
            for (Vault vault : List.of(vault(name), again(vault(name)), again(modern))) {
                Entry entry = entry(vault, "Postfach");
                Map<String, byte[]> found = new HashMap<>();
                for (int i = 0; i < entry.attachments().size(); i++) {
                    Entry.Attachment one = entry.attachments().get(i);
                    byte[] content = vault.attachment(entry.id(), i);
                    assertEquals(name + " " + one.name(), one.size(), content.length);
                    found.put(one.name(), content);
                }
                // what an old state of the entry has attached is not the entry's
                assertEquals(name, name.startsWith("kdbx3") ? 3 : 2, found.size());
                assertArrayEquals(name, large, found.get("daten.bin"));
                assertEquals(name, "Schlüssel", new String(found.get("notiz.txt"), StandardCharsets.UTF_8));
                if (name.startsWith("kdbx3")) {
                    assertEquals("innen", new String(found.get("innen.txt"), StandardCharsets.UTF_8));
                }
                assertNull(vault.attachment(entry.id(), found.size()));
                assertNull(vault.attachment(entry.id(), -1));
                assertNull(vault.attachment("nichts", 0));
                long others = vault.entries().stream().filter(e -> !e.attachments().isEmpty()).count();
                assertEquals(name, 1, others);
            }
        }
    }

    @Test
    public void changesTheKey() throws Exception {
        for (String name : ALL) {
            Vault original = vault(name);
            Vault vault = original.copy();
            List<String> attachments = KdbxFile.read(data(name), key(PASSWORD), SHIELD).attachments();
            int expected = name.equals("kdbx3_attachments") ? 4 : name.equals("kdbx4_attachments") ? 2 : 0;
            assertEquals(name, expected, attachments.size());
            assertTrue(vault.isKey(key(PASSWORD)) && !vault.isKey(key("falsch")));
            assertEquals(name.startsWith("kdbx3"), vault.isOldFormat());
            byte[] key = key("völlig neues Passwort");
            vault.changeKey(key, NOW);
            byte[] data = vault.encoded();

            assertEquals(Reason.WRONG_PASSWORD, failure(data, PASSWORD));
            Vault again = Vault.open(data, key);
            check(again);
            assertEquals(original.entries(), again.entries());
            assertFalse(again.isOldFormat());
            KdbxFile file = KdbxFile.read(data, key, SHIELD);
            assertEquals(attachments, file.attachments());
            String changed = file.root.child("Meta").text("MasterKeyChanged");
            assertEquals(NOW, Times.parse(changed));
            save("neu_" + name + ".kdbx", data);
        }
    }

    @Test
    public void keyFiles() throws Exception {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) i;
        }
        assertArrayEquals(key, KeyFile.key(key));
        assertArrayEquals(
                key, KeyFile.key(Bytes.hex(key).getBytes(StandardCharsets.US_ASCII)));
        Vault vault = Vault.open(data("kdbx4_keyfile"), Vault.key(PASSWORD.toCharArray(), key));
        check(vault);
        assertEquals(Reason.WRONG_PASSWORD, failure(data("kdbx4_keyfile"), PASSWORD));

        byte[] made = KeyFile.make();
        assertEquals(32, KeyFile.key(made).length);
        assertFalse(Arrays.equals(made, KeyFile.make()));
        byte[] both = Vault.key(PASSWORD.toCharArray(), KeyFile.key(made));
        vault.changeKey(both, NOW);
        check(Vault.open(vault.encoded(), both));
        save("mit_datei.kdbx", vault.encoded());
        save("datei.keyx", made);
    }

    @Test
    public void thePasswordIsOverwritten() {
        char[] password = PASSWORD.toCharArray();
        Vault.key(password, null);
        assertEquals("\0".repeat(PASSWORD.length()), new String(password));
    }

    @Test
    public void canBeCancelled() throws Exception {
        byte[] data = data("kdbx4_argon2d");
        byte[] key = key(PASSWORD);
        Thread.currentThread().interrupt();
        try {
            assertThrows(CancellationException.class, () -> Vault.open(data, key));
        } finally {
            Thread.interrupted();
        }
    }

    /** The parser's limits must not stand in the way of a large database. */
    @Test
    public void largeDatabases() throws Exception {
        Vault vault = vault("kdbx4_argon2d");
        String group = vault.groups().get(0).id();
        for (int i = 0; i < 5000; i++) {
            add(vault, new Draft("Eintrag " + i, "u", "p" + i, "", "n".repeat(400), List.of()), group);
        }
        add(vault, new Draft("Groß", "", "", "", "Ä".repeat(20_000_000), List.of()), group);
        add(vault, new Draft("Zeichen", "", "", "", "&<>\r\t".repeat(200_000), List.of()), group);
        assertEquals(5006, again(vault).entries().size());
    }

    @Test
    public void mergesWhatBothHaveChanged() {
        Extra pin = new Extra("PIN", "1", true);
        Draft before = new Draft("T", "u", "p", "", "n", List.of(pin, new Extra("A", "a", false)));
        Draft typed = new Draft("T", "u", "mein", "", "n2", List.of(pin));
        Draft theirs =
                new Draft(
                        "T neu",
                        "u",
                        "ihr",
                        "",
                        "n",
                        List.of(
                                new Extra("PIN", "2", true),
                                new Extra("A", "b", false),
                                new Extra("N", "x", false)));
        Draft.Merged merged = Draft.merge(before, typed, theirs);
        assertEquals(List.of("Password", "A"), merged.conflicts());
        assertEquals(
                new Draft("T neu", "u", "mein", "", "n2", theirs.extras()), merged.draft());
    }

    /** For a look with other software: writes changed databases into the folder $VAULT_OUT. */
    private static void save(String name, byte[] data) throws Exception {
        if (OUT != null) {
            Files.write(Path.of(OUT, name), data);
        }
    }

    @Test
    public void writesForOthers() throws Exception {
        for (String name : ALL) {
            Vault vault = vault(name);
            String id = entry(vault, "Postfach").id();
            Draft draft = vault.draft(id);
            List<Extra> extras = new ArrayList<>(draft.extras());
            extras.add(new Extra("Geheimfrage", "Hund", true));
            vault.update(id, with(draft, "geändert & <neu> 😀", draft.notes(), extras), NOW);
            Draft added = new Draft("Vom PC", "", "pc", "", "", List.of());
            add(vault, added, vault.groups().get(1).id());
            vault.trash(entry(vault, "Äpfel").id(), NOW);
            save(name + ".kdbx", vault.encoded());
        }
    }

    @Test
    public void lastChange() throws Exception {
        for (String name : ALL) {
            Vault vault = vault(name);
            Instant changed = vault.lastChange();
            assertTrue(name, changed.isAfter(NOW) && changed.isBefore(Instant.now()));
            Instant later = changed.plusSeconds(60);
            vault.trash(entry(vault, "Postfach").id(), later);
            assertEquals("also a deletion", later, again(vault).lastChange());
        }
    }

    @Test
    public void refusesOtherFilesEarly() throws Exception {
        InputStream endless =
                new InputStream() {
                    @Override
                    public int read() {
                        return 'x';
                    }
                };
        assertEquals(
                Reason.NOT_KDBX,
                assertThrows(KdbxException.class, () -> Vault.load(endless)).reason());
        byte[] good = data("kdbx4_argon2d");
        assertArrayEquals(good, Vault.load(new ByteArrayInputStream(good)));
    }

    /** It could load other files, or fill the memory by naming itself again and again. */
    @Test
    public void aDocumentTypeIsRefused() throws Exception {
        for (String type :
                List.of(
                        "<!DOCTYPE KeePassFile>",
                        "<!DOCTYPE KeePassFile SYSTEM \"file:///etc/hosts\">",
                        "<!DOCTYPE KeePassFile [<!ENTITY a \"aaaa\"><!ENTITY b \"&a;&a;&a;\">]>")) {
            byte[] xml = (type + "<KeePassFile>x</KeePassFile>").getBytes(StandardCharsets.UTF_8);
            assertEquals(
                    Reason.DAMAGED,
                    assertThrows(KdbxException.class, () -> Node.parse(xml, 0, null, SHIELD)).reason());
        }
        byte[] xml = "<KeePassFile>x &amp; y</KeePassFile>".getBytes(StandardCharsets.UTF_8);
        assertEquals("x & y", Node.parse(xml, 0, null, SHIELD).text);
    }

    /** Found before the parser starts: the one of older Android versions does not stop at once. */
    @Test
    public void aDocumentTypeIsSeenWithoutParsing() throws Exception {
        String head = "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>";
        for (String with :
                List.of(
                        "<!DOCTYPE a>",
                        head + "<!DOCTYPE a>",
                        "\uFEFF" + head + "\r\n\t <!-- <a> -- > --><?b ?><!DOCTYPE a [<!ENTITY b \"c\">]>",
                        head + "<!-- > --><!doctype a>",
                        head + "<!-- a ---><?b ??><!DOCTYPE a>",
                        "<! DOCTYPE a>",
                        "<!")) {
            for (java.nio.charset.Charset set :
                    List.of(StandardCharsets.UTF_8, StandardCharsets.UTF_16LE, StandardCharsets.UTF_16BE, StandardCharsets.UTF_16)) {
                assertTrue(with, Node.hasDocumentType((with + "<a/>").getBytes(set), 0));
            }
        }
        for (String without :
                List.of(
                        "",
                        "x",
                        "<a/>",
                        head + "<a>&lt;!DOCTYPE a></a>",
                        head + "\n<!-- <!DOCTYPE a> --><?b <!DOCTYPE a> ?><a><![CDATA[<!DOCTYPE a>]]></a>",
                        "\uFEFF" + head + "<a><!DOCTYPE b></a>")) { // the parser refuses that one
            for (java.nio.charset.Charset set :
                    List.of(StandardCharsets.UTF_8, StandardCharsets.UTF_16LE, StandardCharsets.UTF_16BE)) {
                assertFalse(without, Node.hasDocumentType(without.getBytes(set), 0));
            }
        }
        for (String name : ALL) { // and no database that other software has written
            assertEquals(4, vault(name).entries().size());
        }
        assertFalse(Node.hasDocumentType(KeyFile.make(), 0));
    }

    @Test
    public void passwords() {
        Set<String> made = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String password = PasswordGenerator.make();
            assertEquals(20, password.length());
            assertTrue(password.chars().anyMatch(Character::isDigit));
            made.add(password);
        }
        assertEquals(200, made.size());
    }
}
