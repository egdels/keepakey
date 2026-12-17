package de.schliweb.keepakey;

import android.content.Context;
import de.schliweb.keepakey.kdbx.Vault;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The database as it was last opened, encrypted as it is. It steps in when the file itself is
 * missing, incomplete or an older state, e.g. after an interrupted synchronisation. Only this app
 * can read it, and it is in no backup.
 */
final class LastCopy {
    private static final int KNOWN_STATES = 1000;

    private final File file;

    /** Which database and the date of its last change, then the hash of every state seen. */
    private final File states;

    /**
     * The same of the databases that were open before the one the copy is of, each in a file of
     * its own. So an older state of one of them is still noticed after another was opened.
     */
    private final File folder;

    private static final String OTHER = "states-";
    private static final int OTHERS = 20;

    LastCopy(Context context) {
        folder = context.getNoBackupFilesDir();
        file = new File(folder, "last.kdbx");
        states = new File(folder, "states.txt");
    }

    synchronized byte[] read() throws IOException {
        if (!file.exists()) {
            throw new FileNotFoundException();
        }
        return Files.readAllBytes(file.toPath());
    }

    /** Which database it is of, as {@link Vault#id} says; null if there is none. */
    synchronized String id() {
        List<String> known = states();
        return known.isEmpty() ? null : known.get(0);
    }

    /** Whether a newer one was already open here. */
    synchronized boolean isOlder(byte[] database, Vault vault) {
        List<String> known = states(vault.id());
        if (known.size() < 3) {
            return false;
        }
        String state = hash(database);
        if (known.subList(2, known.size()).contains(state)) {
            return !known.get(known.size() - 1).equals(state);
        }
        Instant last;
        try {
            last = Instant.parse(known.get(1));
        } catch (DateTimeException e) {
            return false; // the newest one had no date either ("null"): nothing to compare with
        }
        Instant changed = vault.lastChange();
        return changed == null || changed.isBefore(last);
    }

    /** From now on this is the newest one. */
    synchronized void write(byte[] database, Vault vault) throws IOException {
        byte[] last = file.exists() ? read() : null;
        if (!Arrays.equals(last, database)) {
            replace(file, database);
        }
        List<String> before = states();
        // The states of another database say nothing about this one: they are put aside, and
        // what was put aside of this one comes back.
        List<String> known = states(vault.id());
        boolean isOther = !before.isEmpty() && !before.get(0).equals(vault.id());
        if (isOther && before.size() > 2) {
            replace(other(before.get(0)), String.join("\n", before).getBytes(StandardCharsets.UTF_8));
        }
        String state = hash(database);
        Instant changed = vault.lastChange();
        List<String> seen = new ArrayList<>(known.subList(Math.min(2, known.size()), known.size()));
        seen.remove(state);
        seen.add(state);
        List<String> lines = new ArrayList<>(List.of(vault.id(), "" + changed));
        lines.addAll(seen.subList(Math.max(0, seen.size() - KNOWN_STATES), seen.size()));
        if (!lines.equals(before)) {
            replace(states, String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
        }
        other(vault.id()).delete(); // if it was put aside: it is in the list now
        keepNewestOthers();
    }

    /** What is known of this database: with the copy, or put aside; empty if nothing. */
    private List<String> states(String id) {
        List<String> known = states();
        if (!known.isEmpty() && known.get(0).equals(id)) {
            return known;
        }
        try {
            List<String> aside = Files.readAllLines(other(id).toPath());
            return !aside.isEmpty() && aside.get(0).equals(id) ? aside : List.of();
        } catch (IOException e) {
            return List.of();
        }
    }

    /** The name tells nothing about the database to who sees the folder. */
    private File other(String id) {
        return new File(folder, OTHER + hash(id.getBytes(StandardCharsets.UTF_8)).substring(0, 32) + ".txt");
    }

    private void keepNewestOthers() {
        File[] all = folder.listFiles((in, name) -> name.startsWith(OTHER));
        if (all == null || all.length <= OTHERS) {
            return;
        }
        Arrays.sort(all, (one, two) -> Long.compare(two.lastModified(), one.lastModified()));
        for (int i = OTHERS; i < all.length; i++) {
            all[i].delete();
        }
    }

    private static void replace(File file, byte[] data) throws IOException {
        File fresh = new File(file.getPath() + ".new");
        Files.write(fresh.toPath(), data);
        Files.move(fresh.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE);
    }

    private List<String> states() {
        try {
            return Files.readAllLines(states.toPath());
        } catch (IOException e) {
            return List.of();
        }
    }

    private static String hash(byte[] data) {
        try {
            StringBuilder hex = new StringBuilder();
            for (byte one : MessageDigest.getInstance("SHA-256").digest(data)) {
                hex.append(Character.forDigit(one >> 4 & 15, 16));
                hex.append(Character.forDigit(one & 15, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Everything, also what is known of the databases opened before. */
    synchronized void forget() {
        forgetCopy();
        File[] others = folder.listFiles((in, name) -> name.startsWith(OTHER));
        for (File one : others == null ? new File[0] : others) {
            one.delete(); // also one left behind while writing: it begins the same
        }
    }

    /** Only the copy and what is known of its database. */
    synchronized void forgetCopy() {
        file.delete();
        states.delete();
        // Left behind if the app ended while writing.
        new File(file.getPath() + ".new").delete();
        new File(states.getPath() + ".new").delete();
    }
}
