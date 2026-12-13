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

    LastCopy(Context context) {
        file = new File(context.getNoBackupFilesDir(), "last.kdbx");
        states = new File(context.getNoBackupFilesDir(), "states.txt");
    }

    synchronized byte[] read() throws IOException {
        if (!file.exists()) {
            throw new FileNotFoundException();
        }
        return Files.readAllBytes(file.toPath());
    }

    /** Whether a newer one was already open here. */
    synchronized boolean isOlder(byte[] database, Vault vault) {
        List<String> known = states();
        if (known.size() < 3) {
            return false;
        }
        String state = hash(database);
        if (known.contains(state)) {
            return !known.get(known.size() - 1).equals(state);
        }
        if (!known.get(0).equals(vault.id())) {
            return false;
        }
        Instant changed = vault.lastChange();
        try {
            return changed == null || changed.isBefore(Instant.parse(known.get(1)));
        } catch (DateTimeException e) {
            return false;
        }
    }

    /** From now on this is the newest one. */
    synchronized void write(byte[] database, Vault vault) throws IOException {
        byte[] last = file.exists() ? read() : null;
        if (!Arrays.equals(last, database)) {
            replace(file, database);
        }
        List<String> known = states();
        String state = hash(database);
        Instant changed = vault.lastChange();
        List<String> seen =
                new ArrayList<>(known.subList(Math.min(2, known.size()), known.size()));
        seen.remove(state);
        seen.add(state);
        List<String> lines = new ArrayList<>(List.of(vault.id(), "" + changed));
        lines.addAll(seen.subList(Math.max(0, seen.size() - KNOWN_STATES), seen.size()));
        if (!lines.equals(known)) {
            replace(states, String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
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

    synchronized void forget() {
        file.delete();
        states.delete();
    }
}
