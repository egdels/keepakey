package de.schliweb.keepakey.desktop;

import de.schliweb.keepakey.kdbx.Draft;
import de.schliweb.keepakey.kdbx.Entry.Extra;
import de.schliweb.keepakey.kdbx.Secret;
import de.schliweb.keepakey.kdbx.Vault;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * What was being typed when the app locked itself, for after the unlocking: in memory only, and
 * encrypted with a key made of the database's. Making it is slow on purpose, as slow as RFC 9106
 * recommends, so that a picture of the memory does not make guessing the password easy.
 */
final class SealedDraft {
    /**
     * @param id a new entry has one before it is saved, so that it cannot be saved twice
     * @param group where a new one goes
     * @param before what the entry held when the editing began
     */
    record Editing(String id, boolean isNew, String group, Draft before, Draft draft) {
        boolean isChanged() {
            return !draft.equals(before);
        }

        /** One that can still be read when another database is open. */
        Editing plain() {
            return new Editing(id, isNew, group, before.plain(), draft.plain());
        }

        @Override
        public String toString() {
            return "Editing";
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    /** What drafts are sealed with while one database is open. */
    static final class Key {
        private final byte[] salt;
        private final Secret bytes;

        private Key(byte[] salt, Secret bytes) {
            this.salt = salt;
            this.bytes = bytes;
        }

        /**
         * Takes a moment, so not on the JavaFX thread. Of use until {@code vault} is forgotten.
         */
        static Key make(byte[] databaseKey, Vault vault) {
            byte[] salt = new byte[16];
            RANDOM.nextBytes(salt);
            return new Key(salt, vault.seal(Vault.stretch(databaseKey, salt)));
        }
    }

    private final byte[] salt;
    private final byte[] nonce = new byte[12];
    private final byte[] sealed;

    /**
     * Once the password it belongs to has been entered. It lies open in memory: while the app is
     * locked there is no database whose key could encrypt it. So it is not kept for long, see
     * {@link #close}.
     */
    private volatile byte[] found;

    SealedDraft(Editing editing, Key key) {
        salt = key.salt;
        RANDOM.nextBytes(nonce);
        byte[] bytes = key.bytes.bytes();
        byte[] clear = {};
        try {
            clear = write(editing);
            sealed = cipher(Cipher.ENCRYPT_MODE, bytes).doFinal(clear);
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException(e);
        } finally {
            Arrays.fill(bytes, (byte) 0);
            Arrays.fill(clear, (byte) 0);
        }
    }

    /** Whether it was sealed with this database key. Takes a moment, see {@link Key#make}. */
    boolean unseal(byte[] databaseKey) {
        byte[] key = Vault.stretch(databaseKey, salt);
        if (open(key) == null) {
            Arrays.fill(key, (byte) 0);
            return false;
        }
        found = key;
        return true;
    }

    /** Null until {@link #unseal} has found the key. */
    Editing open() {
        byte[] key = found;
        return key == null ? null : open(key);
    }

    /** It takes the password again. */
    void close() {
        byte[] key = found;
        found = null;
        if (key != null) {
            Arrays.fill(key, (byte) 0);
        }
    }

    private Editing open(byte[] key) {
        try {
            return read(cipher(Cipher.DECRYPT_MODE, key).doFinal(sealed));
        } catch (GeneralSecurityException | IOException e) {
            return null;
        }
    }

    private Cipher cipher(int mode, byte[] key) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return cipher;
    }

    private static byte[] write(Editing editing) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        write(out, editing.id());
        out.writeBoolean(editing.isNew());
        write(out, editing.group());
        for (Draft draft : List.of(editing.before(), editing.draft())) {
            write(out, draft.title());
            write(out, draft.userName());
            write(out, draft.password().text());
            write(out, draft.url());
            write(out, draft.notes());
            out.writeInt(draft.extras().size());
            for (Extra extra : draft.extras()) {
                write(out, extra.name());
                write(out, extra.value().text());
                out.writeBoolean(extra.hidden());
            }
        }
        return bytes.toByteArray();
    }

    private static void write(DataOutputStream out, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static Editing read(byte[] bytes) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
        return new Editing(text(in), in.readBoolean(), text(in), draft(in), draft(in));
    }

    private static Draft draft(DataInputStream in) throws IOException {
        String title = text(in);
        String userName = text(in);
        String password = text(in);
        String url = text(in);
        String notes = text(in);
        List<Extra> extras = new ArrayList<>();
        for (int left = in.readInt(); left > 0; left--) {
            extras.add(new Extra(text(in), text(in), in.readBoolean()));
        }
        return new Draft(title, userName, password, url, notes, extras);
    }

    private static String text(DataInputStream in) throws IOException {
        return new String(in.readNBytes(in.readInt()), StandardCharsets.UTF_8);
    }
}
