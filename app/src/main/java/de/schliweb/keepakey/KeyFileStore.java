package de.schliweb.keepakey;

import android.content.SharedPreferences;
import android.util.Base64;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Remembers the key file, so that it is chosen only once and need not stay on the phone. Encrypted
 * with a key that never leaves the device's security hardware.
 */
final class KeyFileStore {
    private static final String ALIAS = "key-file";
    private static final String NAME = "key_file_name";
    private static final String DATA = "key_file_data";
    private static final String IV = "key_file_iv";

    private final SharedPreferences settings;
    private volatile boolean isSoftware;

    KeyFileStore(SharedPreferences settings) {
        this.settings = settings;
    }

    boolean isSet() {
        return settings.contains(DATA);
    }

    void store(byte[] keyFile) throws GeneralSecurityException {
        // Under another name, so that the former one is there until this one is safe.
        String former = alias();
        String fresh = former.equals(ALIAS) ? ALIAS + "-2" : ALIAS;
        SecretKey key = Hardware.createKey(fresh, false);
        isSoftware = Hardware.isMissingFor(key);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] data = cipher.doFinal(keyFile);
        boolean isStored =
                settings.edit()
                        .putString(NAME, fresh)
                        .putString(DATA, Base64.encodeToString(data, Base64.NO_WRAP))
                        .putString(IV, Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                        .commit();
        if (!isStored) {
            throw new GeneralSecurityException("not stored");
        }
        delete(former);
    }

    private String alias() {
        return settings.getString(NAME, ALIAS);
    }

    /** Null if there is none, or if it cannot be read any more and has to be chosen again. */
    byte[] load() {
        if (!isSet()) {
            return null;
        }
        try {
            KeyStore store = KeyStore.getInstance(Hardware.STORE);
            store.load(null);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    (SecretKey) store.getKey(alias(), null),
                    new GCMParameterSpec(128, saved(IV)));
            return cipher.doFinal(saved(DATA));
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            return null;
        }
    }

    /** Whether the device has no security hardware for the key just made. */
    boolean isSoftware() {
        return isSoftware;
    }

    void forget() {
        settings.edit().remove(DATA).remove(IV).remove(NAME).apply();
        delete(ALIAS);
        delete(ALIAS + "-2");
    }

    private static void delete(String alias) {
        try {
            KeyStore store = KeyStore.getInstance(Hardware.STORE);
            store.load(null);
            store.deleteEntry(alias);
        } catch (GeneralSecurityException | IOException e) {
            // Without the data above the key is of no use.
        }
    }

    private byte[] saved(String name) {
        return Base64.decode(settings.getString(name, ""), Base64.NO_WRAP);
    }
}
