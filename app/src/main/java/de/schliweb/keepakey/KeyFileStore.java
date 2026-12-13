package de.schliweb.keepakey;

import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Remembers the key file, so that it is chosen only once and need not stay on the phone. Encrypted
 * with a key that never leaves the device's security hardware.
 */
final class KeyFileStore {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "key-file";
    private static final String DATA = "key_file_data";
    private static final String IV = "key_file_iv";

    private final SharedPreferences settings;

    KeyFileStore(SharedPreferences settings) {
        this.settings = settings;
    }

    boolean isSet() {
        return settings.contains(DATA);
    }

    void store(byte[] keyFile) throws GeneralSecurityException {
        KeyGenerator generator =
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(
                new KeyGenParameterSpec.Builder(
                                ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, generator.generateKey());
        byte[] data = cipher.doFinal(keyFile);
        settings.edit()
                .putString(DATA, Base64.encodeToString(data, Base64.NO_WRAP))
                .putString(IV, Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                .apply();
    }

    /** Null if there is none, or if it cannot be read any more and has to be chosen again. */
    byte[] load() {
        if (!isSet()) {
            return null;
        }
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    (SecretKey) store.getKey(ALIAS, null),
                    new GCMParameterSpec(128, saved(IV)));
            return cipher.doFinal(saved(DATA));
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            return null;
        }
    }

    private byte[] saved(String name) {
        return Base64.decode(settings.getString(name, ""), Base64.NO_WRAP);
    }
}
