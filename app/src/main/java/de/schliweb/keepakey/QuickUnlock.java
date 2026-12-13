package de.schliweb.keepakey;

import android.content.Context;
import android.content.SharedPreferences;
import android.hardware.biometrics.BiometricManager;
import android.os.Build;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.util.Base64;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Keeps the database's key for unlocking with a fingerprint or face. Not the password itself, and
 * only encrypted: with a key that never leaves the device's security hardware, which hands it out
 * for a single use after each successful strong biometric check. That is enforced there and not by
 * this app. Enrolling another finger or face destroys it.
 */
final class QuickUnlock {
    private static final String ALIAS = "quick-unlock";
    private static final String DATA = "quick_data";
    private static final String IV = "quick_iv";
    private static final String KEY_FILE = "quick_key_file";
    private static final String STALE = "quick_stale";

    /** There is no key any more. */
    private static final class Gone extends GeneralSecurityException {
        private static final long serialVersionUID = 1L;
    }

    private final Context context;
    private final SharedPreferences settings;
    private boolean isSoftware;

    QuickUnlock(Context context, SharedPreferences settings) {
        this.context = context;
        this.settings = settings;
    }

    /** Whether the device has a strong biometric sensor and the user has set it up. */
    boolean isAvailable() {
        if (Build.VERSION.SDK_INT < 30) {
            return false; // Android could not yet say whether the sensor is a strong one
        }
        return context.getSystemService(BiometricManager.class)
                        .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                == BiometricManager.BIOMETRIC_SUCCESS;
    }

    boolean isSet() {
        return settings.contains(DATA);
    }

    /** A cipher for {@link #store}, with a new key; to be released by the biometric check. */
    Cipher cipherToStore() throws GeneralSecurityException, IOException {
        forget();
        SecretKey key = Hardware.createKey(ALIAS, true);
        isSoftware = Hardware.isMissingFor(key);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    /** Whether the device has no security hardware for the key just made. */
    boolean isSoftware() {
        return isSoftware;
    }

    /** Whether the key file is part of the saved key. */
    boolean includesKeyFile() {
        return settings.getBoolean(KEY_FILE, false);
    }

    /** Whether the saved key no longer opens the file, and is to be replaced. */
    boolean isStale() {
        return settings.getBoolean(STALE, false);
    }

    /** The key itself stays until a new one has proved right: the file may only be damaged. */
    void setStale() {
        settings.edit().putBoolean(STALE, true).apply();
    }

    void store(Cipher released, byte[] databaseKey, boolean includesKeyFile)
            throws GeneralSecurityException {
        byte[] data = released.doFinal(databaseKey);
        settings.edit()
                .putBoolean(KEY_FILE, includesKeyFile)
                .remove(STALE)
                .putString(DATA, Base64.encodeToString(data, Base64.NO_WRAP))
                .putString(IV, Base64.encodeToString(released.getIV(), Base64.NO_WRAP))
                .apply();
    }

    /**
     * A cipher for {@link #load}; to be released by the biometric check. Fails if the fingerprints
     * or faces of the device have changed since.
     */
    Cipher cipherToLoad() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(Hardware.STORE);
        store.load(null);
        SecretKey key = (SecretKey) store.getKey(ALIAS, null);
        if (key == null) {
            throw new Gone();
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, saved(IV)));
        return cipher;
    }

    /**
     * Whether the saved key is lost for good, because the fingerprints or faces have changed.
     * Anything else may pass, such as a key store that is busy.
     */
    static boolean isGone(Exception e) {
        return e instanceof Gone
                || e instanceof KeyPermanentlyInvalidatedException
                || e instanceof UnrecoverableKeyException
                || e instanceof AEADBadTagException;
    }

    byte[] load(Cipher released) throws GeneralSecurityException {
        return released.doFinal(saved(DATA));
    }

    private byte[] saved(String name) {
        return Base64.decode(settings.getString(name, ""), Base64.NO_WRAP);
    }

    void forget() {
        settings.edit().remove(DATA).remove(IV).remove(KEY_FILE).remove(STALE).apply();
        try {
            KeyStore store = KeyStore.getInstance(Hardware.STORE);
            store.load(null);
            store.deleteEntry(ALIAS);
        } catch (GeneralSecurityException | IOException e) {
            // Without the data above the key is of no use.
        }
    }
}
