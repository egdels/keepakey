package de.schliweb.keepakey;

import android.content.Context;
import android.content.SharedPreferences;
import android.hardware.biometrics.BiometricManager;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Base64;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Keeps the database's key for unlocking with a fingerprint or face. Not the password itself, and
 * only encrypted: with a key that never leaves the device's security hardware, which hands it out
 * for a single use after each successful strong biometric check. That is enforced there and not by
 * this app. Enrolling another finger or face destroys it.
 */
final class QuickUnlock {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "quick-unlock";
    private static final String DATA = "quick_data";
    private static final String IV = "quick_iv";

    /** There is no key any more. */
    private static final class Gone extends GeneralSecurityException {
        private static final long serialVersionUID = 1L;
    }

    private final Context context;
    private final SharedPreferences settings;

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
        SecretKey key;
        try {
            key = createKey(true);
        } catch (StrongBoxUnavailableException e) {
            key = createKey(false); // then in the processor's secure area
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    private static SecretKey createKey(boolean strongBox) throws GeneralSecurityException {
        KeyGenParameterSpec.Builder spec =
                new KeyGenParameterSpec.Builder(
                                ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setUserAuthenticationRequired(true)
                        .setInvalidatedByBiometricEnrollment(true)
                        .setIsStrongBoxBacked(strongBox);
        if (Build.VERSION.SDK_INT >= 30) {
            spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        }
        KeyGenerator generator =
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(spec.build());
        return generator.generateKey();
    }

    void store(Cipher released, byte[] databaseKey) throws GeneralSecurityException {
        byte[] data = released.doFinal(databaseKey);
        settings.edit()
                .putString(DATA, Base64.encodeToString(data, Base64.NO_WRAP))
                .putString(IV, Base64.encodeToString(released.getIV(), Base64.NO_WRAP))
                .apply();
    }

    /**
     * A cipher for {@link #load}; to be released by the biometric check. Fails if the fingerprints
     * or faces of the device have changed since.
     */
    Cipher cipherToLoad() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(STORE);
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
        settings.edit().remove(DATA).remove(IV).apply();
        try {
            KeyStore store = KeyStore.getInstance(STORE);
            store.load(null);
            store.deleteEntry(ALIAS);
        } catch (GeneralSecurityException | IOException e) {
            // Without the data above the key is of no use.
        }
    }
}
