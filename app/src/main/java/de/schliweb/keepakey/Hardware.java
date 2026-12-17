package de.schliweb.keepakey;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import java.security.GeneralSecurityException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;

/** Makes the keys that do not leave the device's security hardware. */
final class Hardware {
    static final String STORE = "AndroidKeyStore";

    private Hardware() {}

    /**
     * In a chip of its own if there is one, otherwise in the processor's secure area.
     *
     * @param isBiometric only after a fingerprint or face, once each time
     */
    static SecretKey createKey(String name, boolean isBiometric) throws GeneralSecurityException {
        try {
            return createKey(name, isBiometric, true);
        } catch (StrongBoxUnavailableException e) {
            return createKey(name, isBiometric, false);
        }
    }

    private static SecretKey createKey(String name, boolean isBiometric, boolean strongBox)
            throws GeneralSecurityException {
        KeyGenParameterSpec.Builder spec =
                new KeyGenParameterSpec.Builder(
                                name, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setIsStrongBoxBacked(strongBox);
        if (Build.VERSION.SDK_INT >= 35) {
            spec.setUnlockedDeviceRequired(true); // older versions lose such keys now and then
        }
        if (isBiometric) {
            spec.setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true);
            if (Build.VERSION.SDK_INT >= 30) {
                spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
            }
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(spec.build());
        return generator.generateKey();
    }

    /** Whether the key is only kept by software, which some cheap devices do without saying so. */
    @SuppressWarnings("deprecation") // the replacement needs Android 12
    static boolean isMissingFor(SecretKey key) {
        try {
            KeyInfo info =
                    (KeyInfo)
                            SecretKeyFactory.getInstance(key.getAlgorithm(), STORE)
                                    .getKeySpec(key, KeyInfo.class);
            return Build.VERSION.SDK_INT >= 31
                    ? info.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_SOFTWARE
                    : !info.isInsideSecureHardware();
        } catch (GeneralSecurityException e) {
            return true; // not known; better a needless hint than none
        }
    }
}
