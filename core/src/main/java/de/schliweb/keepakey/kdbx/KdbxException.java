package de.schliweb.keepakey.kdbx;

/** Why a database could not be opened or written. */
public final class KdbxException extends Exception {
    private static final long serialVersionUID = 1L;

    public enum Reason {
        /** The password does not fit, or the database also needs a key file. */
        WRONG_PASSWORD,
        /** The same, in the old format that cannot tell it from a changed file. */
        WRONG_PASSWORD_OR_DAMAGED,
        /** Not a KDBX file at all (also the old .kdb format). */
        NOT_KDBX,
        /** A KDBX file that uses something this app does not know. */
        UNSUPPORTED,
        /** Cut off or changed. */
        DAMAGED,
        /** The key derivation wants more memory than the device gives an app. */
        TOO_MUCH_MEMORY,
        /** What was about to be written does not read back as what was meant. */
        VERIFICATION
    }

    private final Reason reason;

    KdbxException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    KdbxException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
