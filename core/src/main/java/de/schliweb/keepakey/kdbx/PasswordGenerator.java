package de.schliweb.keepakey.kdbx;

import java.security.SecureRandom;
import java.util.List;

/** Passwords by the system's secure random generator. */
public final class PasswordGenerator {
    // Without those that are easily mistaken for each other: I l 1 O 0 |
    private static final List<String> KINDS =
            List.of(
                    "ABCDEFGHJKLMNPQRSTUVWXYZ",
                    "abcdefghijkmnopqrstuvwxyz",
                    "23456789",
                    "!#$%&*+-=?@_");

    private static final int LENGTH = 20;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordGenerator() {}

    /** 20 characters, at least one of each kind; about 120 bits. */
    public static String make() {
        String all = String.join("", KINDS);
        while (true) {
            StringBuilder password = new StringBuilder();
            for (int i = 0; i < LENGTH; i++) {
                password.append(all.charAt(RANDOM.nextInt(all.length())));
            }
            if (KINDS.stream()
                    .allMatch(kind -> password.chars().anyMatch(c -> kind.indexOf(c) >= 0))) {
                return password.toString();
            }
        }
    }
}
