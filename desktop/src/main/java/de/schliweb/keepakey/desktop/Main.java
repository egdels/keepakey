package de.schliweb.keepakey.desktop;

import de.schliweb.keepakey.kdbx.Secret;
import javafx.application.Application;

public final class Main {
    private Main() {}

    public static void main(String[] args) {
        Protection.start();
        Secret.keepKeysIn(Protection::lockedPage);
        Application.launch(App.class, args);
    }
}
