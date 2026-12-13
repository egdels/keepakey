package de.schliweb.keepakey.desktop;

import javafx.application.Application;

public final class Main {
    private Main() {}

    public static void main(String[] args) {
        Protection.start();
        Application.launch(App.class, args);
    }
}
