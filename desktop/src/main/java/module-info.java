/** JavaFX is the only foreign code; see build.gradle. */
module de.schliweb.keepakey.desktop {
    requires de.schliweb.keepakey.core;
    requires javafx.controls;

    exports de.schliweb.keepakey.desktop to
            javafx.graphics;
}
