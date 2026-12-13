package de.schliweb.keepakey.desktop;

import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.TextInputControl;

/** Where the keys went, to go on there after something else has had them. */
record Focus(Node node, int anchor, int caret) {
    static Focus of(Scene scene) {
        Node node = scene == null ? null : scene.getFocusOwner();
        return node instanceof TextInputControl text
                ? new Focus(node, text.getAnchor(), text.getCaretPosition())
                : new Focus(node, 0, 0);
    }

    /** Returns false if it is not there any more. */
    boolean restore() {
        if (node == null || node.getScene() == null || node.isDisabled()) {
            return false;
        }
        node.requestFocus();
        if (node instanceof TextInputControl text) {
            text.selectRange(anchor, caret); // otherwise everything is selected
        }
        return true;
    }
}
