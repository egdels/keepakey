package de.schliweb.keepakey.desktop;

import javafx.scene.TraversalDirection;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputControl;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;

/** Text fields whose copied text is treated like any other copied value, see {@link Clip}. */
final class Inputs {
    private Inputs() {}

    static class Line extends TextField {
        @Override
        public void copy() {
            copySelected(this);
        }

        @Override
        public void cut() {
            cutSelected(this);
        }
    }

    static final class Area extends TextArea {
        Area() {
            setWrapText(true);
            // As in every other field; a tab can still be pasted.
            addEventFilter(
                    KeyEvent.KEY_PRESSED,
                    e -> {
                        if (e.getCode() == KeyCode.TAB && !e.isShortcutDown() && !e.isAltDown()) {
                            e.consume();
                            requestFocusTraversal(
                                    e.isShiftDown()
                                            ? TraversalDirection.PREVIOUS
                                            : TraversalDirection.NEXT);
                        }
                    });
        }

        @Override
        public void copy() {
            copySelected(this);
        }

        @Override
        public void cut() {
            cutSelected(this);
        }
    }

    private static void copySelected(TextInputControl from) {
        String selected = from.getSelectedText();
        if (!selected.isEmpty()) {
            Clip.copy(selected);
        }
    }

    private static void cutSelected(TextInputControl from) {
        if (from.isEditable()) {
            copySelected(from);
            from.replaceSelection("");
        }
    }
}
