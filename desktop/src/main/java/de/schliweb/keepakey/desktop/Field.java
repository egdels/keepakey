package de.schliweb.keepakey.desktop;

import static de.schliweb.keepakey.desktop.Texts.text;

import javafx.scene.control.Button;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextInputControl;
import javafx.scene.input.Clipboard;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;

/** A text to edit, in one line or several, hidden or not. */
final class Field {
    enum Lines {
        ONE,
        MANY,
        /** One, until something with more is pasted. */
        AS_NEEDED
    }

    final HBox view = new HBox(8);
    private final StackPane place = new StackPane();
    private final String name;
    private final Lines lines;
    private final String original;

    /** The controls drop characters such as carriage returns; that is no change by the user. */
    private final String loaded;

    private TextInputControl control;

    // Null unless hidden.
    private PasswordField dots;
    private Button toggle;

    /** @param name for screen readers */
    Field(String name, String value, Lines lines, boolean isHidden) {
        this.name = name;
        this.lines = lines;
        original = value;
        HBox.setHgrow(place, Priority.ALWAYS);
        view.getChildren().add(place);
        boolean hasLines = value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0;
        use(lines == Lines.MANY || hasLines ? new Inputs.Area() : new Line(), value);
        loaded = control.getText();
        setHidden(isHidden);
    }

    private final class Line extends Inputs.Line {
        @Override
        public void paste() {
            if (!pasteLines(this)) {
                super.paste();
            }
        }
    }

    private final class Dots extends PasswordField {
        @Override
        public void paste() {
            if (!pasteLines(this)) {
                super.paste();
            }
        }
    }

    private void use(TextInputControl next, String value) {
        control = next;
        if (next instanceof TextArea area) {
            area.setPrefRowCount(lines == Lines.MANY ? 4 : 2);
        }
        control.setAccessibleText(name);
        control.setText(value);
        place.getChildren().setAll(control);
    }

    /** A single line would run the pasted ones together. */
    private boolean pasteLines(TextInputControl into) {
        String pasted = Clipboard.getSystemClipboard().getString();
        return pasted != null && insertLines(into, pasted);
    }

    boolean insertLines(TextInputControl into, String pasted) {
        String added = pasted.replace("\r\n", "\n").replace('\r', '\n').replaceFirst("\n+$", "");
        if (lines != Lines.AS_NEEDED || added.indexOf('\n') < 0) {
            return false;
        }
        String now = into.getText();
        int start = into.getSelection().getStart();
        int end = into.getSelection().getEnd();
        boolean isHidden = dots != null;
        boolean isShown = control.isVisible();
        setHidden(false);
        use(new Inputs.Area(), now.substring(0, start) + added + now.substring(end));
        setHidden(isHidden);
        if (isHidden && isShown) {
            toggle.fire();
        }
        focus();
        control.positionCaret(start + added.length());
        return true;
    }

    /** Hidden behind dots, with a button to look at it. */
    void setHidden(boolean isHidden) {
        if (isHidden == (dots != null)) {
            return;
        }
        if (!isHidden) {
            dots.textProperty().unbind();
            if (!(control instanceof TextArea)) {
                dots.textProperty().unbindBidirectional(control.textProperty());
            }
            place.getChildren().remove(dots);
            view.getChildren().remove(toggle);
            dots = null;
            toggle = null;
            show(true);
            return;
        }
        dots = new Dots();
        dots.setAccessibleText(name);
        if (control instanceof TextArea) {
            dots.setText("••••••••");
            dots.setEditable(false); // it would lose the lines
        } else {
            dots.textProperty().bindBidirectional(control.textProperty());
        }
        place.getChildren().add(dots);
        toggle = new Button();
        toggle.setMinWidth(Region.USE_PREF_SIZE);
        toggle.setOnAction(e -> show(!control.isVisible()));
        view.getChildren().add(1, toggle);
        show(false);
    }

    private void show(boolean isShown) {
        control.setVisible(isShown);
        control.setManaged(isShown);
        if (dots != null) {
            dots.setVisible(!isShown);
            dots.setManaged(!isShown);
            toggle.setText(text(isShown ? "do.hide" : "do.show"));
            toggle.setAccessibleText(text(isShown ? "hide" : "show", name));
        }
    }

    void setText(String value) {
        control.setText(value);
    }

    void focus() {
        (control.isVisible() ? control : dots).requestFocus();
    }

    TextInputControl control() {
        return control;
    }

    String value() {
        String now = control.getText();
        if (now.equals(loaded)) {
            return original;
        }
        return original.contains("\r\n") ? now.replace("\n", "\r\n") : now;
    }
}
