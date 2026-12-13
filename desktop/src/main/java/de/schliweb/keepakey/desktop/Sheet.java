package de.schliweb.keepakey.desktop;

import static de.schliweb.keepakey.desktop.Texts.text;

import javafx.beans.value.ChangeListener;
import javafx.beans.value.ObservableBooleanValue;
import javafx.geometry.Bounds;
import javafx.geometry.Pos;
import javafx.scene.AccessibleAttribute;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ScrollPane;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

/** A dialog inside the window, so that locking takes it away with everything else. */
final class Sheet extends StackPane {
    private static final double WIDTH = 460;

    final VBox content = new VBox(10);
    private final Label error = label("", "error");
    private final String title;
    private final HBox buttons = new HBox(8);
    private final ObservableBooleanValue busy;
    private final ScrollPane scroll;
    private final ChangeListener<Node> follow = (p, before, now) -> showFocused(now);
    private Button cancel;
    private Button standard;
    private Node first;
    private Focus focus;

    Sheet(String title, ObservableBooleanValue busy) {
        this.busy = busy;
        this.title = title;
        getStyleClass().add("veil");
        content.getStyleClass().add("sheet");
        Label heading = label(title, "heading");
        scroll =
                new ScrollPane(content) {
                    /** As high as what is inside; it scrolls only if the window is too low. */
                    @Override
                    protected double computePrefHeight(double width) {
                        return content.prefHeight(WIDTH) + 2;
                    }

                    @Override
                    protected double computeMinHeight(double width) {
                        return Math.min(80, computePrefHeight(width));
                    }
                };
        content.heightProperty().addListener((p, before, now) -> requestLayout());
        scroll.setFitToWidth(true);
        sceneProperty()
                .addListener(
                        (p, before, scene) -> {
                            if (before != null) {
                                before.focusOwnerProperty().removeListener(follow);
                            }
                            if (scene != null) {
                                scene.focusOwnerProperty().addListener(follow);
                            }
                        });
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        VBox.setVgrow(scroll, Priority.ALWAYS);
        buttons.setAlignment(Pos.CENTER_RIGHT);
        setError(null);
        // What was typed now would not be in what is being saved.
        content.disableProperty().bind(busy);
        Label working = label(text("working"), "muted");
        working.visibleProperty().bind(busy);
        working.managedProperty().bind(busy);
        VBox card = new VBox(14, heading, scroll, error, working, buttons);
        card.getStyleClass().add("card");
        card.setMaxWidth(WIDTH + 40);
        card.setMaxHeight(Region.USE_PREF_SIZE);
        getChildren().add(card);
        addEventFilter(
                KeyEvent.KEY_PRESSED,
                e -> {
                    if (e.getCode() == KeyCode.ESCAPE && cancel != null) {
                        e.consume();
                        cancel.fire();
                    } else if (e.getCode() == KeyCode.ENTER
                            && e.getTarget() instanceof Button button) {
                        e.consume(); // the one that is marked, on every system
                        button.fire();
                    }
                });
    }

    private void showFocused(Node node) {
        for (Node at = node; at != null; at = at.getParent()) {
            if (at == content) {
                applyCss();
                layout();
                Bounds place = content.sceneToLocal(node.localToScene(node.getLayoutBounds()));
                double seen = scroll.getViewportBounds().getHeight();
                double hidden = content.getHeight() - seen;
                double top = scroll.getVvalue() * hidden;
                if (hidden > 0 && (place.getMinY() < top || place.getMaxY() > top + seen)) {
                    scroll.setVvalue((place.getCenterY() - seen / 2) / hidden);
                }
                return;
            }
        }
    }

    static Label label(String text, String... styles) {
        Label label = new Label(text);
        label.setWrapText(true);
        label.setMinHeight(Region.USE_PREF_SIZE);
        label.getStyleClass().addAll(styles);
        return label;
    }

    void addText(String text, String... styles) {
        content.getChildren().add(label(text, styles));
    }

    void add(String name, Node node) {
        content.getChildren().add(new VBox(4, label(name, "name"), node));
    }

    PasswordField addPassword(String name) {
        PasswordField field = new PasswordField();
        field.setAccessibleText(name);
        add(name, field);
        if (first == null) {
            first = field;
        }
        return field;
    }

    Button addButton(String text, Runnable action) {
        Button button = new Button(text);
        button.setMinWidth(Region.USE_PREF_SIZE);
        button.setOnAction(e -> action.run());
        button.disableProperty().bind(busy);
        buttons.getChildren().add(button);
        return button;
    }

    Button addCancel(String text, Runnable action) {
        cancel = addButton(text, action);
        return cancel;
    }

    /** The button for the return key, on the right. */
    void addDefault(String text, Runnable action) {
        standard = addButton(text, action);
        if (first == null) {
            first = standard;
        }
    }

    /**
     * JavaFX knows only one button for the return key in a window, so only the topmost dialog may
     * have one.
     */
    void setActive(boolean isActive) {
        if (standard != null) {
            standard.setDefaultButton(isActive);
        }
    }

    /** Before another dialog covers this one, or while it waits. */
    void rememberFocus() {
        focus = Focus.of(getScene());
    }

    void restoreFocus() {
        if (focus == null || !focus.restore()) {
            focus();
        }
        focus = null;
    }

    void setFirst(Node node) {
        first = node;
    }

    void focus() {
        applyCss(); // before that, what is inside the scroll pane is not in the window yet
        layout();
        if (first != null) {
            first.setAccessibleHelp(spoken());
            first.requestFocus();
        }
    }

    /** For screen readers, which would begin with the first field. */
    private String spoken() {
        StringBuilder all = new StringBuilder(title);
        for (Node node : content.getChildren()) {
            if (node instanceof Label label) {
                all.append(". ").append(label.getText());
            }
        }
        return all.toString();
    }

    void setError(String message) {
        error.setText(message == null ? "" : message);
        error.setVisible(message != null);
        error.setManaged(message != null);
        Node at = getScene() == null ? null : getScene().getFocusOwner();
        if (message != null && at != null) {
            at.setAccessibleHelp(message);
            at.notifyAccessibleAttributeChanged(AccessibleAttribute.HELP);
        }
    }

    static Sheet message(
            String title, String text, ObservableBooleanValue busy, java.util.function.Consumer<Sheet> close) {
        Sheet sheet = new Sheet(title, busy);
        sheet.addText(text);
        sheet.addDefault(text("ok"), () -> close.accept(sheet));
        sheet.cancel = sheet.standard;
        return sheet;
    }
}
