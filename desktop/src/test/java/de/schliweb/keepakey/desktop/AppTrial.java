package de.schliweb.keepakey.desktop;

import static de.schliweb.keepakey.desktop.Texts.text;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import de.schliweb.keepakey.kdbx.Draft;
import de.schliweb.keepakey.kdbx.Entry;
import de.schliweb.keepakey.kdbx.Entry.Extra;
import de.schliweb.keepakey.kdbx.Vault;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.event.Event;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Labeled;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextInputControl;
import javafx.scene.image.WritableImage;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.stage.Stage;
import javax.imageio.ImageIO;
import org.junit.Assume;
import org.junit.Test;

/**
 * Walks through the real window with invented data: ./gradlew test -Ptrial=folder. The folder gets
 * pictures. The system's clipboard is left alone.
 */
public class AppTrial {
    private static final String PASSWORD = "Prüf-Passwort 1 €";
    private static final String NEW_PASSWORD = "sechs Wörter vom Würfel";

    private Path pictures;
    private Path data;
    private App app;
    private Scene scene;
    private File picked;
    private int picture;

    @Test
    public void walk() throws Exception {
        Assume.assumeTrue(System.getProperty("trial") != null);
        Locale.setDefault(Locale.GERMANY);
        pictures = Files.createDirectories(Path.of(System.getProperty("trial")));
        data = Files.createTempDirectory("trial");
        Path file = Files.createDirectories(data.resolve("Sync")).resolve("Beispiel.kdbx");
        try (InputStream in = AppTrial.class.getResourceAsStream("/kdbx3_attachments.kdbx")) {
            Files.copy(in, file);
        }
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException e) {
            // another test has started it
        }
        // Otherwise the key file would be on another disk than the user's own files.
        System.setProperty("user.home", data.toString());
        Platform.setImplicitExit(false);
        fx(
                () -> {
                    app =
                            new App() {
                                @Override
                                Path folder() {
                                    return data.resolve("App");
                                }

                                @Override
                                File pick(String t, Path folder, String name, String... endings) {
                                    return picked;
                                }
                            };
                    Stage stage = new Stage();
                    app.start(stage);
                    scene = stage.getScene();
                    return null;
                });
        try {
            walk(file);
        } catch (Throwable e) {
            picture("failed");
            throw e;
        } finally {
            fx(
                    () -> {
                        app.stop();
                        scene.getWindow().hide();
                        return null;
                    });
        }
    }

    private void walk(Path file) throws Exception {
        picture("start");
        picked = file.toFile();
        press(text("choose"));
        picture("locked");
        unlock("falsch");
        assertTrue(isShown(text("error.passwordOrDamaged")));
        assertTrue(isShown(text("keyfile.choose")));
        picture("wrong");
        unlock(PASSWORD);
        assertTrue(model().isOpen());
        assertTrue(isShown(text("weak.title")));
        picture("weak");
        assertEquals("the harmless answer", text("weak.no"), focused());
        press(text("weak.no"));
        assertEquals("searching can begin", text("search"), focused());
        assertEquals(4, (int) fx(() -> model().entries().size()));
        picture("open");
        menu("menu.about");
        picture("about");
        press(text("ok"));

        search("postf");
        assertEquals("Postfach", selected().title());
        press(text("show", text("password")));
        assertTrue(isShown("päßwörd ✓"));
        picture("entry");
        // What is attached is named and can be saved, after a warning.
        picked = file.resolveSibling("heraus.bin").toFile();
        press(text("do.save"));
        assertTrue(isShown(text("attachment.text")));
        picture("attachment");
        press(text("attachment.choose"));
        assertTrue(isShown(text("attachment.saved.title")));
        press(text("ok"));
        assertTrue(Files.size(picked.toPath()) > 0);
        search("4711");
        assertTrue("hidden fields are not searched", isShown(text("nothing")));
        search("postf");

        // Change an entry; its notes keep their line ends.
        press(text("edit"));
        picture("editor");
        type(text("userName"), "neuer.name");
        beforeSleep();
        assertFalse(model().isOpen());
        assertTrue(model().hasDraft());
        unlock(PASSWORD);
        assertTrue("the typing goes on", isShown("neuer.name"));
        press(text("generate"));
        press(text("save"));
        waitUntilIdle();
        assertNull(model().message());
        assertEquals("neuer.name", selected().userName());
        assertEquals("päßwörd ✓", selected().previousPassword().text());
        String generated = selected().password().text();
        assertEquals(20, generated.length());

        // With the keys only: every message gives the return key back to what is below it.
        press(text("edit"));
        fx(
                () -> {
                    app.problem("Probe");
                    return null;
                });
        assertEquals(text("ok"), focused());
        key(KeyCode.ENTER, false);
        assertFalse(isShown("Probe"));
        assertEquals(text("title"), focused());
        focus(text("notes"));
        key(KeyCode.TAB, true);
        assertEquals(text("url"), focused());
        key(KeyCode.TAB, false);
        key(KeyCode.TAB, false);
        assertEquals("a tab leaves the notes", text("field.name"), focused());
        focus(text("title"));
        key(KeyCode.ENTER, false);
        assertFalse("saved by the return key", isShown(text("save")));

        // What no longer fits the search is shown all the same.
        press(text("edit"));
        type(text("title"), "Umbenannt");
        press(text("save"));
        assertEquals("Umbenannt", selected().title());
        press(text("edit"));
        type(text("title"), "Postfach");
        press(text("save"));

        // Discarding asks first.
        press(text("edit"));
        assertTrue("typing can begin", fx(() -> scene.getFocusOwner() instanceof TextInputControl));
        type(text("title"), "Verworfen");
        press(text("cancel"));
        assertTrue(isShown(text("discard.title")));
        picture("discard");
        press(text("keep"));
        assertEquals(
                "back where the typing was",
                text("title"),
                fx(() -> scene.getFocusOwner().getAccessibleText()));
        press(text("cancel"));
        press(text("discard"));
        assertFalse(isShown("Verworfen"));

        // Somebody else changes another field of the same entry at the same time.
        press(text("edit"));
        type(text("title"), "Postfach neu");
        foreign(file, PASSWORD, "Postfach", "https://fremd.example");
        press(text("save"));
        waitUntilIdle();
        assertTrue(isShown(text("conflict.title")));
        picture("conflict");
        press(text("reload.keep"));
        waitUntilIdle();
        press(text("save"));
        waitUntilIdle();
        assertEquals("Postfach neu", selected().title());
        assertEquals("https://fremd.example", selected().url());
        assertEquals(generated, selected().password().text());

        // Locking in the middle of typing.
        press(text("menu.new"));
        type(text("title"), "Halb fertig");
        fx(
                () -> {
                    model().lock();
                    return null;
                });
        assertFalse(isShown("Halb fertig"));
        assertTrue(isShown(text("draft.waiting")));
        picture("draft");
        unlock(PASSWORD);
        assertTrue(isShown("Halb fertig"));
        press(text("field.add"));
        type(text("field.value"), "ohne Namen");
        press(text("save"));
        assertTrue(isShown(text("field.unnamed")));
        picture("new");
        type(text("field.name"), "Title");
        press(text("save"));
        assertTrue(isShown(text("field.taken", "Title")));
        type(text("field.name"), "Frage");
        press(text("save"));
        waitUntilIdle();
        assertEquals("Halb fertig", selected().title());

        // Several lines in a further field, and hiding it later.
        press(text("edit"));
        fx(
                () -> {
                    var field = find(TextInputControl.class, text("field.value")).getFirst();
                    ((javafx.scene.control.TextField) field).selectAll();
                    return null;
                });
        fx(
                () -> {
                    Field row = app.editor().lastValue();
                    assertTrue(row.insertLines(row.control(), "eins\r\nzwei\n"));
                    return null;
                });
        assertTrue(isShown("eins\nzwei"));
        picture("lines");
        fx(
                () -> {
                    find(CheckBox.class, text("hidden")).getFirst().fire();
                    return null;
                });
        assertFalse(isShown("eins\nzwei"));
        press(text("save"));
        assertEquals(new Extra("Frage", "eins\nzwei", true), selected().extras().getFirst());

        press(text("delete"));
        assertEquals("the harmless answer", text("cancel"), focused());
        picture("trash");
        press(text("trash"));
        waitUntilIdle();
        assertEquals(4, (int) fx(() -> model().entries().size()));
        assertTrue("the next one is selected", selected() != null);

        // Not used for a long time, e.g. because the computer slept; then the mouse moves.
        fx(
                () -> {
                    app.passTime(8 * 3600 * 1000L);
                    Event.fireEvent(
                            scene,
                            new MouseEvent(
                                    MouseEvent.MOUSE_MOVED, 5, 5, 5, 5, MouseButton.NONE, 0,
                                    false, false, false, false, false, false, false, false, false,
                                    false, null));
                    return null;
                });
        assertFalse(model().isOpen());
        unlock(PASSWORD);

        // Master password.
        menu("menu.password");
        password(text("key.current"), PASSWORD);
        password(text("key.new"), "zu kurz");
        press(text("key.change"));
        assertTrue(isShown(text("key.short", 12)));
        password(text("key.new"), NEW_PASSWORD);
        password(text("key.again"), NEW_PASSWORD);
        picture("password");
        press(text("key.change"));
        waitUntilIdle();
        assertTrue(isShown(text("key.changed.title")));
        press(text("ok"));
        open(file, NEW_PASSWORD);

        byte[] withoutKeyFile = Files.readAllBytes(file);

        // Key file: not beside the database, not over another file.
        picked = file.resolveSibling("x.keyx").toFile();
        menu("menu.keyfile");
        password(text("key.current"), NEW_PASSWORD);
        press(text("keyfile.create"));
        assertTrue(isShown(text("keyfile.near")));
        picture("keyfile");
        Path stick = Files.createDirectories(data.resolve("Stick"));
        Path keyFile = stick.resolve("Beispiel.keyx");
        Files.writeString(keyFile, "etwas anderes");
        picked = keyFile.toFile();
        press(text("keyfile.create"));
        assertTrue(isShown(text("keyfile.exists")));
        Files.delete(keyFile);
        press(text("keyfile.create"));
        waitUntilIdle();
        assertTrue(isShown(text("keyfile.added.title")));
        press(text("ok"));
        lock();
        unlock(NEW_PASSWORD);
        assertTrue(model().isOpen());
        assertTrue(model().usesKeyFile());
        lock();
        Files.move(keyFile, stick.resolve("weg"));
        unlock(NEW_PASSWORD);
        assertTrue(isShown(text("keyfile.missing", "Beispiel.keyx")));
        picture("missing");
        Files.move(stick.resolve("weg"), keyFile);
        byte[] withKeyFile = Files.readAllBytes(file);
        Files.write(file, withoutKeyFile);
        unlock(NEW_PASSWORD);
        assertTrue(isShown(text("factor.title")));
        picture("factor");
        press(text("factor.no"));
        assertTrue(isShown(text("older.title")));
        picture("older");
        press(text("ok"));
        assertTrue(isShown(text("factor.notice")));
        picture("doubtful");
        lock();
        Files.write(file, withKeyFile);
        unlock(NEW_PASSWORD);
        menu("menu.keyfile");
        password(text("key.current"), NEW_PASSWORD);
        press(text("keyfile.remove"));
        waitUntilIdle();
        press(text("ok"));
        open(file, NEW_PASSWORD);
        assertFalse(model().usesKeyFile());

        // The password is changed elsewhere while an entry is being edited.
        press(text("menu.new"));
        type(text("title"), "Gerettet");
        Vault other = open(file, NEW_PASSWORD);
        other.changeKey(Vault.key("ganz anderes Passwort".toCharArray(), null), Instant.now());
        Files.write(file, other.encoded());
        press(text("save"));
        waitUntilIdle();
        press(text("reload.keep"));
        waitUntilIdle();
        assertFalse(model().isOpen());
        assertTrue(isShown(text("error.keyChanged")));
        unlock("ganz anderes Passwort");
        assertTrue(isShown(text("draft.other.title")));
        press(text("ok"));
        lock();
        unlock(NEW_PASSWORD); // the former one releases the draft
        unlock("ganz anderes Passwort");
        assertTrue(isShown("Gerettet"));
        press(text("save"));
        waitUntilIdle();
        assertEquals(5, open(file, "ganz anderes Passwort").entries().size());

        // Backups are only looked at, and the first one is the file as it was.
        Path first;
        try (var files = Files.list(fx(() -> model().backups()))) {
            first = files.filter(one -> one.toString().endsWith(".kdbx")).sorted().findFirst().get();
        }
        picked = first.toFile();
        menu("menu.backups");
        unlock(PASSWORD);
        assertTrue(model().isOpen());
        assertFalse(fx(() -> model().canEdit()));
        picture("backup");
        lock();
        press(text("backup.back"));
        assertEquals(file, model().path());

        // A new database: never over another file.
        menu("menu.create");
        password(text("create.password"), NEW_PASSWORD);
        password(text("create.again"), "vertippt und lang");
        press(text("create"));
        assertTrue(isShown(text("key.differ")));
        password(text("create.again"), NEW_PASSWORD);
        picked = file.toFile();
        press(text("create"));
        waitUntilIdle();
        assertTrue(isShown(text("create.exists")));
        picture("create");
        picked = file.resolveSibling("Neu.kdbx").toFile();
        press(text("create"));
        waitUntilIdle();
        assertTrue(isShown(text("create.done.title")));
        picture("created");
        press(text("ok"));
        assertEquals(picked.toPath(), model().path());
        assertTrue(model().entries().isEmpty());
        press(text("menu.new"));
        type(text("title"), "Erster Eintrag");
        press(text("save"));
        waitUntilIdle();
        picture("first");
        assertEquals(1, open(picked.toPath(), NEW_PASSWORD).entries().size());
    }

    // ------------------------------------------------------------ hands and eyes

    private Model model() {
        return app.model();
    }

    private Entry selected() throws Exception {
        return fx(() -> model().selected());
    }

    private static Vault open(Path file, String password) throws Exception {
        return Vault.open(Files.readAllBytes(file), Vault.key(password.toCharArray(), null));
    }

    private static void foreign(Path file, String password, String title, String url)
            throws Exception {
        Vault vault = open(file, password);
        Entry entry =
                vault.entries().stream().filter(e -> e.title().equals(title)).findFirst().get();
        Draft d = vault.draft(entry.id());
        vault.update(
                entry.id(),
                new Draft(d.title(), d.userName(), d.password(), url, d.notes(), d.extras()),
                Instant.now());
        Files.write(file, vault.encoded());
    }

    private static <T> T fx(Callable<T> action) throws Exception {
        FutureTask<T> task = new FutureTask<>(action);
        Platform.runLater(task);
        return task.get(30, TimeUnit.SECONDS);
    }

    private void waitUntilIdle() throws Exception {
        for (int i = 0; i < 600; i++) {
            if (!fx(() -> model().isBusy())) {
                return;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("still busy");
    }

    /** As the system says it; the system may wait less than 2 seconds. */
    private void beforeSleep() throws Exception {
        CountDownLatch ready = new CountDownLatch(1);
        app.beforeSleep(ready::countDown);
        assertTrue(ready.await(1800, TimeUnit.MILLISECONDS));
    }

    private void unlock(String password) throws Exception {
        password(text("password"), password);
        press(text("unlock"));
        waitUntilIdle();
    }

    private void lock() throws Exception {
        press(text("lock"));
    }

    private void search(String words) throws Exception {
        type(text("search"), words);
    }

    /** Through the menu, where it is disabled just as for the user. */
    private void menu(String name) throws Exception {
        fx(
                () -> {
                    var bar = (javafx.scene.control.MenuBar) scene.lookup(".menu-bar");
                    var item =
                            bar.getMenus().stream()
                                    .flatMap(menu -> menu.getItems().stream())
                                    .filter(one -> text(name).equals(one.getText()))
                                    .findFirst()
                                    .get();
                    assertFalse(name, item.isDisable());
                    item.fire();
                    return null;
                });
    }

    private void type(String name, String value) throws Exception {
        fx(
                () -> {
                    TextInputControl field =
                            find(TextInputControl.class, name).stream()
                                    .filter(one -> !(one instanceof PasswordField))
                                    .findFirst()
                                    .orElseThrow(() -> new AssertionError("no field " + name));
                    field.setText(value);
                    return null;
                });
    }

    private void focus(String name) throws Exception {
        fx(
                () -> {
                    find(TextInputControl.class, name).getFirst().requestFocus();
                    return null;
                });
    }

    private void password(String name, String value) throws Exception {
        fx(
                () -> {
                    find(PasswordField.class, name).getFirst().setText(value);
                    return null;
                });
    }

    private void press(String name) throws Exception {
        fx(
                () -> {
                    List<Button> buttons = find(Button.class, name);
                    assertFalse("no button " + name, buttons.isEmpty());
                    buttons.getLast().fire();
                    return null;
                });
        waitUntilIdle();
    }

    /** To whatever has the keys. */
    private void key(KeyCode code, boolean isShift) throws Exception {
        fx(
                () -> {
                    for (var type : List.of(KeyEvent.KEY_PRESSED, KeyEvent.KEY_RELEASED)) {
                        Node at = scene.getFocusOwner();
                        Event.fireEvent(
                                at,
                                new KeyEvent(type, "", "", code, isShift, false, false, false));
                    }
                    return null;
                });
        waitUntilIdle();
    }

    private String focused() throws Exception {
        return fx(
                () -> {
                    Node at = scene.getFocusOwner();
                    return at.getAccessibleText() != null
                            ? at.getAccessibleText()
                            : at instanceof Labeled label ? label.getText() : at.toString();
                });
    }

    /** Only what can be seen and used. */
    private <T extends Node> List<T> find(Class<T> type, String name) {
        List<T> found = new ArrayList<>();
        for (Node node : nodes(scene.getRoot(), new ArrayList<>())) {
            boolean fits =
                    name.equals(node.getAccessibleText())
                            || node instanceof Labeled label && name.equals(label.getText());
            if (type.isInstance(node) && fits && !node.isDisabled()) {
                found.add(type.cast(node));
            }
        }
        return found;
    }

    private static List<Node> nodes(Node node, List<Node> all) {
        if (node.isVisible()) {
            all.add(node);
            if (node instanceof Parent parent) {
                parent.getChildrenUnmodifiable().forEach(child -> nodes(child, all));
            }
        }
        return all;
    }

    private boolean isShown(String text) throws Exception {
        return fx(
                () ->
                        nodes(scene.getRoot(), new ArrayList<>()).stream()
                                .anyMatch(
                                        node ->
                                                node instanceof Labeled label
                                                                && text.equals(label.getText())
                                                        || node instanceof TextInputControl field
                                                                && text.equals(field.getText())));
    }

    private void picture(String name) throws Exception {
        picture++;
        for (boolean dark : new boolean[] {false, true}) {
            Thread.sleep(150);
            BufferedImage image =
                    fx(
                            () -> {
                                var css = javafx.css.PseudoClass.getPseudoClass("dark");
                                scene.getRoot().pseudoClassStateChanged(css, dark);
                                scene.getRoot().applyCss();
                                WritableImage shot = scene.snapshot(null);
                                int width = (int) shot.getWidth();
                                int height = (int) shot.getHeight();
                                BufferedImage copy =
                                        new BufferedImage(
                                                width, height, BufferedImage.TYPE_INT_RGB);
                                for (int y = 0; y < height; y++) {
                                    for (int x = 0; x < width; x++) {
                                        copy.setRGB(x, y, shot.getPixelReader().getArgb(x, y));
                                    }
                                }
                                scene.getRoot().pseudoClassStateChanged(css, false);
                                return copy;
                            });
            String file =
                    String.format(
                            Locale.ROOT, "%02d-%s%s.png", picture, name, dark ? "-dark" : "");
            ImageIO.write(image, "png", pictures.resolve(file).toFile());
        }
    }
}
