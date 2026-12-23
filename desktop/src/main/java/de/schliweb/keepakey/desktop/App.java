package de.schliweb.keepakey.desktop;

import static de.schliweb.keepakey.desktop.Texts.text;

import de.schliweb.keepakey.kdbx.Entry;
import de.schliweb.keepakey.kdbx.Entry.Extra;
import de.schliweb.keepakey.kdbx.Secret;
import de.schliweb.keepakey.desktop.SealedDraft.Editing;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javafx.animation.Animation;
import javafx.animation.KeyFrame;
import javafx.animation.PauseTransition;
import javafx.animation.Timeline;
import javafx.application.Application;
import javafx.application.ColorScheme;
import javafx.application.Platform;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.css.PseudoClass;
import javafx.geometry.Pos;
import javafx.geometry.Rectangle2D;
import javafx.scene.AccessibleAttribute;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.Menu;
import javafx.scene.control.MenuBar;
import javafx.scene.control.MenuItem;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TextField;
import javafx.scene.image.Image;
import javafx.scene.input.InputEvent;
import javafx.scene.input.KeyCombination;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.text.Font;
import javafx.stage.FileChooser;
import javafx.stage.Screen;
import javafx.stage.Stage;
import javafx.util.Duration;

/** The window: locked with a field for the password, or the list of entries and one of them. */
public class App extends Application implements Model.View {
    private static final long LOCK_AFTER = 5 * 60 * 1000;

    /** Time enough to type the present password after the former one. */
    private static final long FOUND_DRAFT_KEPT = 60 * 1000;

    /** The clock ticks every 5 seconds; if it did not, the computer has slept. */
    private static final long SLEPT = 60 * 1000;

    private static final int SHORTEST_PASSWORD = 12;
    private static final String DOTS = "••••••••";
    private static final PseudoClass DARK = PseudoClass.getPseudoClass("dark");
    private static final DateTimeFormatter DATE =
            DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT);

    /** Tells I, l and 1 apart. */
    private static final String EVEN = evenFont();

    private Model model;
    private boolean isStopped;
    private Stage stage;
    private final BooleanProperty busy = new SimpleBooleanProperty();

    /** With the menu, which must stay usable in front of a dialog, e.g. for locking. */
    private final BorderPane window = new BorderPane();

    /** The main view and the dialogs above it. */
    private final StackPane root = new StackPane();

    private final BorderPane main = new BorderPane();
    private final StackPane center = new StackPane();
    private Editor editor;

    // What shows entries is made anew after every locking: it would keep their titles.
    private TextField search;
    private ListView<Entry> list;
    private StackPane detail;
    private Label notice;
    private Label copied;
    private final PauseTransition copiedTimer = new PauseTransition(Duration.seconds(5));
    private Region openView;
    private boolean wasOpen;

    /** Null unless the locked view is shown. */
    private PasswordField password;

    /** In the main view, for the return key; or null. */
    private Button standard;

    private Focus mainFocus;
    private Sheet quitQuestion;
    private boolean isListening = true;

    private MenuItem newItem;
    private MenuItem createItem;
    private MenuItem chooseItem;
    private MenuItem backupItem;
    private MenuItem passwordItem;
    private MenuItem keyFileItem;
    private MenuItem lockItem;
    private MenuItem searchItem;
    private MenuItem editItem;
    private MenuItem trashItem;
    private MenuItem copyUserItem;
    private MenuItem copyPasswordItem;

    // Two clocks: one of them may stand still while the computer sleeps, the other may be set.
    private long lastInput = System.currentTimeMillis();
    private long lastInputNanos = System.nanoTime();
    private long lastTick = System.currentTimeMillis();
    private int ticks;

    /** The system does not say when it sleeps, or may write the key to disk. */
    private boolean isLimited;

    /** It should have been locked while something was being written. */
    private boolean mustLock;

    Path folder() {
        return Settings.defaultFolder();
    }

    Model model() {
        return model;
    }

    /** For trials, like the two above. */
    Editor editor() {
        return editor;
    }

    void passTime(long milliseconds) {
        lastInput -= milliseconds;
    }

    @Override
    public void start(Stage stage) {
        this.stage = stage;
        model = new Model(new Settings(folder()), this);
        openView = makeOpenView();
        main.setCenter(center);
        main.getStyleClass().add("main");
        root.getChildren().add(main);
        window.setTop(makeMenu());
        window.setCenter(root);
        window.getStyleClass().add("window");

        Rectangle2D screen = Screen.getPrimary().getVisualBounds();
        Scene scene =
                new Scene(
                        window,
                        Math.min(900, screen.getWidth() - 20),
                        Math.min(620, screen.getHeight() - 60));
        scene.getStylesheets().add(App.class.getResource("app.css").toExternalForm());
        scene.addEventFilter(InputEvent.ANY, this::touch);
        scene.focusOwnerProperty().addListener((p, before, now) -> protectKeyboard());
        Platform.Preferences preferences = Platform.getPreferences();
        preferences.colorSchemeProperty().addListener((p, before, now) -> showColors(now));
        showColors(preferences.getColorScheme());

        stage.setScene(scene);
        stage.setTitle(text("app"));
        stage.getIcons().add(new Image(App.class.getResourceAsStream("icon.png")));
        stage.setMinWidth(Math.min(640, screen.getWidth()));
        stage.setMinHeight(Math.min(480, screen.getHeight()));
        stage.setOnCloseRequest(
                e -> {
                    if (!mayQuit()) {
                        e.consume();
                    }
                });
        stage.focusedProperty()
                .addListener(
                        (p, before, isFront) -> {
                            protectKeyboard();
                            if (isFront) {
                                model.checkFile();
                                showFileDate();
                            }
                        });
        copiedTimer.setOnFinished(e -> showCopied(null));
        Timeline clock = new Timeline(new KeyFrame(Duration.seconds(5), e -> tick()));
        clock.setCycleCount(Animation.INDEFINITE);
        clock.play();
        boolean isWarned = Sleep.watch(this::beforeSleep);
        isLimited = !isWarned || !Protection.canLock();
        refresh();
        stage.show();
        focusFirst();
    }

    private void showColors(ColorScheme scheme) {
        window.pseudoClassStateChanged(DARK, scheme == ColorScheme.DARK);
    }

    private void protectKeyboard() {
        boolean isPassword = window.getScene().getFocusOwner() instanceof PasswordField;
        Protection.keepKeyboardPrivate(stage.isFocused() && isPassword);
    }

    @Override
    public void stop() {
        isStopped = true;
        Protection.keepKeyboardPrivate(false);
        Clip.clear();
        model.close();
    }

    private boolean mayQuit() {
        if (model.isSaving() || sheets().contains(quitQuestion)) {
            return false;
        }
        boolean isChanged = editor != null && editor.editing().isChanged();
        if (isChanged || model.hasDraft()) {
            quitQuestion =
                    ask(
                            text(isChanged ? "discard.title" : "draft.lose.title"),
                            isChanged ? "" : text("draft.lose.text"),
                            text("discard"),
                            text(isChanged ? "keep" : "cancel"),
                            Platform::exit);
            return false;
        }
        return true;
    }

    // ------------------------------------------------------------ locking by itself

    /** The first movement after a long time must not be what keeps the app open. */
    private void touch(InputEvent event) {
        if (lockIfDue()) {
            event.consume();
        }
        lastInput = System.currentTimeMillis();
        lastInputNanos = System.nanoTime();
    }

    private boolean lockIfDue() {
        long now = System.currentTimeMillis();
        long idle = Math.max(now - lastInput, (System.nanoTime() - lastInputNanos) / 1_000_000);
        // The key of a draft that a former password has found lies open in memory meanwhile.
        long patience = model.holdsFoundDraft() ? FOUND_DRAFT_KEPT : LOCK_AFTER;
        if (!model.isOpen() && !model.isBusy() && idle > patience) {
            forgetTyped();
            return false;
        }
        mustLock = model.isOpen() && (mustLock || idle > LOCK_AFTER || now - lastTick > SLEPT);
        if (!mustLock || model.isWriting()) {
            return false;
        }
        mustLock = false;
        model.lock();
        return true;
    }

    /** A password that was typed but never used, or a draft it has opened. */
    private void forgetTyped() {
        boolean isTyped = password != null && !password.getText().isEmpty();
        if (model.holdsFoundDraft()) {
            model.lock();
        } else if (isTyped) {
            password.clear();
            Memory.wipe();
        }
    }

    /** Less than each system waits: Windows 2 seconds, Linux 5 as a rule, macOS 30. */
    private static final long MOST_PATIENCE =
            switch (System.getProperty("os.name").toLowerCase(Locale.ROOT).charAt(0)) {
                case 'w' -> 1_200_000_000L;
                case 'm' -> 15_000_000_000L;
                default -> 3_000_000_000L;
            };

    /** Nothing that opens the passwords may be in what the system now writes to disk. */
    void beforeSleep(Runnable ready) {
        long until = System.nanoTime() + MOST_PATIENCE;
        Platform.runLater(() -> lockForSleep(until, ready));
    }

    private void lockForSleep(long until, Runnable ready) {
        // Writing needs no key once the new file is encrypted, and goes on after the locking.
        if (model.isEncrypting() && System.nanoTime() < until) {
            PauseTransition soon = new PauseTransition(Duration.millis(50));
            soon.setOnFinished(e -> lockForSleep(until, ready));
            soon.play();
            return;
        }
        try {
            model.lock();
        } finally {
            try {
                if (password != null) {
                    password.clear();
                }
                Clip.clear();
            } finally {
                Memory.wipeNow(ready);
            }
        }
    }

    private void tick() {
        lockIfDue();
        lastTick = System.currentTimeMillis();
        refreshMenu();
        if (++ticks % 12 == 0 && stage.isFocused()) {
            model.checkFile();
        }
    }

    // ------------------------------------------------------------ menu

    private MenuBar makeMenu() {
        newItem = item("menu.new", "Shortcut+N", model::newEntry);
        createItem = item("menu.create", null, this::askForNewDatabase);
        chooseItem = item("menu.open", "Shortcut+O", this::chooseFile);
        backupItem = item("menu.backups", null, this::chooseBackup);
        passwordItem = item("menu.password", null, this::askForNewPassword);
        keyFileItem = item("menu.keyfile", null, this::showKeyFile);
        lockItem = item("menu.lock", "Shortcut+L", model::lock);
        searchItem = item("menu.search", "Shortcut+F", () -> search.requestFocus());
        copyUserItem = item("menu.copyUser", "Shortcut+B", () -> copy(true));
        copyPasswordItem = item("menu.copyPassword", "Shortcut+Shift+C", () -> copy(false));
        editItem = item("edit", "Shortcut+E", model::edit);
        trashItem = item("delete", null, this::askForTrash);
        Menu file = new Menu(text("file"));
        file.getItems()
                .addAll(
                        chooseItem,
                        createItem,
                        backupItem,
                        new SeparatorMenuItem(),
                        passwordItem,
                        keyFileItem,
                        new SeparatorMenuItem(),
                        lockItem);
        boolean isMac = System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("mac");
        if (!isMac) { // there the system adds it
            file.getItems()
                    .add(
                            item(
                                    "menu.quit",
                                    "Shortcut+Q",
                                    () -> {
                                        if (mayQuit()) {
                                            Platform.exit();
                                        }
                                    }));
        }
        Menu entry = new Menu(text("entry"));
        entry.getItems()
                .addAll(
                        newItem,
                        editItem,
                        trashItem,
                        new SeparatorMenuItem(),
                        searchItem,
                        new SeparatorMenuItem(),
                        copyUserItem,
                        copyPasswordItem);
        Menu help = new Menu(text("help"));
        help.getItems().add(item("menu.about", null, this::showAbout));
        MenuBar bar = new MenuBar(file, entry, help);
        bar.setUseSystemMenuBar(true);
        return bar;
    }

    private static MenuItem item(String name, String keys, Runnable action) {
        MenuItem item = new MenuItem(text(name));
        if (keys != null) {
            item.setAccelerator(KeyCombination.valueOf(keys));
        }
        item.setOnAction(e -> action.run());
        return item;
    }

    private void refreshMenu() {
        boolean isFree = !busy.get() && sheets().isEmpty();
        boolean canEdit = isFree && model.canEdit();
        boolean hasEntry = isFree && model.selected() != null;
        newItem.setDisable(!canEdit);
        editItem.setDisable(!canEdit || !hasEntry);
        trashItem.setDisable(!canEdit || !hasEntry);
        chooseItem.setDisable(!isFree);
        createItem.setDisable(!isFree);
        backupItem.setDisable(!isFree);
        passwordItem.setDisable(!canEdit);
        keyFileItem.setDisable(!canEdit);
        lockItem.setDisable(!model.isOpen() || model.isWriting());
        lockButton.setDisable(model.isWriting());
        searchItem.setDisable(!isFree || !model.isOpen());
        copyUserItem.setDisable(!hasEntry || model.selected().userName().isEmpty());
        copyPasswordItem.setDisable(!hasEntry || model.selected().password().isEmpty());
    }

    private void copy(boolean isUserName) {
        Entry entry = model.selected();
        if (entry != null) {
            copy(
                    text(isUserName ? "userName" : "password"),
                    isUserName ? entry.userName() : entry.password().text());
        }
    }

    // ------------------------------------------------------------ choosing files

    /** Null if nothing was chosen. */
    File pick(String title, Path folder, String newName, String... endings) {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(title);
        if (folder != null && isThere(folder)) {
            chooser.setInitialDirectory(folder.toFile());
        }
        if (endings.length > 0) {
            chooser.getExtensionFilters()
                    .add(new FileChooser.ExtensionFilter(String.join(", ", endings), endings));
        }
        if (newName != null) {
            chooser.setInitialFileName(newName);
            return chooser.showSaveDialog(stage);
        }
        return chooser.showOpenDialog(stage);
    }

    private static boolean isThere(Path folder) {
        try {
            return Model.soon(() -> Files.isDirectory(folder));
        } catch (IOException e) {
            return false;
        }
    }

    private void chooseFile() {
        Path now = model.path();
        boolean hasPlace = now != null && !model.isBackup();
        choose(pick(text("choose"), hasPlace ? now.getParent() : null, null, "*.kdbx"));
    }

    private void askForNewDatabase() {
        Sheet sheet = new Sheet(text("create.title"), busy);
        sheet.addText(text("key.hint"), "muted");
        PasswordField fresh = sheet.addPassword(text("create.password"));
        PasswordField again = sheet.addPassword(text("create.again"));
        if (model.hasDraft()) {
            sheet.addText(text("draft.lose.text"), "notice");
        }
        sheet.addCancel(text("cancel"), () -> close(sheet));
        sheet.addDefault(
                text("create"),
                () -> {
                    String problem = problem(fresh.getText(), again.getText());
                    sheet.setError(problem);
                    if (problem != null) {
                        return;
                    }
                    File chosen = pick(text("create"), null, text("create.name"), "*.kdbx");
                    if (chosen != null && sheets().contains(sheet)) { // not locked meanwhile
                        model.create(
                                fresh.getText().toCharArray(), chosen.toPath(), sheet::setError);
                    }
                });
        open(sheet);
    }

    private void chooseBackup() {
        choose(pick(text("menu.backups"), model.backups(), null, "*.kdbx"));
    }

    private void choose(File chosen) {
        if (chosen == null) {
            return;
        }
        Path path = chosen.toPath();
        if (model.hasDraft() && !path.toAbsolutePath().normalize().equals(model.path())) {
            ask(
                    text("draft.lose.title"),
                    text("draft.lose.text"),
                    text("discard"),
                    text("cancel"),
                    () -> model.choose(path));
        } else {
            model.choose(path);
        }
        focusFirst();
    }

    private void chooseKeyFile() {
        File chosen = pick(text("keyfile.choose"), null, null);
        if (chosen != null) {
            model.chooseKeyFile(chosen.toPath());
            focusFirst();
        }
    }

    // ------------------------------------------------------------ what is shown

    @Override
    public void refresh() {
        if (isStopped) {
            return; // locking on the way out; there is no window left to draw
        }
        boolean wasBusy = busy.get();
        Sheet top = sheets().isEmpty() ? null : (Sheet) sheets().getLast();
        if (model.isBusy() && !wasBusy && top != null) {
            top.rememberFocus(); // what is disabled loses it
        }
        busy.set(model.isBusy());
        if (!busy.get() && wasBusy && top != null) {
            top.restoreFocus();
        }
        if (model.isOpen()) {
            wasOpen = true;
            if (password != null) {
                password.clear();
                password = null;
                standard = null;
                search.clear();
            }
            showList();
            if (center.getChildren().isEmpty() || center.getChildren().getFirst() != openView) {
                center.getChildren().setAll(openView);
                window.applyCss(); // before that, what is inside is not in the window yet
                window.layout();
                search.requestFocus();
            }
        } else {
            if (wasOpen) {
                wasOpen = false;
                shown = null;
                openView = makeOpenView();
            }
            String typed = password == null ? "" : password.getText();
            standard = null;
            center.getChildren().setAll(makeLockedView());
            activate();
            if (password != null && busy.get()) {
                password.setText(typed);
            }
            if (wasBusy || typed.isEmpty()) {
                focusFirst();
            }
        }
        refreshMenu();
    }

    private void focusFirst() {
        if (password != null && sheets().isEmpty()) {
            password.requestFocus();
        }
    }

    private final Label fileDate = Sheet.label("", "muted", "middle");

    private Region makeLockedView() {
        VBox box = new VBox(14);
        box.getStyleClass().add("locked");
        box.setMaxWidth(380);
        box.setAlignment(Pos.CENTER);
        password = null;
        Path path = model.path();
        if (path == null) {
            box.getChildren().add(Sheet.label(text("choose.hint"), "middle"));
            standard = wide(text("choose"), this::chooseFile);
            box.getChildren().addAll(standard, wide(text("menu.create"), this::askForNewDatabase));
            return box;
        }
        Label name = Sheet.label(path.getFileName().toString(), "heading", "middle");
        box.getChildren().addAll(name, fileDate);
        showFileDate();
        if (model.isBackup()) {
            box.getChildren().add(Sheet.label(text("backup"), "notice"));
        }
        if (model.hasDraft()) {
            box.getChildren().add(Sheet.label(text("draft.waiting"), "notice"));
        }
        password = new PasswordField();
        password.setPromptText(text("password"));
        password.setAccessibleText(text("password"));
        password.disableProperty().bind(busy);
        if (busy.get()) {
            ProgressIndicator progress = new ProgressIndicator();
            progress.setPrefSize(28, 28);
            Button cancel = wide(text("cancel"), model::lock);
            cancel.setCancelButton(true);
            String doing = text(model.waitsForSaving() ? "unlocking.saving" : "unlocking");
            box.getChildren()
                    .addAll(password, Sheet.label(doing, "muted", "middle"), progress, cancel);
            return box;
        }
        standard = wide(text("unlock"), this::unlock);
        box.getChildren().addAll(password, standard);
        if (model.message() != null) {
            box.getChildren().add(Sheet.label(model.message(), "error"));
            password.setAccessibleHelp(model.message());
        } else if (model.hasDraft()) {
            password.setAccessibleHelp(text("draft.waiting"));
        }
        Path keyFile = model.keyFile();
        if (keyFile != null) {
            String text = text("withKeyFile", keyFile.getFileName());
            box.getChildren().add(Sheet.label(text, "muted", "middle"));
        }
        if (model.offersKeyFile()) {
            String text = text(keyFile == null ? "keyfile.choose" : "keyfile.other");
            box.getChildren().add(wide(text, this::chooseKeyFile));
        }
        box.getChildren()
                .add(
                        model.isBackup()
                                ? wide(text("backup.back"), model::backToOwnFile)
                                : wide(text("choose.other"), this::chooseFile));
        // Asked every time: the system may also refuse a page for a key later, at its limit.
        if (isLimited || !Protection.locksAll()) {
            box.getChildren().add(Sheet.label(text("limited"), "muted", "middle"));
        }
        if (About.isOld()) {
            box.getChildren().add(Sheet.label(text("about.old", About.PLACE), "muted", "middle"));
        }
        return box;
    }

    private static Button wide(String text, Runnable action) {
        Button button = new Button(text);
        button.setMaxWidth(Double.MAX_VALUE);
        button.setOnAction(e -> action.run());
        return button;
    }

    /** Beside the JavaFX thread: a network share may take its time, or not answer at all. */
    private void showFileDate() {
        Path path = model.path();
        if (path == null || model.isOpen()) {
            return;
        }
        Thread.ofVirtual()
                .start(
                        () -> {
                            String text;
                            try {
                                text = text("asOf", date(Files.getLastModifiedTime(path).toInstant()));
                            } catch (IOException e) {
                                text = text("unreachable", path.getFileName());
                            }
                            String result = text;
                            Platform.runLater(
                                    () -> {
                                        if (path.equals(model.path())) {
                                            fileDate.setText(result);
                                        }
                                    });
                        });
    }

    private static String date(Instant instant) {
        return DATE.format(instant.atZone(ZoneId.systemDefault()));
    }

    private void unlock() {
        if (password != null && !password.getText().isEmpty()) {
            char[] typed = password.getText().toCharArray();
            password.clear();
            model.unlock(typed);
        }
    }

    private Region makeOpenView() {
        search = new Inputs.Line();
        list = new ListView<>();
        detail = new StackPane();
        notice = Sheet.label("", "notice");
        copied = Sheet.label("", "copied");
        lockButton = new Button();
        search.setPromptText(text("search"));
        search.setAccessibleText(text("search"));
        search.textProperty()
                .addListener(
                        (p, before, now) -> {
                            if (model.isOpen()) {
                                showList();
                            }
                        });
        search.setOnAction(e -> list.requestFocus());
        HBox.setHgrow(search, Priority.ALWAYS);
        Button add = new Button(text("menu.new"));
        add.setMinWidth(Region.USE_PREF_SIZE);
        add.setOnAction(e -> model.newEntry());
        newButton = add;
        list.setCellFactory(view -> new EntryCell());
        list.setPlaceholder(new Label());
        list.getSelectionModel()
                .selectedItemProperty()
                .addListener(
                        (p, before, now) -> {
                            if (isListening) {
                                model.select(now == null ? null : now.id());
                                showDetail();
                                refreshMenu();
                            }
                        });
        VBox.setVgrow(list, Priority.ALWAYS);
        lockButton.setText(text("lock"));
        lockButton.setOnAction(e -> model.lock());
        VBox left = new VBox(10, new HBox(8, search, add), list, lockButton);
        left.getStyleClass().add("side");
        left.setMinWidth(260);
        ScrollPane scroll = new ScrollPane(detail);
        scroll.setFitToWidth(true);
        scroll.setFitToHeight(true);
        VBox.setVgrow(scroll, Priority.ALWAYS);
        VBox right = new VBox(notice, scroll, copied);
        right.setMinWidth(320);
        SplitPane split = new SplitPane(left, right);
        split.setDividerPositions(0.38);
        SplitPane.setResizableWithParent(left, false);
        showCopied(null);
        return split;
    }

    private Button newButton;
    private Button lockButton;

    private static final class EntryCell extends ListCell<Entry> {
        private final Label title = new Label();
        private final Label more = new Label();
        private final VBox box = new VBox(1, title, more);

        EntryCell() {
            more.getStyleClass().add("muted");
            setPrefWidth(0); // no scrolling sideways
        }

        @Override
        protected void updateItem(Entry entry, boolean isEmpty) {
            super.updateItem(entry, isEmpty);
            if (isEmpty || entry == null) {
                setGraphic(null);
                setAccessibleText(null);
                return;
            }
            title.setText(titleOf(entry));
            more.setText(
                    Entry.oneLine(entry.userName().isEmpty() ? entry.path() : entry.userName()));
            more.setVisible(!more.getText().isEmpty());
            more.setManaged(more.isVisible());
            setAccessibleText(
                    more.isVisible() ? title.getText() + ", " + more.getText() : title.getText());
            setGraphic(box);
        }
    }

    private static String evenFont() {
        List<String> known = Font.getFamilies();
        for (String name : List.of("Menlo", "Consolas", "DejaVu Sans Mono", "Liberation Mono")) {
            if (known.contains(name)) {
                return "-fx-font-family: '" + name + "'";
            }
        }
        return "-fx-font-family: 'Monospaced'";
    }

    private static String titleOf(Entry entry) {
        return entry.title().isEmpty() ? text("noTitle") : Entry.oneLine(entry.title());
    }

    private void showList() {
        String[] words = words();
        List<Entry> found = model.entries().stream().filter(e -> matches(e, words)).toList();
        Entry chosen = model.selected();
        isListening = false;
        if (!list.getItems().equals(found)) {
            list.getItems().setAll(found);
        }
        if (found.size() == 1) {
            chosen = found.getFirst();
        } else if (!found.contains(chosen)) {
            chosen = null;
        }
        if (chosen == null) {
            list.getSelectionModel().clearSelection();
        } else {
            int at = found.indexOf(chosen);
            if (list.getSelectionModel().getSelectedIndex() != at) {
                list.getSelectionModel().clearAndSelect(at);
                list.scrollTo(Math.max(0, at - 3));
            }
        }
        isListening = true;
        model.select(chosen == null ? null : chosen.id());
        String none = text(model.entries().isEmpty() ? "empty" : "nothing");
        list.setPlaceholder(Sheet.label(none, "muted"));
        newButton.setVisible(!model.isBackup());
        newButton.setManaged(!model.isBackup());
        newButton.setDisable(busy.get() || model.isDoubtful());
        String message = model.isBackup() ? text("backup") : model.notice();
        notice.setText(message == null ? "" : message);
        notice.setVisible(message != null);
        notice.setManaged(message != null);
        showDetail();
        refreshMenu();
    }

    private String[] words() {
        return search.getText().toLowerCase(Locale.ROOT).strip().split("\\s+");
    }

    /** What was searched for before must not hide it, or show another one in its place. */
    @Override
    public void saved() {
        Entry entry = model.selected();
        if (entry != null && !matches(entry, words())) {
            search.clear();
        }
        showList();
    }

    /** Never in passwords or hidden fields: the result would give them away. */
    private static boolean matches(Entry entry, String[] words) {
        StringBuilder all = new StringBuilder();
        for (String one :
                List.of(
                        entry.title(),
                        entry.userName(),
                        entry.url(),
                        entry.notes(),
                        entry.path())) {
            all.append(one).append('\n');
        }
        for (Extra extra : entry.extras()) {
            all.append(extra.name()).append('\n').append(extra.hidden() ? "" : extra.value().text());
            all.append('\n');
        }
        String text = all.toString().toLowerCase(Locale.ROOT);
        for (String word : words) {
            if (!text.contains(word)) {
                return false;
            }
        }
        return true;
    }

    private Entry shown;

    private void showDetail() {
        Entry entry = model.selected();
        if (entry == null) {
            shown = null;
            detail.getChildren().setAll(Sheet.label(text("pick"), "muted"));
            return;
        }
        boolean isFixed = busy.get() || model.isDoubtful();
        if (entry == shown && !detail.getChildren().isEmpty() && detailBusy == isFixed) {
            return; // what is shown stays shown
        }
        shown = entry;
        forgetShown();
        detailBusy = isFixed;
        VBox box = new VBox(14);
        box.getStyleClass().add("detail");
        box.getChildren().add(Sheet.label(titleOf(entry), "heading"));
        if (!entry.path().isEmpty()) {
            box.getChildren().add(Sheet.label(Entry.oneLine(entry.path()), "muted"));
        }
        addRow(box, text("userName"), Secret.plain(entry.userName()), false);
        addRow(box, text("password"), entry.password(), true);
        addRow(box, text("url"), Secret.plain(entry.url()), false);
        for (Extra extra : entry.extras()) {
            addRow(box, Entry.oneLine(extra.name()), extra.value(), extra.hidden());
        }
        addRow(box, text("notes"), Secret.plain(entry.notes()), false);
        addRow(box, text("previous"), entry.previousPassword(), true);
        for (int i = 0; i < entry.attachments().size(); i++) {
            addAttachment(box, entry, i, isFixed);
        }
        if (entry.changed() != null) {
            box.getChildren().add(Sheet.label(text("changed", date(entry.changed())), "muted"));
        }
        if (!model.isBackup()) {
            Button edit = new Button(text("edit"));
            edit.setOnAction(e -> model.edit());
            Button trash = new Button(text("delete"));
            trash.setOnAction(e -> askForTrash());
            edit.setDisable(busy.get() || model.isDoubtful());
            trash.setDisable(busy.get() || model.isDoubtful());
            box.getChildren().add(new HBox(8, edit, trash));
            if (busy.get()) {
                box.getChildren().add(Sheet.label(text("working"), "muted"));
            }
        }
        detail.getChildren().setAll(box);
    }

    private boolean detailBusy;

    /** Something hidden has been looked at since the memory was last overwritten. */
    private boolean wasShown;

    private void forgetShown() {
        if (wasShown && model.isOpen()) {
            wasShown = false;
            Memory.wipe();
        }
    }

    /** In lines, as notes have them; what is copied stays as it is. */
    private static String visible(Secret value) {
        StringBuilder all = new StringBuilder();
        for (String line : value.text().split("\\R", -1)) {
            all.append(all.isEmpty() ? "" : "\n");
            all.append(Entry.oneLine(line.replace("\t", "    ")));
        }
        return all.toString();
    }

    /** Decrypted only when it is shown or copied. */
    private void addRow(VBox box, String name, Secret value, boolean isHidden) {
        if (value.isEmpty()) {
            return;
        }
        Label content = Sheet.label(isHidden ? DOTS : visible(value));
        content.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(content, Priority.ALWAYS);
        HBox row = new HBox(8, content);
        row.setAlignment(Pos.CENTER_LEFT);
        if (isHidden) {
            content.setStyle(EVEN);
            content.setAccessibleText(text("hidden"));
            Button show = small("do.show", text("show", name));
            show.setOnAction(
                    e -> {
                        boolean isShown = !content.getText().equals(DOTS);
                        content.setText(isShown ? DOTS : visible(value));
                        wasShown = true;
                        if (isShown) {
                            forgetShown();
                        }
                        content.setAccessibleText(isShown ? text("hidden") : null);
                        show.setText(text(isShown ? "do.show" : "do.hide"));
                        show.setAccessibleText(text(isShown ? "show" : "hide", name));
                    });
            row.getChildren().add(show);
        }
        Button copy = small("do.copy", text("copy", name));
        copy.setOnAction(e -> copy(name, value.text()));
        row.getChildren().add(copy);
        box.getChildren().add(new VBox(2, Sheet.label(name, "name"), row));
    }

    /** Not shown: what is attached may be a key. It can be saved where the user says. */
    private void addAttachment(VBox box, Entry entry, int place, boolean isFixed) {
        Entry.Attachment attachment = entry.attachments().get(place);
        String name = fileName(attachment.name());
        Label content = Sheet.label(text("attachment.is", name, size(attachment.size())));
        content.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(content, Priority.ALWAYS);
        Button save = small("do.save", text("attachment.save", name));
        save.setDisable(isFixed);
        save.setOnAction(
                e ->
                        ask(
                                text("attachment.title", name),
                                text("attachment.text"),
                                text("attachment.choose"),
                                text("cancel"),
                                () -> {
                                    File chosen = pick(text("attachment.title", name), null, name);
                                    if (chosen != null) {
                                        model.saveAttachment(entry.id(), place, chosen.toPath());
                                    }
                                }));
        HBox row = new HBox(8, content, save);
        row.setAlignment(Pos.CENTER_LEFT);
        box.getChildren().add(new VBox(2, Sheet.label(text("attachment"), "name"), row));
    }

    /** The name comes from the file: nothing in it may look like another name or lead elsewhere. */
    static String fileName(String name) {
        String plain = Entry.oneLine(name).replaceAll("[/\\\\:*?\"<>|]", "_").strip();
        return plain.isEmpty() || plain.startsWith(".") ? text("attachment") + plain : plain;
    }

    private static String size(long bytes) {
        if (bytes < 1000) {
            return text("size.bytes", bytes);
        }
        return bytes < 1_000_000 ? text("size.kb", bytes / 1000.0) : text("size.mb", bytes / 1_000_000.0);
    }

    private static Button small(String name, String description) {
        Button button = new Button(text(name));
        button.setAccessibleText(description);
        button.setMinWidth(Region.USE_PREF_SIZE);
        return button;
    }

    private void copy(String name, String value) {
        Clip.copy(value);
        showCopied(text("copied", name));
        copiedTimer.playFromStart();
        Node at = window.getScene().getFocusOwner();
        if (at != null) { // for screen readers
            at.setAccessibleHelp(text("copied", name));
            at.notifyAccessibleAttributeChanged(AccessibleAttribute.HELP);
        }
    }

    private void showCopied(String message) {
        copied.setText(message == null ? "" : message);
        copied.setVisible(message != null);
        copied.setManaged(message != null);
    }

    // ------------------------------------------------------------ dialogs

    private List<Node> sheets() {
        return root.getChildren().subList(1, root.getChildren().size());
    }

    private void open(Sheet sheet) {
        if (sheets().isEmpty()) {
            mainFocus = Focus.of(window.getScene());
        } else {
            ((Sheet) sheets().getLast()).rememberFocus();
        }
        root.getChildren().add(sheet);
        sheetsChanged();
        sheet.focus();
        activate();
    }

    private void close(Sheet sheet) {
        boolean wasTop = root.getChildren().getLast() == sheet;
        boolean wasEditor = editor != null && editor.sheet() == sheet;
        root.getChildren().remove(sheet);
        if (wasEditor) {
            editor = null;
        }
        sheetsChanged();
        if (!wasTop) {
            return;
        }
        if (!sheets().isEmpty()) {
            ((Sheet) sheets().getLast()).restoreFocus();
        } else if (!model.isOpen()) {
            focusFirst();
        } else if (mainFocus == null || !mainFocus.restore()) {
            list.requestFocus();
        }
        if (sheets().isEmpty()) {
            mainFocus = null;
        }
        activate();
        if (wasEditor) {
            model.editorClosed();
        }
    }

    /** See {@link Sheet#setActive}; the last one to be told gets the return key. */
    private void activate() {
        if (standard != null) {
            standard.setDefaultButton(false);
        }
        sheets().forEach(sheet -> ((Sheet) sheet).setActive(false));
        window.applyCss();
        if (!sheets().isEmpty()) {
            ((Sheet) sheets().getLast()).setActive(true);
        } else if (standard != null) {
            standard.setDefaultButton(true);
        }
    }

    /** Only the topmost takes keys and clicks. */
    private void sheetsChanged() {
        Node last = root.getChildren().getLast();
        root.getChildren().forEach(node -> node.setDisable(node != last));
        refreshMenu();
    }

    @Override
    public void closeDialogs() {
        sheets().clear();
        editor = null;
        mainFocus = null; // what was shown hangs on it
        sheetsChanged();
        activate();
    }

    @Override
    public void problem(String text) {
        info(text("problem"), text, () -> {});
    }

    @Override
    public void info(String title, String text, Runnable seen) {
        open(
                Sheet.message(
                        title,
                        text,
                        busy,
                        sheet -> {
                            close(sheet);
                            seen.run();
                        }));
    }

    private void showAbout() {
        info(text("app") + " " + About.version(), text("about.text", About.java(), About.PLACE), () -> {});
    }

    @Override
    public void question(
            String title, String text, String yes, String no, Runnable action, Runnable otherwise) {
        Sheet sheet = new Sheet(title, busy);
        sheet.addText(text);
        Button first =
                sheet.addCancel(
                        no,
                        () -> {
                            close(sheet);
                            otherwise.run();
                        });
        sheet.setFirst(first);
        sheet.addButton(
                yes,
                () -> {
                    close(sheet);
                    action.run();
                });
        open(sheet);
    }

    /** The harmless answer is marked: what is asked for here cannot be taken back. */
    private Sheet ask(String title, String text, String yes, String no, Runnable action) {
        Sheet sheet = new Sheet(title, busy);
        if (!text.isEmpty()) {
            sheet.addText(text);
        }
        sheet.setFirst(sheet.addCancel(no, () -> close(sheet)));
        sheet.addButton(
                yes,
                () -> {
                    close(sheet);
                    action.run();
                });
        open(sheet);
        return sheet;
    }

    private void askForTrash() {
        Entry entry = model.selected();
        if (!model.canEdit() || entry == null) {
            return;
        }
        // Whatever is selected by the time of the answer: it is about this one.
        int at = list.getItems().indexOf(entry);
        int next = at + 1 < list.getItems().size() ? at + 1 : at - 1;
        String neighbour = next < 0 ? null : list.getItems().get(next).id();
        ask(
                text("trash.title", titleOf(entry)),
                text("trash.text"),
                text("trash"),
                text("cancel"),
                () -> model.trash(entry.id(), neighbour));
    }

    @Override
    public void conflict(boolean isEditing) {
        Sheet sheet = new Sheet(text("conflict.title"), busy);
        sheet.addText(text("conflict.text"));
        sheet.addCancel(text("cancel"), () -> close(sheet));
        sheet.addDefault(
                text(isEditing ? "reload.keep" : "reload"),
                () -> {
                    close(sheet);
                    model.reload();
                });
        open(sheet);
    }

    @Override
    public void edit(Editing editing, String message) {
        if (editor != null) {
            root.getChildren().remove(editor.sheet());
            editor = null;
        }
        Sheet sheet = new Sheet(text(editing.isNew() ? "edit.new" : "edit"), busy);
        Editor opened = new Editor(editing, model.groups(), message, sheet);
        sheet.addCancel(
                text("cancel"),
                () -> {
                    if (opened.editing().isChanged()) {
                        ask(
                                text("discard.title"),
                                "",
                                text("discard"),
                                text("keep"),
                                () -> close(sheet));
                    } else {
                        close(sheet);
                    }
                });
        sheet.addDefault(
                text("save"),
                () -> {
                    String problem = opened.problem();
                    sheet.setError(problem);
                    if (problem == null) {
                        model.save(opened.editing());
                    }
                });
        open(sheet);
        editor = opened;
    }

    @Override
    public Editing editing() {
        return editor == null ? null : editor.editing();
    }

    @Override
    public void closeEditor() {
        if (editor != null) {
            close(editor.sheet());
        }
    }

    private void askForNewPassword() {
        Sheet sheet = new Sheet(text("key.title"), busy);
        sheet.addText(text("key.hint"), "muted");
        PasswordField current = sheet.addPassword(text("key.current"));
        PasswordField fresh = sheet.addPassword(text("key.new"));
        PasswordField again = sheet.addPassword(text("key.again"));
        if (model.isOldFormat()) {
            sheet.addText(text("key.convert"), "muted");
        }
        sheet.addCancel(text("cancel"), () -> close(sheet));
        sheet.addDefault(
                text("key.change"),
                () -> {
                    String problem = problem(fresh.getText(), again.getText());
                    sheet.setError(problem);
                    if (problem == null) {
                        model.changePassword(
                                current.getText().toCharArray(),
                                fresh.getText().toCharArray(),
                                sheet::setError);
                    }
                });
        open(sheet);
    }

    private static String problem(String fresh, String again) {
        if (fresh.codePointCount(0, fresh.length()) < SHORTEST_PASSWORD) {
            return text("key.short", SHORTEST_PASSWORD);
        }
        return fresh.equals(again) ? null : text("key.differ");
    }

    private void showKeyFile() {
        Sheet sheet = new Sheet(text("keyfile"), busy);
        boolean isUsed = model.usesKeyFile();
        if (isUsed) {
            sheet.addText(text("withKeyFile", model.keyFile().toString()));
        } else {
            sheet.addText(text("keyfile.hint"));
        }
        sheet.addText(text("keyfile.warn"), "notice");
        if (!isUsed && model.isOldFormat()) {
            sheet.addText(text("key.convert"), "muted");
        }
        PasswordField current = sheet.addPassword(text("key.current"));
        sheet.addCancel(text("cancel"), () -> close(sheet));
        sheet.addDefault(
                text(isUsed ? "keyfile.remove" : "keyfile.create"),
                () -> {
                    char[] typed = current.getText().toCharArray();
                    boolean isHandedOn = false; // the model overwrites what it gets
                    try {
                        sheet.setError(null);
                        if (isUsed) {
                            isHandedOn = true;
                            model.removeKeyFile(typed, sheet::setError);
                            return;
                        }
                        if (!model.isPassword(typed.clone())) {
                            sheet.setError(text("key.wrong"));
                            return;
                        }
                        String name = model.path().getFileName().toString();
                        String stem = name.replaceFirst("\\.[^.]*$", "");
                        File chosen = pick(text("keyfile.create"), null, stem + ".keyx");
                        if (chosen != null && model.isOpen()) {
                            isHandedOn = true;
                            model.addKeyFile(typed, chosen.toPath(), sheet::setError);
                        }
                    } finally {
                        if (!isHandedOn) { // wrong, given up, or locked in the meantime
                            Arrays.fill(typed, '\0');
                        }
                    }
                });
        open(sheet);
    }
}
