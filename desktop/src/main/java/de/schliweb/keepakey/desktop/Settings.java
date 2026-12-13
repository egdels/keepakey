package de.schliweb.keepakey.desktop;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.Properties;

/** Where the app keeps its files, and which database and key file were chosen. No secrets. */
final class Settings {
    private static final String FILE = "file";
    private static final String KEY_FILE = "keyFile";
    private static final String WEAK = "toldWeak";

    private final Path folder;
    private final Properties values = new Properties();

    Settings(Path folder) {
        this.folder = folder;
        try (InputStream in = Files.newInputStream(store())) {
            values.load(in);
        } catch (IOException | IllegalArgumentException e) {
            // the first start, or damaged: the file is chosen again
        }
    }

    static Path defaultFolder() {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        Path home = Path.of(System.getProperty("user.home"));
        if (os.contains("win")) {
            // Not just "KeepAKey": an installation for one user goes there, and whatever lies in
            // its folder is deleted with every update.
            return variable("LOCALAPPDATA", home.resolve("AppData/Local"))
                    .resolve("Schliweb")
                    .resolve("KeepAKey");
        }
        if (os.contains("mac")) {
            return home.resolve("Library/Application Support/KeepAKey");
        }
        return variable("XDG_DATA_HOME", home.resolve(".local/share")).resolve("keepakey");
    }

    private static Path variable(String name, Path otherwise) {
        String value = System.getenv(name);
        return value == null || value.isBlank() || !Path.of(value).isAbsolute()
                ? otherwise
                : Path.of(value);
    }

    private Path store() {
        return folder.resolve("settings.properties");
    }

    Path backups() {
        return folder.resolve("Backups");
    }

    Path file() {
        return path(FILE);
    }

    /** A key file belongs to one database, so another one starts without. */
    synchronized void setFile(Path file) {
        if (!file.equals(file())) {
            values.remove(KEY_FILE);
            values.remove(WEAK);
        }
        set(FILE, file);
    }

    Path keyFile() {
        return path(KEY_FILE);
    }

    void setKeyFile(Path file) {
        set(KEY_FILE, file);
    }

    /** Unless another database has been chosen in the meantime. */
    synchronized void setKeyFile(Path file, Path database) {
        if (database.equals(file())) {
            setKeyFile(file);
        }
    }

    /** Whether it was already said that the file's key derivation is an old one. */
    boolean toldWeak() {
        return path(WEAK) != null;
    }

    void setToldWeak() {
        set(WEAK, file());
    }

    private synchronized Path path(String name) {
        String value = values.getProperty(name);
        try {
            return value == null ? null : Path.of(value);
        } catch (InvalidPathException e) {
            return null;
        }
    }

    private synchronized void set(String name, Path path) {
        if (path == null) {
            values.remove(name);
        } else {
            values.setProperty(name, path.toString());
        }
        try {
            VaultFile.makePrivateFolder(folder);
            VaultFile.removeLeftOvers(folder, "settings");
            Path fresh = Files.createTempFile(folder, "settings", ".tmp");
            try (OutputStream out = Files.newOutputStream(fresh)) {
                values.store(out, null);
            }
            Files.move(
                    fresh,
                    store(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            // then it has to be chosen again the next time
        }
    }
}
