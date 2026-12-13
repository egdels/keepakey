package de.schliweb.keepakey;

import android.content.Context;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;

/**
 * The database as it was last opened, encrypted as it is. It steps in when the file itself is
 * missing or incomplete, e.g. after an interrupted synchronisation. Only this app can read it, and
 * it is in no backup.
 */
final class LastCopy {
    private final File file;

    LastCopy(Context context) {
        file = new File(context.getNoBackupFilesDir(), "last.kdbx");
    }

    byte[] read() throws IOException {
        if (!file.exists()) {
            throw new FileNotFoundException();
        }
        return Files.readAllBytes(file.toPath());
    }

    void write(byte[] database) throws IOException {
        if (file.exists() && Arrays.equals(read(), database)) {
            return;
        }
        File fresh = new File(file.getPath() + ".new");
        Files.write(fresh.toPath(), database);
        Files.move(fresh.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE);
    }

    void forget() {
        file.delete();
    }
}
