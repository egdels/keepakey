package de.schliweb.keepakey;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.graphics.Typeface;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.text.Editable;
import android.text.format.Formatter;
import android.text.TextWatcher;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import de.schliweb.keepakey.kdbx.Entry;
import de.schliweb.keepakey.kdbx.KdbxException;
import de.schliweb.keepakey.kdbx.KeyFile;
import de.schliweb.keepakey.kdbx.Secret;
import de.schliweb.keepakey.kdbx.Vault;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.text.DateFormat;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import javax.crypto.Cipher;

/**
 * The whole app: locked, the list of entries, or one entry. What was read is only kept in this
 * object, so it is gone with the lock, and with the activity.
 */
public final class MainActivity extends Activity {
    private static final int CHOOSE = 1;
    private static final int CHOOSE_KEY_FILE = 2;
    private static final int SAVE_ATTACHMENT = 3;

    /** Any file may serve as a key file, but one this large was picked by mistake. */
    private static final int MAX_KEY_FILE = 16 << 20;

    /** Without a touch, and after leaving the app (long enough to paste a password elsewhere). */
    private static final long LOCK_AFTER_IDLE = 120_000;

    private static final long LOCK_AFTER_LEAVING = 60_000;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable lockLater = this::lock;
    private final List<Entry> shown = new ArrayList<>();
    private final BroadcastReceiver screenOff =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    lock();
                }
            };

    private SharedPreferences settings;
    private QuickUnlock quick;
    private LastCopy lastCopy;
    private KeyFileStore keyFile;

    /** Which databases were last opened with the key file: what {@link Vault#id} says of them. */
    private static final String KEY_FILE_OF = "key_file_of";

    /** The same without saying which database, as the first version noted it. */
    private static final String NEEDS_KEY_FILE = "needs_key_file";

    /** The place of the file the last copy was made from. */
    private static final String COPY_OF = "copy_of";

    private static final String TOLD_WEAK = "told_weak";

    /** The file itself while the last copy is shown instead, or null; see {@link #accept}. */
    private Outcome doubtful;

    private AlertDialog question;

    /** Something was decrypted in this process. */
    private static boolean hadSecrets;

    /** How many of this class can be seen: Android may replace one, e.g. when the colors change. */
    private static int visible;

    /** The system shows its files; the app comes back from there. */
    private static boolean isChoosing;

    private final Runnable end = this::end;

    private CancellationSignal prompt;
    private List<Entry> entries;

    /** Null while locked. */
    private Vault vault;

    /** The attachment a place is being chosen for: the entry's id and its place there; or null. */
    private String savingOf;

    private int savingPlace;
    private Adapter adapter;
    private long lockAt;
    private boolean started;
    private Object backCallback;

    /**
     * Counts the attempts to unlock, so that one the user has left behind has no effect. Only the
     * main thread changes it.
     */
    private volatile int attempt;

    /** Counts how often everything was removed, so that a thread from before stores nothing. */
    private volatile int removals;

    /** Held while something is stored or removed for good; see {@link #forgetAll}. */
    private final Object stored = new Object();

    private Thread worker;

    /** Counts the questions for the file's name and date, whose answer may come late. */
    private int lookup;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        if (Build.VERSION.SDK_INT >= 31) {
            getWindow().setHideOverlayWindows(true);
        }
        settings = getSharedPreferences("settings", MODE_PRIVATE);
        lastCopy = new LastCopy(this);
        keyFile = new KeyFileStore(settings);
        quick = new QuickUnlock(this, settings);
        setContentView(R.layout.main);
        View root = findViewById(R.id.root);
        root.setOnApplyWindowInsetsListener(MainActivity::keepClearOfBars);

        findViewById(R.id.choose).setOnClickListener(v -> choose(CHOOSE));
        findViewById(R.id.key_file).setOnClickListener(v -> choose(CHOOSE_KEY_FILE));
        findViewById(R.id.unlock)
                .setOnClickListener(
                        v -> {
                            if (file() == null) {
                                choose(CHOOSE);
                            } else {
                                unlock();
                            }
                        });
        findViewById(R.id.biometric).setOnClickListener(v -> unlockQuickly());
        findViewById(R.id.quick)
                .setOnClickListener(
                        v -> {
                            if (!((CheckBox) v).isChecked()) {
                                quick.forget();
                                showFile();
                            }
                        });
        EditText master = findViewById(R.id.master);
        master.setOnEditorActionListener(
                (v, action, event) -> {
                    if (event == null || event.getAction() == KeyEvent.ACTION_DOWN) {
                        unlock();
                    }
                    return true;
                });

        adapter = new Adapter();
        ListView list = findViewById(R.id.entries);
        list.setAdapter(adapter);
        list.setEmptyView(findViewById(R.id.empty));
        list.setOnItemClickListener((parent, view, position, id) -> open(shown.get(position)));
        EditText search = findViewById(R.id.search);
        search.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                    @Override
                    public void onTextChanged(CharSequence s, int start, int before, int count) {}

                    @Override
                    public void afterTextChanged(Editable s) {
                        touched();
                        filter();
                        listenForBack();
                    }
                });
        findViewById(R.id.accept)
                .setOnClickListener(
                        v -> {
                            if (doubtful != null) {
                                accept();
                            } else { // it may have got one elsewhere
                                choose(CHOOSE_KEY_FILE);
                            }
                        });
        findViewById(R.id.forget).setOnClickListener(v -> askToForget());
        this.<TextView>findViewById(R.id.version)
                .setText(getString(R.string.version, BuildConfig.VERSION_NAME));
        findViewById(R.id.lock).setOnClickListener(v -> lock());
        findViewById(R.id.lock_detail).setOnClickListener(v -> lock());
        findViewById(R.id.back).setOnClickListener(v -> closeEntry());

        registerReceiver(screenOff, new IntentFilter(Intent.ACTION_SCREEN_OFF));
        lock();
    }

    @SuppressWarnings("deprecation") // the replacement needs Android 11
    private static WindowInsets keepClearOfBars(View view, WindowInsets insets) {
        if (Build.VERSION.SDK_INT >= 30) {
            android.graphics.Insets space =
                    insets.getInsets(
                            WindowInsets.Type.systemBars()
                                    | WindowInsets.Type.displayCutout()
                                    | WindowInsets.Type.ime());
            view.setPadding(space.left, space.top, space.right, space.bottom);
        } else {
            view.setPadding(
                    insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom());
        }
        return insets;
    }

    @Override
    protected void onStart() {
        super.onStart();
        started = true;
        visible++;
        handler.removeCallbacks(end);
        ClipboardCleaner.lockNoMore(this);
        if (entries != null && SystemClock.elapsedRealtime() >= lockAt) {
            lock(); // the app was frozen in the background when it was time
        }
        if (entries != null) {
            lockIn(LOCK_AFTER_IDLE);
        } else {
            showFile();
            if (quick.isSet() && quick.isAvailable()) {
                unlockQuickly();
            }
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        started = false;
        visible--;
        if (entries != null) {
            // Sooner if something was copied: when the clipboard is emptied, the app locks too.
            // Noted here as well, for the case that the app is back before the alarm got through.
            lockIn(Math.min(LOCK_AFTER_LEAVING, ClipboardCleaner.timeLeft()));
            ClipboardCleaner.lockLater(this, LOCK_AFTER_LEAVING);
        } else {
            lock(); // also forgets a password typed halfway
        }
    }

    /** Android then clears the whole memory, also what Java has not yet let go of. */
    private void end() {
        if (visible == 0 && !isChoosing) {
            Process.killProcess(Process.myPid());
        }
    }

    /** A moment later, for Android to note that the app was left. */
    private void endIfLeft() {
        if (hadSecrets && visible == 0 && !isChoosing) {
            handler.removeCallbacks(end);
            handler.postDelayed(end, 500);
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        unregisterReceiver(screenOff);
        ClipboardCleaner.lockNoMore(this);
        lock();
    }

    @Override
    public void onUserInteraction() {
        super.onUserInteraction();
        touched();
    }

    /** Also called where the on-screen keyboard or TalkBack act, which Android does not report. */
    private void touched() {
        if (entries != null && started) {
            lockIn(LOCK_AFTER_IDLE);
        }
    }

    private void lockIn(long delay) {
        lockAt = SystemClock.elapsedRealtime() + delay;
        handler.removeCallbacks(lockLater);
        handler.postDelayed(lockLater, delay);
    }

    // ------------------------------------------------------------ the file

    private Uri file() {
        String uri = settings.getString("file", null);
        return uri == null ? null : Uri.parse(uri);
    }

    private void choose(int what) {
        Intent intent =
                new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*"); // Android knows no type for .kdbx
        try {
            startActivityForResult(intent, what);
            isChoosing = true;
        } catch (ActivityNotFoundException e) {
            error(R.string.error_file);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        isChoosing = false;
        if (result != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri chosen = data.getData();
        if (request == CHOOSE_KEY_FILE) {
            lock();
            useKeyFile(chosen);
            return;
        }
        if (request == SAVE_ATTACHMENT) {
            save(chosen);
            return;
        }
        int read = Intent.FLAG_GRANT_READ_URI_PERMISSION;
        try {
            getContentResolver().takePersistableUriPermission(chosen, read);
        } catch (SecurityException e) {
            // Some file apps only lend the file until the app ends; then it is chosen again.
        }
        Uri before = file();
        lock(); // first, so that an attempt on the former file has no effect any more
        if (before != null && !before.equals(chosen)) {
            try {
                getContentResolver().releasePersistableUriPermission(before, read);
            } catch (SecurityException e) {
                // was not a lasting one
            }
        }
        SharedPreferences.Editor edit = settings.edit().putString("file", chosen.toString());
        if (!chosen.equals(before)) {
            quick.forget();
            // The last copy and what is known of the key file stay: this may be the same database
            // in another place, and then an older state of it is still to be noticed. For another
            // database the copy does not step in, and gives way once that one has been opened;
            // see open() and remember().
            if (before != null && !settings.contains(COPY_OF)) {
                edit.putString(COPY_OF, before.toString()); // a copy made by an earlier version
            }
            this.<TextView>findViewById(R.id.file).setText("");
        }
        edit.apply();
        showFile();
    }

    /**
     * Kept also if another database is chosen: every password is tried with and without it, so it
     * is never in the way.
     */
    private void useKeyFile(Uri chosen) {
        int mine = attempt;
        int removed = removals;
        busy(true);
        new Thread(
                        () -> {
                            int message = R.string.key_file_set;
                            byte[] bytes = {};
                            byte[] key = {};
                            try (InputStream in = getContentResolver().openInputStream(chosen)) {
                                if (in == null) {
                                    throw new FileNotFoundException();
                                }
                                bytes = readSome(in);
                                if (bytes.length == 0 || bytes.length > MAX_KEY_FILE) {
                                    throw new IOException();
                                }
                                key = KeyFile.key(bytes);
                                synchronized (stored) {
                                    if (removed != removals) {
                                        throw new IOException(); // nothing is to stay
                                    }
                                    keyFile.store(key);
                                }
                                if (keyFile.isSoftware()) {
                                    message = R.string.key_file_set_software;
                                }
                            } catch (GeneralSecurityException
                                    | IOException
                                    | KdbxException
                                    | RuntimeException e) {
                                message = R.string.error_key_file;
                            } finally {
                                Arrays.fill(bytes, (byte) 0);
                                Arrays.fill(key, (byte) 0);
                            }
                            int text = message;
                            handler.post(
                                    () -> {
                                        if (mine == attempt) {
                                            busy(false);
                                            error(text);
                                            visible(R.id.key_file, text == R.string.error_key_file);
                                            findViewById(R.id.master).requestFocus();
                                        }
                                    });
                        },
                        "key file")
                .start();
    }

    private static byte[] readSome(InputStream in) throws IOException {
        byte[] all = new byte[16384];
        int size = 0;
        for (int n = 0; n >= 0 && size <= MAX_KEY_FILE; n = in.read(all, size, all.length - size)) {
            size += n;
            if (size == all.length) {
                byte[] larger = Arrays.copyOf(all, 2 * size);
                Arrays.fill(all, (byte) 0);
                all = larger;
            }
        }
        byte[] found = Arrays.copyOf(all, size);
        Arrays.fill(all, (byte) 0);
        return found;
    }

    /** The file's name and date, so that an old copy is not mistaken for the current file. */
    private void showFile() {
        Uri file = file();
        int mine = ++lookup;
        if (file == null) {
            this.<TextView>findViewById(R.id.file).setText(R.string.welcome);
        } else {
            // The app the file comes from may ask the network first; the screen does not wait.
            new Thread(
                            () -> {
                                String text = describe(file);
                                handler.post(
                                        () -> {
                                            if (mine == lookup) {
                                                this.<TextView>findViewById(R.id.file).setText(text);
                                            }
                                        });
                            },
                            "file")
                    .start();
        }
        visible(R.id.master, file != null);
        visible(R.id.choose, file != null);
        visible(R.id.forget, file != null || keyFile.isSet());
        visible(R.id.no_screen_lock, !getSystemService(KeyguardManager.class).isDeviceSecure());
        boolean available = file != null && quick.isAvailable();
        visible(R.id.quick, available);
        visible(R.id.biometric, available && quick.isSet());
        this.<CheckBox>findViewById(R.id.quick).setChecked(quick.isSet());
        this.<Button>findViewById(R.id.unlock)
                .setText(file == null ? R.string.choose_file : R.string.unlock);
    }

    private String describe(Uri file) {
        String name = file.getLastPathSegment();
        long changed = 0;
        String[] columns = {
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED
        };
        try (Cursor cursor = getContentResolver().query(file, columns, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                name = cursor.getString(0);
                changed = cursor.getLong(1);
            }
        } catch (RuntimeException e) {
            // gone, or its app is; opening it says so
        }
        return changed > 0 ? name + "\n" + getString(R.string.file_date, date(changed)) : name;
    }

    private static String date(long time) {
        return DateFormat.getDateTimeInstance(DateFormat.LONG, DateFormat.SHORT)
                .format(new Date(time));
    }

    private byte[] readFile(Uri uri) throws IOException, KdbxException {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) {
                throw new FileNotFoundException();
            }
            return Vault.load(in);
        }
    }

    /**
     * What came of an attempt to unlock: the entries, or the message why not.
     *
     * @param changed when one of them was last changed, or null
     * @param key which of the keys it was
     * @param withKeyFile whether that key was made with the key file
     * @param warning what is wrong with it, or 0
     * @param file the file as it is, if it is to be accepted only by the user
     * @param other what is in the file, if this is the last copy and the file can be opened too
     */
    private record Outcome(
            Vault vault,
            List<Entry> entries,
            Instant changed,
            boolean isWeak,
            int key,
            boolean withKeyFile,
            int warning,
            byte[] file,
            Outcome other,
            int error) {
        static Outcome failed(int error) {
            return new Outcome(null, null, null, false, 0, false, 0, null, null, error);
        }

        /** With the first of the keys that fits. */
        static Outcome of(byte[] database, List<byte[]> keys, boolean firstIsWithKeyFile)
                throws KdbxException {
            KdbxException first = null;
            for (int i = 0; i < keys.size(); i++) {
                Vault vault = null;
                try {
                    vault = Vault.open(database, keys.get(i));
                    boolean isWeak = vault.isWeak() || vault.isUnproven();
                    vault.forgetKey();
                    return new Outcome(
                            vault,
                            vault.entries(),
                            vault.lastChange(),
                            isWeak,
                            i,
                            firstIsWithKeyFile && i == 0,
                            0,
                            null,
                            null,
                            0);
                } catch (KdbxException e) {
                    if (vault != null) {
                        vault.forget();
                    }
                    if (!isWrongKey(message(e.reason()))) {
                        throw e; // this key fits, so it is the file: that says more
                    }
                    first = first == null ? e : first;
                }
            }
            throw first;
        }

        Outcome with(int warning, byte[] file, Outcome other) {
            return new Outcome(vault, entries, changed, isWeak, key, withKeyFile, warning, file, other, error);
        }

        void forget() {
            if (vault != null) {
                vault.forget();
            }
            if (other != null) {
                other.forget();
            }
        }

        @Override
        public String toString() {
            return "Outcome";
        }
    }

    /**
     * @param mine the attempt this is for
     * @param withKeyFile whether the first key was made with the key file
     */
    private Outcome open(int mine, Uri file, List<byte[]> keys, boolean withKeyFile) {
        byte[] bytes = null;
        int error;
        try {
            bytes = readFile(file);
            Outcome now = Outcome.of(bytes, keys, withKeyFile);
            String id = now.vault().id();
            boolean isOlder = lastCopy.isOlder(bytes, now.vault());
            // Whoever can write to the place the file comes from could bring back a state from
            // before the key file, which the password alone opens.
            boolean isKeyFileLost = neededKeyFile(id) && !now.withKeyFile();
            if (isOlder || isKeyFileLost) {
                int warning = isKeyFileLost ? R.string.key_file_lost : R.string.older;
                Outcome last = id.equals(lastCopy.id()) ? openLast(keys, withKeyFile, null) : null;
                return last == null
                        ? now.with(warning, bytes, null)
                        : last.with(warning, bytes, now);
            }
            remember(mine, file, bytes, now.vault(), now.withKeyFile());
            return now;
        } catch (KdbxException e) {
            error = message(e.reason());
        } catch (IOException | RuntimeException e) {
            error = R.string.error_file;
        } catch (OutOfMemoryError | StackOverflowError e) {
            return Outcome.failed(R.string.error_memory);
        }
        // What could not be opened does not say which database it is. So the copy only steps in
        // for the place it was made from, and not for another database chosen since.
        if (error != R.string.error_memory
                && error != R.string.error_unsupported
                && file.toString().equals(settings.getString(COPY_OF, file.toString()))) {
            Outcome last = openLast(keys, withKeyFile, bytes);
            if (last != null) {
                return last.with(isWrongKey(error) ? R.string.changed : R.string.old_copy, null, null);
            }
        }
        return Outcome.failed(error);
    }

    /** Null if there is none, or only the same as {@code database}, or not for these keys. */
    private Outcome openLast(List<byte[]> keys, boolean withKeyFile, byte[] database) {
        try {
            byte[] last = lastCopy.read();
            return Arrays.equals(last, database) ? null : Outcome.of(last, keys, withKeyFile);
        } catch (KdbxException | IOException | RuntimeException | OutOfMemoryError e) {
            return null; // the file's own problem counts
        }
    }

    /** Whether this database was last opened with the key file. */
    private boolean neededKeyFile(String id) {
        return databasesWithKeyFile().contains(id);
    }

    /** A set of its own, which may be changed. */
    private Set<String> databasesWithKeyFile() {
        Set<String> all = new HashSet<>(settings.getStringSet(KEY_FILE_OF, Set.of()));
        if (settings.getBoolean(NEEDS_KEY_FILE, false) && lastCopy.id() != null) {
            all.add(lastCopy.id()); // noted by an earlier version, together with the copy
        }
        return all;
    }

    /**
     * From now on this state is the newest one, and the copy. Not if the attempt was given up in
     * the meantime: the user may just have removed everything.
     *
     * @param from where the file is
     */
    private void remember(int mine, Uri from, byte[] database, Vault vault, boolean withKeyFile) {
        synchronized (stored) {
            if (mine != attempt) {
                return;
            }
            String id = vault.id();
            boolean isOther = !id.equals(lastCopy.id());
            Set<String> ids = databasesWithKeyFile(); // before the copy is another database's
            try {
                lastCopy.write(database, vault);
            } catch (IOException e) {
                // then without; the file itself is there
                if (isOther) {
                    lastCopy.forgetCopy(); // what is left is not a copy of this database
                }
            }
            if (withKeyFile) {
                ids.add(id);
            } else {
                ids.remove(id);
            }
            SharedPreferences.Editor edit =
                    settings.edit()
                            .putString(COPY_OF, from.toString())
                            .remove(NEEDS_KEY_FILE)
                            .putStringSet(KEY_FILE_OF, ids);
            if (isOther) {
                edit.remove(TOLD_WEAK); // said of another database
            }
            edit.apply();
        }
    }

    /** The user says that the file is right: an older state, or one without the key file. */
    private void accept() {
        Outcome file = doubtful;
        if (file == null || entries == null) {
            return;
        }
        touched();
        doubtful = null;
        Outcome now = file.other() == null ? file : file.other();
        if (file.other() != null) {
            vault.forget();
        }
        remember(attempt, file(), file.file(), now.vault(), now.withKeyFile());
        show(now.with(0, null, null));
    }

    // ------------------------------------------------------------ locking

    private void unlock() {
        if (file() == null || !findViewById(R.id.unlock).isEnabled()) {
            return;
        }
        Editable text = this.<EditText>findViewById(R.id.master).getText();
        char[] password = new char[text.length()];
        text.getChars(0, password.length, password, 0);
        // With the key file, and without: it may have been removed from the database, or belong
        // to another one.
        byte[] second = keyFile.load();
        List<byte[]> keys = new ArrayList<>();
        if (second != null) {
            keys.add(Vault.key(password.clone(), second));
            Arrays.fill(second, (byte) 0);
        }
        keys.add(Vault.key(password, null));
        unlock(keys, second != null, false);
    }

    /** Overwrites the keys when done, unless one is handed on to set up the quick unlocking. */
    private void unlock(List<byte[]> keys, boolean withKeyFile, boolean quickly) {
        Uri file = file();
        int mine = ++attempt;
        hadSecrets = true;
        visible(R.id.error, false);
        visible(R.id.key_file, false);
        busy(true);
        worker =
                new Thread(
                        () -> {
                            Outcome outcome = open(mine, file, keys, withKeyFile);
                            byte[] right = keys.remove(outcome.key());
                            keys.forEach(one -> Arrays.fill(one, (byte) 0));
                            handler.post(() -> unlocked(mine, outcome, right, quickly));
                        },
                        "unlock");
        worker.start();
    }

    private static boolean isWrongKey(int error) {
        return error == R.string.error_password || error == R.string.error_password_or_damaged;
    }

    private static int message(KdbxException.Reason reason) {
        return switch (reason) {
            case WRONG_PASSWORD -> R.string.error_password;
            case WRONG_PASSWORD_OR_DAMAGED -> R.string.error_password_or_damaged;
            case NOT_KDBX -> R.string.error_not_kdbx;
            case UNSUPPORTED -> R.string.error_unsupported;
            case DAMAGED, VERIFICATION -> R.string.error_damaged;
            case TOO_MUCH_MEMORY -> R.string.error_memory;
        };
    }

    private void unlocked(int which, Outcome outcome, byte[] key, boolean quickly) {
        if (which != attempt || !started) {
            Arrays.fill(key, (byte) 0);
            outcome.forget();
            return; // locked or left in the meantime
        }
        busy(false);
        int error = outcome.error();
        if (error != 0) {
            Arrays.fill(key, (byte) 0);
            if (quickly && isWrongKey(error)) {
                quick.setStale(); // entering the right password replaces the saved key
                error(R.string.quick_changed);
            } else {
                error(error);
            }
            if (isWrongKey(error)) {
                visible(R.id.key_file, !quickly);
                this.<Button>findViewById(R.id.key_file)
                        .setText(keyFile.isSet() ? R.string.other_key_file : R.string.key_file);
                EditText master = findViewById(R.id.master);
                empty(R.id.master); // or the next attempt would be added to this one
                master.requestFocus();
                getSystemService(InputMethodManager.class).showSoftInput(master, 0);
            }
            return;
        }
        if (quickly && outcome.warning() == R.string.changed) {
            quick.setStale();
        }
        boolean setUp =
                !quickly
                        && outcome.warning() == 0
                        && (!quick.isSet() || quick.isStale())
                        && quick.isAvailable()
                        && this.<CheckBox>findViewById(R.id.quick).isChecked();
        empty(R.id.master);
        hideKeyboard();
        doubtful = outcome.file() == null ? null : outcome;
        lockIn(LOCK_AFTER_IDLE);
        show(outcome);
        if (setUp) {
            setUpQuickUnlock(key, outcome.withKeyFile());
        } else {
            Arrays.fill(key, (byte) 0);
        }
    }

    private void show(Outcome outcome) {
        vault = outcome.vault();
        entries = outcome.entries();
        Instant changed = outcome.changed();
        String when = changed == null ? "?" : date(changed.toEpochMilli());
        boolean isWarning = outcome.warning() != 0;
        String text = getString(R.string.last_change, when);
        if (isWarning) {
            text = getString(outcome.warning()) + "\n" + text;
            if (outcome.other() != null) {
                text = getString(outcome.warning()) + " " + getString(R.string.shown_last, when);
            }
        } else if (outcome.isWeak() && !settings.getBoolean(TOLD_WEAK, false)) {
            settings.edit().putBoolean(TOLD_WEAK, true).apply();
            text += "\n" + getString(R.string.weak);
        }
        TextView notice = findViewById(R.id.notice);
        notice.setText(text);
        notice.setTextColor(getColor(isWarning ? R.color.error : R.color.muted));
        visible(R.id.notice, isWarning || !entries.isEmpty());
        boolean isChanged = outcome.warning() == R.string.changed;
        visible(R.id.accept, doubtful != null || isChanged);
        int button = R.string.accept;
        if (isChanged) {
            button = keyFile.isSet() ? R.string.other_key_file : R.string.key_file;
        } else if (outcome.warning() == R.string.key_file_lost) {
            button = R.string.accept_no_key_file;
        }
        this.<Button>findViewById(R.id.accept).setText(button);
        filter();
        show(R.id.list_pane);
    }

    // ------------------------------------------------------------ giving the device away

    private void askToForget() {
        question =
                new AlertDialog.Builder(this)
                        .setTitle(R.string.forget_title)
                        .setMessage(R.string.forget_text)
                        .setNegativeButton(R.string.cancel, null)
                        .setPositiveButton(R.string.forget, (dialog, which) -> forgetAll())
                        .create();
        question.show();
    }

    private void forgetAll() {
        lock();
        // A thread that is just storing something finishes first, and its work is removed too.
        // One that comes later sees the counters and stores nothing.
        synchronized (stored) {
            removals++;
            Uri file = file();
            if (file != null) {
                try {
                    getContentResolver()
                            .releasePersistableUriPermission(
                                    file, Intent.FLAG_GRANT_READ_URI_PERMISSION);
                } catch (SecurityException e) {
                    // was not a lasting one
                }
            }
            quick.forget();
            keyFile.forget();
            lastCopy.forget();
            settings.edit().clear().commit(); // on disk before the app says that it is gone
        }
        showFile();
    }

    // ------------------------------------------------------------ fingerprint or face

    private interface Released {
        void use(Cipher cipher) throws GeneralSecurityException;
    }

    private void quickFailed(Exception e) {
        if (QuickUnlock.isGone(e)) {
            quick.forget();
            showFile();
            error(R.string.quick_gone);
        } else {
            error(R.string.quick_error);
        }
    }

    private void unlockQuickly() {
        visible(R.id.error, false);
        Cipher cipher;
        try {
            cipher = quick.cipherToLoad();
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            quickFailed(e);
            return;
        }
        ask(
                R.string.quick_unlock,
                R.string.quick_password,
                cipher,
                released ->
                        unlock(
                                new ArrayList<>(List.of(quick.load(released))),
                                quick.includesKeyFile(),
                                true),
                this::quickFailed,
                () -> {});
    }

    private void setUpQuickUnlock(byte[] key, boolean withKeyFile) {
        Consumer<Exception> failed =
                e -> Toast.makeText(this, R.string.quick_failed, Toast.LENGTH_LONG).show();
        Runnable wipe = () -> Arrays.fill(key, (byte) 0);
        Cipher cipher;
        try {
            cipher = quick.cipherToStore();
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            wipe.run();
            failed.accept(e);
            return;
        }
        ask(
                R.string.quick_set,
                R.string.cancel,
                cipher,
                released -> {
                    quick.store(released, key, withKeyFile);
                    if (quick.isSoftware()) {
                        Toast.makeText(this, R.string.quick_software, Toast.LENGTH_LONG).show();
                    }
                },
                failed,
                wipe);
    }

    /**
     * Asks for the fingerprint or face that releases {@code cipher}. Locking the app takes the
     * question back. {@code done} runs in the end in any case.
     */
    private void ask(
            int title,
            int refuse,
            Cipher cipher,
            Released use,
            Consumer<Exception> failed,
            Runnable done) {
        cancelPrompt();
        CancellationSignal signal = new CancellationSignal();
        prompt = signal;
        BiometricPrompt.Builder builder =
                new BiometricPrompt.Builder(this)
                        .setTitle(getString(title))
                        .setNegativeButton(
                                getString(refuse), getMainExecutor(), (dialog, which) -> done.run());
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        }
        builder.build()
                .authenticate(
                        new BiometricPrompt.CryptoObject(cipher),
                        signal,
                        getMainExecutor(),
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(
                                    BiometricPrompt.AuthenticationResult result) {
                                try {
                                    if (!signal.isCanceled()) {
                                        use.use(result.getCryptoObject().getCipher());
                                    }
                                } catch (GeneralSecurityException | RuntimeException e) {
                                    failed.accept(e);
                                } finally {
                                    done.run();
                                }
                            }

                            @Override
                            public void onAuthenticationError(int code, CharSequence message) {
                                done.run(); // refused, or too many attempts: the system said so
                            }
                        });
    }

    private void cancelPrompt() {
        if (prompt != null) {
            prompt.cancel();
            prompt = null;
        }
    }

    private void busy(boolean busy) {
        Button unlock = findViewById(R.id.unlock);
        unlock.setEnabled(!busy);
        unlock.setText(busy ? R.string.unlocking : R.string.unlock);
        findViewById(R.id.master).setEnabled(!busy);
        findViewById(R.id.quick).setEnabled(!busy);
        findViewById(R.id.biometric).setEnabled(!busy);
    }

    private void error(int message) {
        TextView view = findViewById(R.id.error);
        view.setText(message);
        view.setTextColor(getColor(message == R.string.key_file_set
                                        || message == R.string.key_file_set_software
                                ? R.color.text : R.color.error));
        visible(R.id.error, true);
    }

    void lock() {
        show(R.id.locked); // first of all, nothing may delay this
        attempt++;
        if (worker != null) {
            worker.interrupt();
            worker = null;
        }
        ClipboardCleaner.lockNoMore(this);
        cancelPrompt();
        handler.removeCallbacks(lockLater);
        entries = null;
        if (vault != null) {
            vault.forget(); // nothing secret can be read any more, whatever is left in memory
            vault = null;
        }
        if (doubtful != null) {
            doubtful.forget();
            doubtful = null;
        }
        if (question != null) {
            question.dismiss();
            question = null;
        }
        shown.clear();
        adapter.notifyDataSetChanged();
        this.<ViewGroup>findViewById(R.id.fields).removeAllViews();
        this.<TextView>findViewById(R.id.title).setText("");
        this.<TextView>findViewById(R.id.path).setText("");
        empty(R.id.search);
        empty(R.id.master);
        this.<TextView>findViewById(R.id.notice).setText("");
        visible(R.id.error, false);
        visible(R.id.key_file, false);
        visible(R.id.accept, false);
        busy(false);
        showFile();
        if (hadSecrets) {
            handler.postDelayed(System::gc, 300); // once the screen has let go of it
        }
        endIfLeft();
    }

    /** What was typed is overwritten first; a mere clearing would leave it in memory. */
    private void empty(int field) {
        EditText view = findViewById(field);
        Editable text = view.getText();
        text.replace(0, text.length(), "\u2007".repeat(text.length()));
        view.setText(""); // not clear(), which "undo" could take back
    }

    // ------------------------------------------------------------ the list

    private void filter() {
        shown.clear();
        if (entries == null) {
            return;
        }
        String query = this.<EditText>findViewById(R.id.search).getText().toString();
        String[] words = query.trim().toLowerCase(Locale.getDefault()).split("\\s+");
        for (Entry entry : entries) {
            String all =
                    String.join("\n", entry.title(), entry.userName(), entry.url(), entry.path(), entry.notes())
                            .toLowerCase(Locale.getDefault());
            boolean matches = true;
            for (String word : words) {
                matches &= all.contains(word);
            }
            if (matches) {
                shown.add(entry);
            }
        }
        adapter.notifyDataSetChanged();
        this.<TextView>findViewById(R.id.empty)
                .setText(entries.isEmpty() ? R.string.no_entries : R.string.nothing_found);
    }

    private final class Adapter extends BaseAdapter {
        @Override
        public int getCount() {
            return shown.size();
        }

        @Override
        public Object getItem(int position) {
            return shown.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View old, ViewGroup parent) {
            View view = old;
            if (view == null) {
                view = getLayoutInflater().inflate(R.layout.item, parent, false);
            }
            Entry entry = shown.get(position);
            view.<TextView>findViewById(R.id.item_title).setText(title(entry));
            TextView info = view.findViewById(R.id.item_info);
            String between = entry.userName().isEmpty() || entry.path().isEmpty() ? "" : " · ";
            String text = Entry.oneLine(entry.userName() + between + entry.path());
            info.setText(text);
            info.setVisibility(text.isEmpty() ? View.GONE : View.VISIBLE);
            return view;
        }
    }

    private String title(Entry entry) {
        return entry.title().isEmpty() ? getString(R.string.no_title) : Entry.oneLine(entry.title());
    }

    // ------------------------------------------------------------ one entry

    private void open(Entry entry) {
        touched();
        hideKeyboard();
        findViewById(R.id.search).clearFocus(); // so that the next tap there selects the old text
        this.<TextView>findViewById(R.id.title).setText(title(entry));
        this.<TextView>findViewById(R.id.path).setText(Entry.oneLine(entry.path()));
        visible(R.id.path, !entry.path().isEmpty());
        ViewGroup fields = findViewById(R.id.fields);
        fields.removeAllViews();
        addField(fields, getString(R.string.user_name), Secret.plain(entry.userName()), false);
        addField(fields, getString(R.string.password), entry.password(), true);
        addField(fields, getString(R.string.previous_password), entry.previousPassword(), true);
        addField(fields, getString(R.string.url), Secret.plain(entry.url()), false);
        for (Entry.Extra extra : entry.extras()) {
            addField(fields, Entry.oneLine(extra.name()), extra.value(), extra.hidden());
        }
        addField(fields, getString(R.string.notes), Secret.plain(entry.notes()), false);
        for (int i = 0; i < entry.attachments().size(); i++) {
            addAttachment(fields, entry, i);
        }
        findViewById(R.id.scroll).scrollTo(0, 0);
        show(R.id.detail_pane);
    }

    private void addField(ViewGroup fields, String name, Secret value, boolean secret) {
        if (value.isEmpty()) {
            return;
        }
        View field = getLayoutInflater().inflate(R.layout.field, fields, false);
        field.<TextView>findViewById(R.id.field_name).setText(name);
        TextView text = field.findViewById(R.id.field_value);
        ImageButton show = field.findViewById(R.id.field_show);
        if (secret) {
            text.setTypeface(Typeface.MONOSPACE);
            reveal(text, show, name, value, false);
            show.setOnClickListener(
                    v -> {
                        touched();
                        reveal(text, show, name, value, !Boolean.TRUE.equals(show.getTag()));
                    });
        } else {
            text.setText(visible(value));
            show.setVisibility(View.GONE);
        }
        ImageButton copy = field.findViewById(R.id.field_copy);
        copy.setContentDescription(getString(R.string.copy) + ": " + name);
        copy.setOnClickListener(
                v -> {
                    touched();
                    ClipboardCleaner.copy(this, value.text());
                    Toast.makeText(this, R.string.copied, Toast.LENGTH_LONG).show();
                });
        fields.addView(field);
    }

    /** Not shown: what is attached may be a key. It can be saved where the user says. */
    private void addAttachment(ViewGroup fields, Entry entry, int place) {
        Entry.Attachment attachment = entry.attachments().get(place);
        String name = fileName(attachment.name());
        View field = getLayoutInflater().inflate(R.layout.field, fields, false);
        field.<TextView>findViewById(R.id.field_name).setText(R.string.attachment);
        String size = Formatter.formatShortFileSize(this, attachment.size());
        field.<TextView>findViewById(R.id.field_value).setText(getString(R.string.attachment_is, name, size));
        field.findViewById(R.id.field_show).setVisibility(View.GONE);
        ImageButton save = field.findViewById(R.id.field_copy);
        save.setImageResource(R.drawable.ic_save);
        save.setContentDescription(getString(R.string.save) + ": " + name);
        save.setOnClickListener(
                v -> {
                    touched();
                    question =
                            new AlertDialog.Builder(this)
                                    .setTitle(getString(R.string.save_title, name))
                                    .setMessage(R.string.save_text)
                                    .setNegativeButton(R.string.cancel, null)
                                    .setPositiveButton(
                                            R.string.save, (dialog, which) -> choosePlace(entry.id(), place, name))
                                    .create();
                    question.show();
                });
        fields.addView(field);
    }

    /** The name comes from the file: nothing in it may look like another name or lead elsewhere. */
    private String fileName(String name) {
        String plain = Entry.oneLine(name).replace('/', '_').replace('\\', '_').trim();
        return plain.isEmpty() || plain.startsWith(".") ? getString(R.string.attachment) + plain : plain;
    }

    private void choosePlace(String id, int place, String name) {
        Intent intent =
                new Intent(Intent.ACTION_CREATE_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("application/octet-stream")
                        .putExtra(Intent.EXTRA_TITLE, name);
        try {
            startActivityForResult(intent, SAVE_ATTACHMENT);
            isChoosing = true;
            savingOf = id;
            savingPlace = place;
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, R.string.save_failed, Toast.LENGTH_LONG).show();
        }
    }

    /** Writes what was asked for to the place chosen. If the app locked meanwhile, nothing. */
    private void save(Uri chosen) {
        Vault from = vault;
        String id = savingOf;
        int place = savingPlace;
        savingOf = null;
        new Thread(
                        () -> {
                            boolean isSaved = false;
                            byte[] content = null;
                            try {
                                content = from == null || id == null ? null : from.attachment(id, place);
                                if (content != null) {
                                    try (OutputStream out = getContentResolver().openOutputStream(chosen, "wt")) {
                                        if (out == null) {
                                            throw new FileNotFoundException();
                                        }
                                        out.write(content);
                                    }
                                    isSaved = true;
                                }
                            } catch (IOException | KdbxException | RuntimeException e) {
                                // said below; locked meanwhile, or the place takes nothing
                            } finally {
                                if (content != null) {
                                    Arrays.fill(content, (byte) 0);
                                }
                            }
                            if (!isSaved) {
                                try {
                                    DocumentsContract.deleteDocument(getContentResolver(), chosen);
                                } catch (IOException | RuntimeException e) {
                                    // an empty file may stay
                                }
                            }
                            int message = isSaved ? R.string.saved : R.string.save_failed;
                            runOnUiThread(() -> Toast.makeText(this, message, Toast.LENGTH_LONG).show());
                        },
                        "save attachment")
                .start();
    }

    /** In lines, as notes have them; what is copied stays as it is. */
    private static String visible(Secret value) {
        StringBuilder all = new StringBuilder();
        for (String line : value.text().split("\\r\\n|\\r|\\n", -1)) {
            all.append(all.length() == 0 ? "" : "\n");
            all.append(Entry.oneLine(line.replace("\t", "    ")));
        }
        return all.toString();
    }

    private void reveal(TextView text, ImageButton button, String name, Secret value, boolean on) {
        text.setText(on ? visible(value) : "••••••••"); // always eight: the length is nobody's business
        text.setContentDescription(on ? null : getString(R.string.hidden));
        button.setTag(on);
        button.setImageResource(on ? R.drawable.ic_hide : R.drawable.ic_show);
        button.setContentDescription(getString(on ? R.string.hide : R.string.show) + ": " + name);
    }

    private void closeEntry() {
        touched();
        this.<ViewGroup>findViewById(R.id.fields).removeAllViews();
        show(R.id.list_pane);
    }

    // ------------------------------------------------------------ screens

    private void show(int pane) {
        visible(R.id.locked, pane == R.id.locked);
        visible(R.id.list_pane, pane == R.id.list_pane);
        visible(R.id.detail_pane, pane == R.id.detail_pane);
        listenForBack();
    }

    private boolean isShown(int id) {
        return findViewById(id).getVisibility() == View.VISIBLE;
    }

    /** In an entry and while searching "back" belongs to the app; elsewhere it leaves it. */
    private boolean wantsBack() {
        return isShown(R.id.detail_pane)
                || isShown(R.id.list_pane)
                        && this.<EditText>findViewById(R.id.search).length() > 0;
    }

    private void back() {
        if (isShown(R.id.detail_pane)) {
            closeEntry();
        } else {
            this.<EditText>findViewById(R.id.search).setText("");
        }
    }

    private void listenForBack() {
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }
        boolean listen = wantsBack();
        if (listen && backCallback == null) {
            OnBackInvokedCallback callback = this::back;
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(
                            OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
            backCallback = callback;
        } else if (!listen && backCallback != null) {
            getOnBackInvokedDispatcher()
                    .unregisterOnBackInvokedCallback((OnBackInvokedCallback) backCallback);
            backCallback = null;
        }
    }

    @Override
    @SuppressWarnings({"deprecation", "GestureBackNavigation"}) // only for Android 12 and older
    public void onBackPressed() {
        if (wantsBack()) {
            back();
        } else {
            super.onBackPressed();
        }
    }

    private void visible(int id, boolean visible) {
        findViewById(id).setVisibility(visible ? View.VISIBLE : View.GONE);
    }

    private void hideKeyboard() {
        getSystemService(InputMethodManager.class)
                .hideSoftInputFromWindow(findViewById(R.id.root).getWindowToken(), 0);
    }
}
