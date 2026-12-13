package de.schliweb.keepakey;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import java.lang.ref.WeakReference;

/**
 * Copies a value and empties the clipboard again a little later, and locks the app some time after
 * it was left. Android freezes apps in the background, and their timers with them; an alarm gets
 * through, but only about one a minute, so there is a single one for both.
 */
public final class ClipboardCleaner extends BroadcastReceiver {
    private static final long DELAY = 30_000;
    private static final String CLEAR = "clear";
    private static final Handler HANDLER = new Handler(Looper.getMainLooper());
    private static final Runnable CLEARING = ClipboardCleaner::clearNow;

    /** When to empty the clipboard, or 0. */
    private static long clearAt;

    /** When to lock, or 0. */
    private static long lockAt;

    private static WeakReference<MainActivity> left = new WeakReference<>(null);
    private static Context app;

    static void copy(Context context, String value) {
        app = context.getApplicationContext();
        ClipData clip = ClipData.newPlainText("", value);
        PersistableBundle extras = new PersistableBundle();
        // ClipDescription.EXTRA_IS_SENSITIVE: the system's preview shows dots instead of the value.
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(extras);
        app.getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        clearAt = SystemClock.elapsedRealtime() + DELAY;
        HANDLER.removeCallbacks(CLEARING);
        HANDLER.postDelayed(CLEARING, DELAY);
        setAlarm();
    }

    static void lockLater(MainActivity activity, long delay) {
        app = activity.getApplicationContext();
        left = new WeakReference<>(activity);
        lockAt = SystemClock.elapsedRealtime() + delay;
        setAlarm();
    }

    static void lockNoMore(MainActivity activity) {
        app = activity.getApplicationContext();
        if (left.get() != null && left.get() != activity) {
            return; // Android has replaced it, and the new one was left
        }
        left = new WeakReference<>(null);
        if (lockAt != 0) {
            lockAt = 0;
            setAlarm();
        }
    }

    /** For whichever comes first; by then both are done. */
    private static void setAlarm() {
        AlarmManager alarms = app.getSystemService(AlarmManager.class);
        long at = Math.min(clearAt == 0 ? Long.MAX_VALUE : clearAt, lockAt == 0 ? Long.MAX_VALUE : lockAt);
        PendingIntent alarm =
                PendingIntent.getBroadcast(
                        app,
                        0,
                        new Intent(app, ClipboardCleaner.class).putExtra(CLEAR, clearAt != 0),
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        if (at == Long.MAX_VALUE) {
            alarms.cancel(alarm);
        } else {
            alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, alarm);
        }
    }

    /**
     * In the background an app may not look at the clipboard, so it is emptied without knowing
     * whether the value is still in there.
     */
    private static void clearNow() {
        HANDLER.removeCallbacks(CLEARING);
        clearAt = 0;
        app.getSystemService(ClipboardManager.class).clearPrimaryClip();
        setAlarm();
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        app = context.getApplicationContext();
        // What the app knows counts; if it was ended in between, what the alarm says.
        if (clearAt != 0 || (lockAt == 0 && intent.getBooleanExtra(CLEAR, false))) {
            clearNow();
        }
        MainActivity activity = left.get();
        if (activity != null) {
            activity.lock();
        }
    }
}
