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

/** Copies a value and empties the clipboard again a little later, also when the app is gone. */
public final class ClipboardCleaner extends BroadcastReceiver {
    private static final long DELAY = 30_000;
    private static final Handler HANDLER = new Handler(Looper.getMainLooper());
    private static Runnable pending;

    static void copy(Context context, String value) {
        Context app = context.getApplicationContext();
        ClipData clip = ClipData.newPlainText("", value);
        PersistableBundle extras = new PersistableBundle();
        // ClipDescription.EXTRA_IS_SENSITIVE: the system's preview shows dots instead of the value.
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(extras);
        app.getSystemService(ClipboardManager.class).setPrimaryClip(clip);

        if (pending != null) {
            HANDLER.removeCallbacks(pending);
        }
        pending = () -> clear(app);
        HANDLER.postDelayed(pending, DELAY);
        // Android freezes apps in the background, and the handler with them; the alarm gets through,
        // if up to half a minute later. In the background an app may not look at the clipboard, so
        // it is emptied without knowing whether the value is still in there.
        app.getSystemService(AlarmManager.class)
                .setAndAllowWhileIdle(
                        AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        SystemClock.elapsedRealtime() + DELAY,
                        alarm(app));
    }

    private static PendingIntent alarm(Context app) {
        return PendingIntent.getBroadcast(
                app,
                0,
                new Intent(app, ClipboardCleaner.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private static void clear(Context app) {
        if (pending != null) {
            HANDLER.removeCallbacks(pending);
            pending = null;
        }
        app.getSystemService(AlarmManager.class).cancel(alarm(app));
        app.getSystemService(ClipboardManager.class).clearPrimaryClip();
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        clear(context.getApplicationContext());
    }
}
