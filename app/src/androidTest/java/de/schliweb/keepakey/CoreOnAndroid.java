package de.schliweb.keepakey;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;
import de.schliweb.keepakey.kdbx.CipherTest;
import de.schliweb.keepakey.kdbx.VaultTest;
import org.junit.runner.JUnitCore;
import org.junit.runner.Result;
import org.junit.runner.notification.Failure;

/**
 * Runs the core's tests on Android, whose XML parser, ciphers and collation are not those of the
 * JDK, and the app's own that need no screen. Written by hand so that JUnit remains the only thing
 * the tests need; see README.md.
 */
public final class CoreOnAndroid extends Instrumentation {
    /** The app under test, for tests that store something. */
    static Context app;

    @Override
    public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        start();
    }

    @Override
    public void onStart() {
        app = getTargetContext();
        Result result =
                JUnitCore.runClasses(CipherTest.class, VaultTest.class, LastCopyTest.class);
        StringBuilder text = new StringBuilder("\n");
        for (Failure failure : result.getFailures()) {
            text.append(failure.getTestHeader()).append('\n').append(failure.getTrace());
        }
        text.append(result.wasSuccessful() ? "OK" : "FAILED")
                .append(": ")
                .append(result.getRunCount())
                .append(" tests, ")
                .append(result.getFailureCount())
                .append(" failed\n");
        Bundle bundle = new Bundle();
        bundle.putString(REPORT_KEY_STREAMRESULT, text.toString());
        finish(result.wasSuccessful() ? Activity.RESULT_OK : Activity.RESULT_CANCELED, bundle);
    }
}
