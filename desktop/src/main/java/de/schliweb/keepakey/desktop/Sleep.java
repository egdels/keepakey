package de.schliweb.keepakey.desktop;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Says when the computer is about to sleep. Hibernation writes the whole memory to disk, and what
 * is locked only on waking up is on it by then. The system waits a moment for the answer.
 *
 * <p>Also when the screen is locked, and on Windows when it goes off or the lid is closed: newer
 * laptops then stop every program without saying that they sleep.
 */
@SuppressWarnings("restricted") // only functions of the system, with their documented signatures
final class Sleep {
    private static final String OS = System.getProperty("os.name").toLowerCase(Locale.ROOT);
    private static final Linker LINKER = Linker.nativeLinker();

    /** For as long as the app runs, like everything the system keeps of it here. */
    private static final Arena ARENA = Arena.global();

    /** Gets what to call when ready for sleeping. Called on any thread, and must not wait itself. */
    private final Consumer<Runnable> listener;

    /** How often to look whether the screen is locked, in seconds. */
    private static final int LOOK = 5;

    private boolean wasScreenLocked;

    private Sleep(Consumer<Runnable> listener) {
        this.listener = listener;
    }

    /** Returns false if the system offers nothing of the kind; then the app goes on without. */
    static boolean watch(Consumer<Runnable> listener) {
        Sleep sleep = new Sleep(listener);
        try {
            if (OS.startsWith("mac")) {
                sleep.watchMac();
            } else if (OS.startsWith("win")) {
                sleep.watchWindows();
            } else {
                sleep.watchLinux();
            }
            return true;
        } catch (Throwable e) { // what a method handle may throw
            return false;
        }
    }

    private void tellAndWait(long milliseconds) {
        CountDownLatch ready = new CountDownLatch(1);
        listener.accept(ready::countDown);
        try {
            ready.await(milliseconds, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Nothing waits for the answer here: the memory stays where it is. */
    private void sayScreen(boolean isLocked) {
        if (isLocked && !wasScreenLocked) {
            listener.accept(() -> {});
        }
        wasScreenLocked = isLocked;
    }

    private static void startThread(String name, Runnable work) {
        Thread thread = new Thread(work, name);
        thread.setDaemon(true);
        thread.start();
    }

    private static void rest(int seconds) {
        try {
            Thread.sleep(1000L * seconds);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static MethodHandle function(
            SymbolLookup library, String name, FunctionDescriptor type, Linker.Option... options) {
        return LINKER.downcallHandle(library.findOrThrow(name), type, options);
    }

    private MemorySegment callback(String name, FunctionDescriptor type) throws Exception {
        MethodType shape = type.toMethodType();
        MethodHandle method = MethodHandles.lookup().bind(this, name, shape);
        return LINKER.upcallStub(method, type, ARENA);
    }

    private static void require(boolean condition) {
        if (!condition) {
            throw new IllegalStateException();
        }
    }

    // ------------------------------------------------------------ macOS

    private static final int CAN_SLEEP = 0xe0000270;
    private static final int WILL_SLEEP = 0xe0000280;

    private int power;
    private MethodHandle allow;

    private void watchMac() throws Throwable {
        String frameworks = "/System/Library/Frameworks/";
        SymbolLookup kit =
                SymbolLookup.libraryLookup(frameworks + "IOKit.framework/IOKit", ARENA);
        SymbolLookup foundation =
                SymbolLookup.libraryLookup(
                        frameworks + "CoreFoundation.framework/CoreFoundation", ARENA);
        allow =
                function(
                        kit,
                        "IOAllowPowerChange",
                        FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_LONG));
        MemorySegment port = ARENA.allocate(ADDRESS);
        MemorySegment notifier = ARENA.allocate(JAVA_INT);
        MemorySegment callback =
                callback(
                        "macSays",
                        FunctionDescriptor.ofVoid(ADDRESS, JAVA_INT, JAVA_INT, JAVA_LONG));
        power =
                (int)
                        function(
                                        kit,
                                        "IORegisterForSystemPower",
                                        FunctionDescriptor.of(
                                                JAVA_INT, ADDRESS, ADDRESS, ADDRESS, ADDRESS))
                                .invokeExact(MemorySegment.NULL, port, callback, notifier);
        require(power != 0);
        FunctionDescriptor get = FunctionDescriptor.of(ADDRESS, ADDRESS);
        MemorySegment source =
                (MemorySegment)
                        function(kit, "IONotificationPortGetRunLoopSource", get)
                                .invokeExact(port.get(ADDRESS, 0));
        MemorySegment loop =
                (MemorySegment)
                        function(foundation, "CFRunLoopGetMain", FunctionDescriptor.of(ADDRESS))
                                .invokeExact();
        MemorySegment modes =
                foundation
                        .findOrThrow("kCFRunLoopCommonModes")
                        .reinterpret(ADDRESS.byteSize())
                        .get(ADDRESS, 0);
        function(
                        foundation,
                        "CFRunLoopAddSource",
                        FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, ADDRESS))
                .invokeExact(loop, source, modes);
        startThread(
                "screen",
                () -> {
                    while (!Thread.currentThread().isInterrupted()) {
                        try {
                            sayScreen(isScreenLockedOnMac());
                        } catch (Throwable e) { // what a method handle may throw
                            rest(LOOK); // it may work the next time
                        }
                        rest(LOOK);
                    }
                });
    }

    /** What the system says of the session the app runs in; an entry that is only there if so. */
    static boolean isScreenLockedOnMac() throws Throwable {
        String frameworks = "/System/Library/Frameworks/";
        SymbolLookup graphics =
                SymbolLookup.libraryLookup(
                        frameworks + "CoreGraphics.framework/CoreGraphics", ARENA);
        SymbolLookup foundation =
                SymbolLookup.libraryLookup(
                        frameworks + "CoreFoundation.framework/CoreFoundation", ARENA);
        MethodHandle release =
                function(foundation, "CFRelease", FunctionDescriptor.ofVoid(ADDRESS));
        MemorySegment session =
                (MemorySegment)
                        function(
                                        graphics,
                                        "CGSessionCopyCurrentDictionary",
                                        FunctionDescriptor.of(ADDRESS))
                                .invokeExact();
        if (session.address() == 0) {
            return false; // no session with a screen
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment name =
                    (MemorySegment)
                            function(
                                            foundation,
                                            "CFStringCreateWithCString",
                                            FunctionDescriptor.of(
                                                    ADDRESS, ADDRESS, ADDRESS, JAVA_INT))
                                    .invokeExact(
                                            MemorySegment.NULL,
                                            arena.allocateFrom("CGSSessionScreenIsLocked"),
                                            0x08000100); // UTF-8
            require(name.address() != 0);
            MemorySegment value =
                    (MemorySegment)
                            function(
                                            foundation,
                                            "CFDictionaryGetValue",
                                            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS))
                                    .invokeExact(session, name);
            release.invokeExact(name);
            if (value.address() == 0) {
                return false;
            }
            byte isLocked =
                    (byte)
                            function(
                                            foundation,
                                            "CFBooleanGetValue",
                                            FunctionDescriptor.of(JAVA_BYTE, ADDRESS))
                                    .invokeExact(value);
            return isLocked != 0;
        } finally {
            release.invokeExact(session);
        }
    }

    /** On the JavaFX thread. The system waits up to 30 seconds. */
    @SuppressWarnings("unused") // called by the system
    private void macSays(MemorySegment context, int service, int message, long id) {
        try {
            if (message == CAN_SLEEP) {
                allow(id);
            } else if (message == WILL_SLEEP) {
                listener.accept(() -> allow(id));
            }
        } catch (Throwable e) {
            allow(id); // nothing may get out of here: it would end the app
        }
    }

    private void allow(long id) {
        try {
            int unused = (int) allow.invokeExact(power, id);
        } catch (Throwable e) {
            // then it sleeps after the 30 seconds
        }
    }

    // ------------------------------------------------------------ Windows

    private static final int SUSPEND = 4;

    private void watchWindows() throws Throwable {
        SymbolLookup library = SymbolLookup.libraryLookup("powrprof", ARENA);
        MemorySegment recipient = ARENA.allocate(MemoryLayout.sequenceLayout(2, ADDRESS));
        recipient.set(
                ADDRESS,
                0,
                callback(
                        "windowsSays",
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS)));
        int error =
                (int)
                        function(
                                        library,
                                        "PowerRegisterSuspendResumeNotification",
                                        FunctionDescriptor.of(
                                                JAVA_INT, JAVA_INT, ADDRESS, ADDRESS))
                                .invokeExact(2, recipient, ARENA.allocate(ADDRESS));
        require(error == 0);
        watchSettings(library, recipient);
        isReady = true;
        watchScreenOnWindows();
    }

    /** On a thread of the system, which waits about 2 seconds. */
    @SuppressWarnings("unused") // called by the system
    private int windowsSays(MemorySegment context, int type, MemorySegment setting) {
        try {
            if (type == SUSPEND || (isReady && type == SETTING_CHANGED && isOff(setting))) {
                tellAndWait(1800);
            }
        } catch (Throwable e) {
            // nothing may get out of here: it would end the app
        }
        return 0;
    }

    private static final int SETTING_CHANGED = 0x8013;

    /** Not yet for the present state, which the system tells while the app is still starting. */
    private volatile boolean isReady;

    /** The screen's state (0 is off), and the lid's (0 is closed). */
    private static final String[] SETTINGS = {
        "6fe69556-704a-47a0-8f24-c28d936fda47", "ba3e0f4d-b817-4094-a2d1-d56379e6a0f3"
    };

    /** The system calls at once with the present state, and then with every change. */
    private static void watchSettings(SymbolLookup library, MemorySegment recipient) {
        for (String name : SETTINGS) {
            try {
                UUID id = UUID.fromString(name);
                MemorySegment guid = ARENA.allocate(16, 4);
                guid.set(JAVA_INT, 0, (int) (id.getMostSignificantBits() >>> 32));
                guid.set(JAVA_SHORT, 4, (short) (id.getMostSignificantBits() >>> 16));
                guid.set(JAVA_SHORT, 6, (short) id.getMostSignificantBits());
                for (int i = 0; i < 8; i++) {
                    guid.set(
                            JAVA_BYTE, 8 + i, (byte) (id.getLeastSignificantBits() >>> 56 - 8 * i));
                }
                int error =
                        (int)
                                function(
                                                library,
                                                "PowerSettingRegisterNotification",
                                                FunctionDescriptor.of(
                                                        JAVA_INT, ADDRESS, JAVA_INT, ADDRESS,
                                                        ADDRESS))
                                        .invokeExact(guid, 2, recipient, ARENA.allocate(ADDRESS));
                require(error == 0);
            } catch (Throwable e) { // what a method handle may throw
                // the next one may work
            }
        }
    }

    /** POWERBROADCAST_SETTING: which one, the length of its value, and the value. */
    private static boolean isOff(MemorySegment setting) {
        MemorySegment all = setting.reinterpret(24);
        return all.get(JAVA_INT, 16) == 4 && all.get(JAVA_INT, 20) == 0;
    }

    private void watchScreenOnWindows() {
        startThread(
                "screen",
                () -> {
                    while (!Thread.currentThread().isInterrupted()) {
                        try {
                            sayScreen(isScreenLockedOnWindows());
                        } catch (Throwable e) { // what a method handle may throw
                            rest(LOOK); // it may work the next time
                        }
                        rest(LOOK);
                    }
                });
    }

    /** WTSQuerySessionInformation with WTSSessionInfoEx, for the session the app runs in. */
    static boolean isScreenLockedOnWindows() throws Throwable {
        SymbolLookup library = SymbolLookup.libraryLookup("wtsapi32", ARENA);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment answer = arena.allocate(ADDRESS);
            MemorySegment length = arena.allocate(JAVA_INT);
            int isThere =
                    (int)
                            function(
                                            library,
                                            "WTSQuerySessionInformationW",
                                            FunctionDescriptor.of(
                                                    JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS,
                                                    ADDRESS))
                                    .invokeExact(MemorySegment.NULL, -1, 25, answer, length);
            require(isThere != 0);
            MemorySegment start = answer.get(ADDRESS, 0);
            MemorySegment info = start.reinterpret(length.get(JAVA_INT, 0));
            // Level, then from 8 on: session, state, and 0 for locked or 1 for unlocked.
            boolean isLocked = info.get(JAVA_INT, 0) == 1 && info.get(JAVA_INT, 16) == 0;
            function(library, "WTSFreeMemory", FunctionDescriptor.ofVoid(ADDRESS))
                    .invokeExact(start);
            return isLocked;
        }
    }

    // ------------------------------------------------------------ Linux

    private static final String LOGIN = "org.freedesktop.login1";
    private static final String MANAGER = "org.freedesktop.login1.Manager";
    private static final String PLACE = "/org/freedesktop/login1";
    private static final String SIGNAL = "PrepareForSleep";

    private SymbolLookup systemd;
    private MemorySegment bus;

    /** Holding it makes the system wait, up to 5 seconds as a rule. */
    private int delay = -1;

    /** Asks the part of systemd that knows. */
    private void watchLinux() throws Throwable {
        systemd = SymbolLookup.libraryLookup("libsystemd.so.0", ARENA);
        openBus();
        startThread(
                "sleep",
                () -> {
                    while (!Thread.currentThread().isInterrupted()) {
                        try {
                            listenOnLinux();
                        } catch (Throwable e) { // what a method handle may throw
                            // the connection is gone, e.g. after an update
                        }
                        rest(LOOK);
                        try {
                            closeBus();
                            openBus();
                        } catch (Throwable e) {
                            rest(60);
                        }
                    }
                });
    }

    private void closeBus() throws Throwable {
        endDelay();
        if (bus != null) {
            MemorySegment old = bus;
            bus = null;
            MemorySegment unused =
                    (MemorySegment)
                            function(
                                            systemd,
                                            "sd_bus_close_unref",
                                            FunctionDescriptor.of(ADDRESS, ADDRESS))
                                    .invokeExact(old);
        }
    }

    private void openBus() throws Throwable {
        MemorySegment place = ARENA.allocate(ADDRESS);
        require(
                (int) function(systemd, "sd_bus_open_system", numberOf(ADDRESS)).invokeExact(place)
                        >= 0);
        bus = place.get(ADDRESS, 0);
        String rule =
                "type='signal',sender='%s',path='%s',interface='%s',member='%s'"
                        .formatted(LOGIN, PLACE, MANAGER, SIGNAL);
        require(
                (int)
                                function(
                                                systemd,
                                                "sd_bus_add_match",
                                                numberOf(
                                                        ADDRESS, ADDRESS, ADDRESS, ADDRESS,
                                                        ADDRESS))
                                        .invokeExact(
                                                bus,
                                                MemorySegment.NULL,
                                                ARENA.allocateFrom(rule),
                                                MemorySegment.NULL,
                                                MemorySegment.NULL)
                        >= 0);
        askForDelay();
    }

    /**
     * Whether the desktop says that its screen is locked; GNOME and KDE do. A signal would come
     * from a place whose name depends on the session, so this asks.
     */
    private boolean isScreenLockedOnLinux() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment flag = arena.allocate(JAVA_INT);
            int result =
                    (int)
                            function(
                                            systemd,
                                            "sd_bus_get_property_trivial",
                                            numberOf(
                                                    ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS,
                                                    ADDRESS, JAVA_BYTE, ADDRESS))
                                    .invokeExact(
                                            bus,
                                            arena.allocateFrom(LOGIN),
                                            arena.allocateFrom(PLACE + "/session/auto"),
                                            arena.allocateFrom("org.freedesktop.login1.Session"),
                                            arena.allocateFrom("LockedHint"),
                                            MemorySegment.NULL,
                                            (byte) 'b',
                                            flag);
            return result >= 0 && flag.get(JAVA_INT, 0) != 0;
        }
    }

    private static FunctionDescriptor numberOf(MemoryLayout... arguments) {
        return FunctionDescriptor.of(JAVA_INT, arguments);
    }

    private void askForDelay() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment answer = arena.allocate(ADDRESS);
            MethodHandle call =
                    function(
                            systemd,
                            "sd_bus_call_method",
                            numberOf(
                                    ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS,
                                    ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS),
                            Linker.Option.firstVariadicArg(8));
            int result =
                    (int)
                            call.invokeExact(
                                    bus,
                                    arena.allocateFrom(LOGIN),
                                    arena.allocateFrom(PLACE),
                                    arena.allocateFrom(MANAGER),
                                    arena.allocateFrom("Inhibit"),
                                    MemorySegment.NULL,
                                    answer,
                                    arena.allocateFrom("ssss"),
                                    arena.allocateFrom("sleep"),
                                    arena.allocateFrom("KeepAKey"),
                                    arena.allocateFrom("Locks the passwords"),
                                    arena.allocateFrom("delay"));
            if (result < 0) {
                return; // it still says when, only without waiting
            }
            MemorySegment number = arena.allocate(JAVA_INT);
            if (read(answer.get(ADDRESS, 0), 'h', number) > 0) {
                // The one in the answer ends with it.
                delay =
                        (int)
                                function(LINKER.defaultLookup(), "dup", numberOf(JAVA_INT))
                                        .invokeExact(number.get(JAVA_INT, 0));
            }
            release(answer.get(ADDRESS, 0));
        }
    }

    private int read(MemorySegment message, char type, MemorySegment into) throws Throwable {
        return (int)
                function(
                                systemd,
                                "sd_bus_message_read_basic",
                                numberOf(ADDRESS, JAVA_BYTE, ADDRESS))
                        .invokeExact(message, (byte) type, into);
    }

    private void release(MemorySegment message) throws Throwable {
        MemorySegment unused =
                (MemorySegment)
                        function(
                                        systemd,
                                        "sd_bus_message_unref",
                                        FunctionDescriptor.of(ADDRESS, ADDRESS))
                                .invokeExact(message);
    }

    private void endDelay() throws Throwable {
        if (delay >= 0) {
            int unused =
                    (int)
                            function(LINKER.defaultLookup(), "close", numberOf(JAVA_INT))
                                    .invokeExact(delay);
            delay = -1;
        }
    }

    private void listenOnLinux() throws Throwable {
        MethodHandle process = function(systemd, "sd_bus_process", numberOf(ADDRESS, ADDRESS));
        MethodHandle wait = function(systemd, "sd_bus_wait", numberOf(ADDRESS, JAVA_LONG));
        MethodHandle isSignal =
                function(
                        systemd,
                        "sd_bus_message_is_signal",
                        numberOf(ADDRESS, ADDRESS, ADDRESS));
        MemorySegment manager = ARENA.allocateFrom(MANAGER);
        MemorySegment signal = ARENA.allocateFrom(SIGNAL);
        MemorySegment place = ARENA.allocate(ADDRESS);
        MemorySegment flag = ARENA.allocate(JAVA_INT);
        while (true) {
            place.set(ADDRESS, 0, MemorySegment.NULL);
            int result = (int) process.invokeExact(bus, place);
            if (result < 0) {
                endDelay();
                return;
            }
            MemorySegment message = place.get(ADDRESS, 0);
            if (message.address() != 0) {
                boolean isIt = (int) isSignal.invokeExact(message, manager, signal) > 0;
                boolean isKnown = isIt && read(message, 'b', flag) > 0;
                release(message);
                if (isKnown && flag.get(JAVA_INT, 0) != 0) {
                    tellAndWait(4000);
                    endDelay();
                } else if (isKnown && delay < 0) {
                    askForDelay(); // awake again: for the next time
                }
            } else if (result == 0) {
                int unused = (int) wait.invokeExact(bus, LOOK * 1_000_000L);
                sayScreen(isScreenLockedOnLinux());
            }
        }
    }
}
