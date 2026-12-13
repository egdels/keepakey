/** Reads and writes KeePass databases, with nothing but Java itself. Not for Android. */
module de.schliweb.keepakey.core {
    requires java.xml;

    exports de.schliweb.keepakey.kdbx;
}
