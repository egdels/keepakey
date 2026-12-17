package de.schliweb.keepakey.kdbx;

import de.schliweb.keepakey.kdbx.KdbxException.Reason;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.ext.DefaultHandler2;

/**
 * A file that is needed in addition to the password. Of all the kinds KeePass knows, what counts in
 * the end is a key of mostly 32 bytes.
 */
public final class KeyFile {
    private static final int MAX_XML = 1 << 16;

    private static final String LEXICAL_HANDLER =
            "http://xml.org/sax/properties/lexical-handler";

    private KeyFile() {}

    public static byte[] key(byte[] file) throws KdbxException {
        Xml xml = file.length < MAX_XML ? Xml.parse(file) : null;
        if (xml != null) {
            return xml.key();
        }
        if (file.length == 32) {
            return file.clone();
        }
        if (file.length == 64) {
            byte[] key = fromHex(new String(file, StandardCharsets.ISO_8859_1));
            if (key != null) {
                return key;
            }
        }
        return Bytes.sha256(file);
    }

    /** A new one with 256 random bits, in the format of KeePass 2.47 and newer. */
    public static byte[] make() {
        byte[] key = Bytes.random(32);
        String hex = Bytes.hex(key).toUpperCase(Locale.ROOT);
        StringBuilder lines = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            lines.append(i % 4 == 0 ? "\n\t\t\t" : " ").append(hex, i * 8, i * 8 + 8);
        }
        String hash = Bytes.hex(Bytes.sha256(key)).substring(0, 8).toUpperCase(Locale.ROOT);
        String xml =
                """
                <?xml version="1.0" encoding="utf-8"?>
                <KeyFile>
                \t<Meta>
                \t\t<Version>2.0</Version>
                \t</Meta>
                \t<Key>
                \t\t<Data Hash="%s">%s
                \t\t</Data>
                \t</Key>
                </KeyFile>
                """;
        return String.format(Locale.ROOT, xml, hash, lines).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] fromHex(String text) {
        if (text.length() % 2 != 0) {
            return null;
        }
        byte[] result = new byte[text.length() / 2];
        for (int i = 0; i < result.length; i++) {
            int high = Character.digit(text.charAt(2 * i), 16);
            int low = Character.digit(text.charAt(2 * i + 1), 16);
            if (high < 0 || low < 0) {
                return null;
            }
            result[i] = (byte) (high << 4 | low);
        }
        return result;
    }

    private static final class Xml extends DefaultHandler2 {
        private final StringBuilder text = new StringBuilder();
        private String root;
        private String version = "";
        private String data = "";
        private String hash;

        /** Null if it is no key file in XML; then the bytes of the file themselves are the key. */
        static Xml parse(byte[] file) {
            Xml xml = new Xml();
            if (Node.hasDocumentType(file, 0)) {
                return null; // before the parser, see there
            }
            try {
                SAXParser sax = SAXParserFactory.newInstance().newSAXParser();
                sax.getXMLReader().setProperty(LEXICAL_HANDLER, xml);
                sax.parse(new ByteArrayInputStream(file), xml);
            } catch (SAXException | IOException e) {
                return null;
            } catch (ParserConfigurationException e) {
                throw new IllegalStateException(e);
            }
            return "KeyFile".equals(xml.root) ? xml : null;
        }

        /**
         * No key file has one, and KeePass does not read one that has. It comes before anything
         * it could bring along, which a small file could otherwise fill the memory with.
         */
        @Override
        public void startDTD(String name, String publicId, String systemId) throws SAXException {
            throw new SAXException("document type");
        }

        /** Nothing outside the file is ever loaded. */
        @Override
        public InputSource resolveEntity(String publicId, String systemId) {
            return new InputSource(new StringReader(""));
        }

        /** The parser would write what is wrong, with parts of the file, to the log. */
        @Override
        public void fatalError(org.xml.sax.SAXParseException e) throws SAXException {
            throw e;
        }

        @Override
        public void startElement(String uri, String localName, String name, Attributes attributes) {
            text.setLength(0);
            if (root == null) {
                root = name;
            }
            if (name.equals("Data")) {
                hash = attributes.getValue("Hash");
            }
        }

        @Override
        public void characters(char[] chars, int start, int length) {
            text.append(chars, start, length);
        }

        @Override
        public void endElement(String uri, String localName, String name) {
            if (name.equals("Version")) {
                version = text.toString().trim();
            } else if (name.equals("Data")) {
                data = text.toString().replaceAll("\\s", "");
            }
            text.setLength(0);
        }

        byte[] key() throws KdbxException {
            byte[] key = null;
            if (version.startsWith("1.")) {
                try {
                    key = Base64.getDecoder().decode(data);
                } catch (IllegalArgumentException e) {
                    // refused below
                }
            } else if (hash != null) {
                // Version 2 says by the beginning of the hash whether it was typed off correctly.
                key = fromHex(data);
                byte[] check = fromHex(hash);
                if (key == null
                        || key.length != 32
                        || !Arrays.equals(check, Arrays.copyOf(Bytes.sha256(key), 4))) {
                    key = null;
                }
            }
            if (key == null || key.length == 0) {
                throw new KdbxException(Reason.DAMAGED, "key file");
            }
            return key;
        }
    }
}
