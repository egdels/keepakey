package de.schliweb.keepakey.kdbx;

import de.schliweb.keepakey.kdbx.KdbxException.Reason;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXNotRecognizedException;
import org.xml.sax.SAXParseException;
import org.xml.sax.ext.DefaultHandler2;

/**
 * One element of the XML inside a database. Everything the app does not know stays in here and is
 * written back as it was.
 */
final class Node {
    final String name;
    final Map<String, String> attributes = new TreeMap<>();
    final List<Node> children = new ArrayList<>();
    String text;

    /**
     * The content of everything secret, also of passwords and attachments the file itself does not
     * protect; {@link #text} is then empty.
     */
    Secret secret;

    Node(String name, String text, Node... children) {
        this.name = name;
        this.text = text;
        this.children.addAll(List.of(children));
    }

    Node(String name) {
        this(name, "");
    }

    Node copy() {
        Node copy = new Node(name, text);
        copy.attributes.putAll(attributes);
        copy.secret = secret; // never changed, only replaced
        for (Node child : children) {
            copy.children.add(child.copy());
        }
        return copy;
    }

    /** The first child of this name, or null. */
    Node child(String name) {
        for (Node child : children) {
            if (child.name.equals(name)) {
                return child;
            }
        }
        return null;
    }

    /** A child's text, or an empty one. */
    String text(String name) {
        Node child = child(name);
        return child == null ? "" : child.content();
    }

    String content() {
        return secret == null ? text : secret.text();
    }

    /** A child's content, without decrypting it. */
    Secret secret(String name) {
        Node child = child(name);
        return child == null || child.secret == null ? Secret.plain(text(name)) : child.secret;
    }

    /** Whether the file protects the content, or is to do so. */
    boolean isProtected() {
        return "true".equalsIgnoreCase(attributes.get("Protected"));
    }

    void seal(Shield shield) {
        if (secret == null && !text.isEmpty()) {
            secret = Secret.seal(shield, text);
            text = "";
        }
    }

    /** Sets a child's text, adding the child at the end if there is none. */
    void set(String name, String text) {
        Node child = child(name);
        if (child == null) {
            children.add(new Node(name, text));
        } else {
            child.text = text;
        }
    }

    boolean same(Node other) {
        if (!name.equals(other.name)
                || !text.equals(other.text)
                || !attributes.equals(other.attributes)
                || !Objects.equals(secret, other.secret)
                || children.size() != other.children.size()) {
            return false;
        }
        for (int i = 0; i < children.size(); i++) {
            if (!children.get(i).same(other.children.get(i))) {
                return false;
            }
        }
        return true;
    }

    // ------------------------------------------------------------ reading

    private static final String LEXICAL_HANDLER =
            "http://xml.org/sax/properties/lexical-handler";

    /** Groups lie in each other, but nobody has that many; deeper ones could end an app. */
    private static final int MAX_DEPTH = 200;

    private static final List<String> NO_LIMITS =
            List.of("maxGeneralEntitySizeLimit", "totalEntitySizeLimit", "maxElementDepth");

    static Node parse(byte[] xml, int offset, StreamCipher cipher, Shield shield)
            throws KdbxException {
        Parser parser = new Parser(cipher, shield);
        if (hasDocumentType(xml, offset)) {
            throw new KdbxException(Reason.DAMAGED, "XML");
        }
        try {
            SAXParser sax = SAXParserFactory.newInstance().newSAXParser();
            sax.getXMLReader().setProperty(LEXICAL_HANDLER, parser);
            liftLimits(sax);
            sax.parse(
                    new InputSource(new ByteArrayInputStream(xml, offset, xml.length - offset)),
                    parser);
        } catch (SAXException | IOException e) {
            throw new KdbxException(Reason.DAMAGED, "XML"); // the cause may quote the content
        } catch (ParserConfigurationException e) {
            throw new IllegalStateException(e);
        }
        if (!parser.root.name.equals("KeePassFile")) {
            throw new KdbxException(Reason.DAMAGED, "XML root");
        }
        return parser.root;
    }

    /**
     * Whether a document type stands before the first element, looked for before any parser sees
     * the document. The parser of older Android versions is only stopped by {@link
     * Parser#startDTD} once it has gone through the whole document, and a few lines that name
     * each other again and again keep it busy for years.
     */
    static boolean hasDocumentType(byte[] xml, int offset) {
        int at = offset;
        while (true) {
            at = skip(xml, at, true);
            if (at >= xml.length || xml[at] != '<') {
                return false; // no XML; the parser says so
            }
            at = skip(xml, at + 1, false);
            if (at < xml.length && xml[at] == '?') {
                at = after(xml, at, "?>");
            } else if (at < xml.length && xml[at] == '!') {
                int next = skip(xml, at + 1, false);
                if (next >= xml.length || xml[next] != '-') {
                    return true;
                }
                at = after(xml, next, "-->");
            } else {
                return false; // the first element
            }
        }
    }

    /**
     * The next place that counts. Zeros never do: a document in which every character takes two
     * bytes is looked through just the same.
     *
     * @param space whether white space and the mark at the beginning of a file are skipped too
     */
    private static int skip(byte[] xml, int from, boolean space) {
        int at = from;
        while (at < xml.length) {
            int c = xml[at] & 0xff;
            boolean isSpace = c == ' ' || c == '\t' || c == '\r' || c == '\n' || c >= 0x80;
            if (c != 0 && !(space && isSpace)) {
                break;
            }
            at++;
        }
        return at;
    }

    /** The place after the next {@code end}, or the end of the document. */
    private static int after(byte[] xml, int from, String end) {
        int same = 0;
        for (int at = from; at < xml.length; at++) {
            if (xml[at] == 0) {
                continue;
            }
            if (xml[at] == end.charAt(same)) {
                same++;
            } else if (xml[at] != end.charAt(0)) {
                same = 0;
            } else if (same < 2) {
                same = 1; // of "--->" the last two hyphens count, and stay
            }
            if (same == end.length()) {
                return at + 1;
            }
        }
        return xml.length;
    }

    /**
     * Java counts every &amp;amp; as an entity and gives up after 100,000. What the limits are
     * against needs a document type, which is refused here. Newer versions of Java also give up
     * at 100 elements in each other, where this class has a limit of its own. Android has no such
     * limits.
     */
    private static void liftLimits(SAXParser sax) throws SAXException {
        for (String limit : NO_LIMITS) {
            try {
                sax.setProperty("jdk.xml." + limit, "0");
            } catch (SAXNotRecognizedException e) {
                // an older Java or Android, which does not have this one
            }
        }
    }

    private static final class Parser extends DefaultHandler2 {
        private final StreamCipher cipher;
        private final Shield shield;
        private final Deque<Node> open = new ArrayDeque<>();
        private final Deque<StringBuilder> texts = new ArrayDeque<>();
        private Node root;

        Parser(StreamCipher cipher, Shield shield) {
            this.cipher = cipher;
            this.shield = shield;
        }

        /**
         * No KeePass file has one. It comes before anything it could bring along: nothing outside
         * the database is ever loaded, and nothing inside it can blow up the memory.
         */
        @Override
        public void startDTD(String name, String publicId, String systemId) throws SAXException {
            throw new SAXException("document type");
        }

        @Override
        public void startElement(String uri, String localName, String name, Attributes attributes)
                throws SAXException {
            Bytes.checkCancelled();
            if (open.size() > MAX_DEPTH) {
                throw new SAXException("too deep");
            }
            Node node = new Node(name);
            for (int i = 0; i < attributes.getLength(); i++) {
                node.attributes.put(attributes.getQName(i), attributes.getValue(i));
            }
            open.push(node);
            texts.push(new StringBuilder());
        }

        @Override
        public void characters(char[] chars, int start, int length) {
            texts.element().append(chars, start, length);
        }

        @Override
        public void endElement(String uri, String localName, String name) {
            Node node = open.pop();
            String text = texts.pop().toString();
            if (node.isProtected()) {
                // The cipher runs through all protected values in the order of the document.
                node.secret = Secret.seal(shield, cipher.apply(Base64.getMimeDecoder().decode(text)));
            } else if (node.children.isEmpty()) {
                node.text = text; // otherwise it is the indentation between the children
            }
            sealUnprotected(node);
            if (open.isEmpty()) {
                root = node;
            } else {
                open.element().children.add(node);
            }
        }

        /** A program may have written a password without protection. */
        private void sealUnprotected(Node node) {
            Node value = node.child("Value");
            if (node.name.equals("Binary")) {
                (value == null ? node : value).seal(shield);
            } else if (value != null
                    && node.name.equals("String")
                    && node.text("Key").equals("Password")) {
                value.seal(shield);
            }
        }

        /** The default would write what is wrong to the terminal. */
        @Override
        public void fatalError(SAXParseException e) throws SAXException {
            throw e;
        }
    }

    // ------------------------------------------------------------ writing

    byte[] xml(StreamCipher cipher) {
        StringBuilder out =
                new StringBuilder("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n");
        write(out, cipher);
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    private void write(StringBuilder out, StreamCipher cipher) {
        out.append('<').append(name);
        attributes.forEach(
                (key, value) ->
                        out.append(' ')
                                .append(key)
                                .append("=\"")
                                .append(escape(value).replace("\n", "&#10;"))
                                .append('"'));
        String content;
        if (secret != null && isProtected()) {
            byte[] clear = secret.bytes();
            content = Base64.getEncoder().encodeToString(cipher.apply(clear));
            Arrays.fill(clear, (byte) 0);
        } else {
            content = escape(content());
        }
        if (content.isEmpty() && children.isEmpty()) {
            out.append("/>");
            return;
        }
        out.append('>').append(content);
        for (Node child : children) {
            child.write(out, cipher);
        }
        out.append("</").append(name).append('>');
    }

    /** Without the characters that XML cannot hold, e.g. from something pasted. */
    static String clean(String text) {
        StringBuilder result = new StringBuilder(text.length());
        text.codePoints().filter(Node::isAllowed).forEach(result::appendCodePoint);
        return result.toString();
    }

    private static boolean isAllowed(int c) {
        return (c >= 0x20 || c == '\t' || c == '\n' || c == '\r')
                && !(c >= 0xD800 && c <= 0xDFFF) // half of a pair
                && c != 0xFFFE
                && c != 0xFFFF;
    }

    private static String escape(String text) {
        StringBuilder result = new StringBuilder(text.length());
        text.codePoints()
                .filter(Node::isAllowed)
                .forEach(
                        c -> {
                            switch (c) {
                                case '&' -> result.append("&amp;");
                                case '<' -> result.append("&lt;");
                                case '>' -> result.append("&gt;");
                                case '"' -> result.append("&quot;");
                                // Left as they are, a reader would turn them into plain line
                                // feeds or spaces.
                                case '\r' -> result.append("&#13;");
                                case '\t' -> result.append("&#9;");
                                default -> result.appendCodePoint(c);
                            }
                        });
        return result.toString();
    }
}
