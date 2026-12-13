import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.imageio.ImageIO;

/** Draws the app's icon for all systems: java tools/Icon.java */
public class Icon {
    public static void main(String[] args) throws IOException {
        Path folder = Path.of("desktop/packaging");
        Files.write(Path.of("desktop/src/main/resources/de/schliweb/keepakey/desktop/icon.png"), png(256));
        Files.write(folder.resolve("icon.png"), png(512));
        Files.write(folder.resolve("icon.ico"), ico(16, 24, 32, 48, 64, 256));
        Files.write(folder.resolve("icon.icns"), icns());
    }

    private static byte[] png(int size) throws IOException {
        BufferedImage image = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        g.scale(size / 100.0, size / 100.0);
        g.setColor(new Color(0x2E7D32));
        g.fill(new RoundRectangle2D.Double(10, 10, 80, 80, 36, 36));
        g.setColor(Color.WHITE);
        g.setStroke(new BasicStroke(6.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        Path2D key = new Path2D.Double(new Ellipse2D.Double(24, 39, 22, 22));
        key.moveTo(46, 50);
        key.lineTo(76, 50);
        key.lineTo(76, 61);
        key.moveTo(65, 50);
        key.lineTo(65, 58);
        g.draw(key);
        g.dispose();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(image, "png", out);
        return out.toByteArray();
    }

    private static byte[] ico(int... sizes) throws IOException {
        ByteArrayOutputStream images = new ByteArrayOutputStream();
        ByteBuffer index =
                ByteBuffer.allocate(6 + 16 * sizes.length).order(ByteOrder.LITTLE_ENDIAN);
        index.putShort((short) 0).putShort((short) 1).putShort((short) sizes.length);
        for (int size : sizes) {
            byte[] png = png(size);
            index.put((byte) size).put((byte) size).putShort((short) 0); // 256 is written as 0
            index.putShort((short) 1).putShort((short) 32);
            index.putInt(png.length).putInt(index.capacity() + images.size());
            images.writeBytes(png);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(index.array());
        images.writeTo(out);
        return out.toByteArray();
    }

    private static byte[] icns() throws IOException {
        Map<String, Integer> kinds = new LinkedHashMap<>();
        kinds.put("icp4", 16);
        kinds.put("ic11", 32);
        kinds.put("icp5", 32);
        kinds.put("ic12", 64);
        kinds.put("ic07", 128);
        kinds.put("ic13", 256);
        kinds.put("ic08", 256);
        kinds.put("ic14", 512);
        kinds.put("ic09", 512);
        kinds.put("ic10", 1024);
        ByteArrayOutputStream images = new ByteArrayOutputStream();
        for (Map.Entry<String, Integer> kind : kinds.entrySet()) {
            images.writeBytes(block(kind.getKey(), png(kind.getValue())));
        }
        return block("icns", images.toByteArray());
    }

    private static byte[] block(String name, byte[] content) {
        return ByteBuffer.allocate(8 + content.length)
                .put(name.getBytes(StandardCharsets.US_ASCII))
                .putInt(8 + content.length)
                .put(content)
                .array();
    }
}
