import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class DocumentReader {
    public static String readDocument(String filename) throws IOException {
        Path base = Paths.get("documents");
        Path target = base.resolve(filename);
        return Files.readString(target);
    }
}
