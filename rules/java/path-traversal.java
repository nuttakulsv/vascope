import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

class PathTraversalExamples {
    void read(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        // ruleid: vascope-java-path-traversal
        new File("/srv/uploads", name).exists();
        // ruleid: vascope-java-path-traversal
        new FileInputStream("/srv/uploads/" + name);
        // ruleid: vascope-java-path-traversal
        new FileOutputStream(name, true);
        // ruleid: vascope-java-path-traversal
        Files.readString(Paths.get("/srv/uploads", name));
        Path base = Path.of("/srv/uploads");
        // ruleid: vascope-java-path-traversal
        Files.readString(base.resolve(name).normalize());
        // ok: vascope-java-path-traversal
        new FileInputStream("/srv/uploads/logo.png");
        int id = Integer.parseInt(request.getParameter("id"));
        // ok: vascope-java-path-traversal
        Files.readString(Path.of("/srv/uploads/" + id + ".txt"));
    }

    void validated(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        final Path base = Path.of("/srv/uploads").toRealPath();
        final Path target = base.resolve(name).toRealPath();
        if (!target.startsWith(base)) {
            throw new SecurityException("Path outside upload directory");
        }
        // ok: vascope-java-path-traversal
        Files.readString(target);
        String validatedName = org.owasp.esapi.ESAPI.validator().getValidFileName(
                "upload", name, java.util.List.of("txt"), false);
        // ok: vascope-java-path-traversal
        new FileInputStream(new File("/srv/uploads", validatedName));
    }

    void download(@PathVariable("filename") String filename) throws Exception {
        // ruleid: vascope-java-path-traversal
        Files.readAllBytes(Path.of(filename));
    }

    void upload(HttpServletRequest request) throws Exception {
        Path fixed = Paths.get("/srv/uploads/latest.bin");
        // ok: vascope-java-path-traversal
        Files.copy(request.getInputStream(), fixed);
        java.io.InputStream body = request.getInputStream();
        // ok: vascope-java-path-traversal
        Files.copy(body, fixed);
        // ruleid: vascope-java-path-traversal
        Files.copy(Paths.get(request.getParameter("from")), fixed);
        // ruleid: vascope-java-path-traversal
        Files.copy(body, Paths.get("/srv/uploads", request.getParameter("name")));
    }

    @GetMapping("/files")
    String implicit(String name) throws Exception {
        // ruleid: vascope-java-path-traversal
        return Files.readString(Paths.get("/srv/uploads", name));
    }
}
