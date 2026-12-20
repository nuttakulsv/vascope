import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestBody;

class CommandInjectionExamples {
    void run(HttpServletRequest request) throws Exception {
        String command = request.getParameter("command");
        // ruleid: vascope-java-command-injection
        Runtime.getRuntime().exec(command);
        // ruleid: vascope-java-command-injection
        Runtime.getRuntime().exec(new String[]{"sh", "-c", command});
        // ruleid: vascope-java-command-injection
        Runtime.getRuntime().exec("/usr/bin/env", new String[]{"PATH=" + command});
        // ok: vascope-java-command-injection
        Runtime.getRuntime().exec("/usr/bin/uptime");
        int count = Integer.parseInt(request.getParameter("count"));
        // ok: vascope-java-command-injection
        Runtime.getRuntime().exec("/usr/bin/head -n " + count + " /var/log/app.log");
    }

    void builder(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        List<String> arguments = new ArrayList<>();
        arguments.add("sh");
        arguments.add("-c");
        arguments.add(request.getQueryString());
        // ruleid: vascope-java-command-injection
        new ProcessBuilder(arguments).start();
        ProcessBuilder builder = new ProcessBuilder();
        // ruleid: vascope-java-command-injection
        builder.command(request.getHeader("X-Command"));
        // ok: vascope-java-command-injection
        builder.command("/usr/bin/uptime");
    }

    void builderText(HttpServletRequest request) throws Exception {
        StringBuilder command = new StringBuilder("echo ");
        command.append(request.getParameter("name"));
        // ruleid: vascope-java-command-injection
        Runtime.getRuntime().exec(command.toString());
    }

    void spring(@RequestParam("command") String command) throws Exception {
        // ruleid: vascope-java-command-injection
        new ProcessBuilder("sh", "-c", command).start();
    }

    void body(@RequestBody String body) throws Exception {
        // ruleid: vascope-java-command-injection
        Runtime.getRuntime().exec(body);
    }

    void stream(HttpServletRequest request) throws Exception {
        InputStream stream = request.getInputStream();
        byte[] data = new byte[1024];
        stream.read(data);
        // ruleid: vascope-java-command-injection
        Runtime.getRuntime().exec(new String(data));
    }
}
