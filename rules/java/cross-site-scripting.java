import java.io.PrintWriter;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.util.HtmlUtils;

class CrossSiteScriptingExamples {
    void render(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        // ruleid: vascope-java-cross-site-scripting
        response.getWriter().println("<p>" + name + "</p>");
        // ruleid: vascope-java-cross-site-scripting
        response.getWriter().printf("<p>%s</p>", name);
        // ok: vascope-java-cross-site-scripting
        response.getWriter().println(Encode.forHtml(name));
        // ok: vascope-java-cross-site-scripting
        response.getWriter().println(HtmlUtils.htmlEscape(name));
        // ok: vascope-java-cross-site-scripting
        response.getWriter().println(org.apache.commons.text.StringEscapeUtils.escapeHtml4(name));
        // ok: vascope-java-cross-site-scripting
        response.getWriter().println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(name));
        // ok: vascope-java-cross-site-scripting
        response.getWriter().println("<p>Welcome</p>");
        PrintWriter writer = response.getWriter();
        // ruleid: vascope-java-cross-site-scripting
        writer.write(request.getParameterNames().nextElement());
        // ok: vascope-java-cross-site-scripting
        writer.write(org.owasp.encoder.Encode.forHtmlContent(name));
        PrintWriter log = new PrintWriter(System.err);
        // ok: vascope-java-cross-site-scripting
        log.println(name);
    }

    void readBody(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String line = request.getReader().readLine();
        // ruleid: vascope-java-cross-site-scripting
        response.getWriter().print(line);
        // ruleid: vascope-java-cross-site-scripting
        response.getWriter().print(request.getHeaderNames().nextElement());
    }

    void readCookies(HttpServletRequest request, HttpServletResponse response) throws Exception {
        for (javax.servlet.http.Cookie cookie : request.getCookies()) {
            // ruleid: vascope-java-cross-site-scripting
            response.getWriter().print(cookie.getValue());
        }
    }

    void spring(@RequestHeader("X-Username") String user, @CookieValue("theme") String theme,
                jakarta.servlet.http.HttpServletResponse response) throws Exception {
        // ruleid: vascope-java-cross-site-scripting
        response.getWriter().write(user);
        // ruleid: vascope-java-cross-site-scripting
        response.getWriter().write(theme);
    }
}
