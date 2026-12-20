import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import org.springframework.web.bind.annotation.CookieValue;

class TrustBoundaryExamples {
    void session(HttpServletRequest request) {
        String name = request.getParameter("attribute");
        String value = request.getParameter("value");
        HttpSession session = request.getSession();
        // ruleid: vascope-java-session-trust-boundary
        session.setAttribute(name, "true");
        // ruleid: vascope-java-session-trust-boundary
        request.getSession().setAttribute("role", value);
        // ruleid: vascope-java-session-trust-boundary
        session.putValue("role", org.springframework.web.util.HtmlUtils.htmlEscape(value));
        boolean admin = Boolean.parseBoolean(request.getParameter("admin"));
        // ruleid: vascope-java-session-trust-boundary
        session.setAttribute("admin", admin);
        // ok: vascope-java-session-trust-boundary
        session.setAttribute("role", "guest");
        value = "guest";
        // ok: vascope-java-session-trust-boundary
        session.setAttribute("role", value);
    }

    void spring(@CookieValue("role") String role, jakarta.servlet.http.HttpSession session) {
        // ruleid: vascope-java-session-trust-boundary
        session.setAttribute("role", role);
    }
}
