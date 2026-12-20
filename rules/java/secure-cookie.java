import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseCookie;

class CookieExamples {
    void servlet(HttpServletResponse response) {
        Cookie insecure = new Cookie("session", "token");
        // ruleid: vascope-java-insecure-cookie
        insecure.setSecure(false);
        // ok: vascope-java-cookie-missing-secure
        response.addCookie(insecure);

        // ruleid: vascope-java-cookie-missing-secure
        response.addCookie(new Cookie("session", "token"));

        Cookie missing = new Cookie("session", "token");
        // ruleid: vascope-java-cookie-missing-secure
        response.addCookie(missing);

        Cookie secure = new Cookie("session", "token");
        // ok: vascope-java-insecure-cookie
        secure.setSecure(true);
        // ok: vascope-java-cookie-missing-secure
        response.addCookie(secure);
    }

    void jakarta(jakarta.servlet.http.Cookie cookie) {
        // ruleid: vascope-java-insecure-cookie
        cookie.setSecure(false);
    }

    void spring() {
        // ruleid: vascope-java-insecure-cookie
        ResponseCookie.from("session", "token").httpOnly(true).secure(false).build();
        // ruleid: vascope-java-cookie-missing-secure
        ResponseCookie.from("session", "token").httpOnly(true).build();
        // ok: vascope-java-insecure-cookie, vascope-java-cookie-missing-secure
        ResponseCookie.from("session", "token").httpOnly(true).secure(true).build();
    }

    void existing(Cookie cookie, HttpServletResponse response) {
        // ok: vascope-java-cookie-missing-secure
        response.addCookie(cookie);
    }
}
