import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.ldap.Rdn;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ldap.support.LdapEncoder;

class LdapInjectionExamples {
    void filters(HttpServletRequest request, DirContext directory, SearchControls controls) throws Exception {
        String user = request.getParameterValues("user")[0];
        String base = "ou=people,dc=example,dc=com";
        // ruleid: vascope-java-ldap-injection
        directory.search(base, "(uid=" + user + ")", controls);
        // ruleid: vascope-java-ldap-injection
        directory.search(base, "(&(uid=" + user + ")(cn={0}))", new Object[]{"staff"}, controls);
        // ok: vascope-java-ldap-injection
        directory.search(base, "(uid={0})", new Object[]{user}, controls);
        // ok: vascope-java-ldap-injection
        directory.search(base, "(uid=" + LdapEncoder.filterEncode(user) + ")", controls);
        // ok: vascope-java-ldap-injection
        directory.search(base, "(uid=" + org.owasp.esapi.ESAPI.encoder().encodeForLDAP(user) + ")", controls);
        // ruleid: vascope-java-ldap-dn-injection
        directory.search("ou=" + user + ",dc=example,dc=com", "(uid=*)", controls);
        // ok: vascope-java-ldap-dn-injection
        directory.search("ou=" + Rdn.escapeValue(user) + ",dc=example,dc=com", "(uid=*)", controls);
    }
}
