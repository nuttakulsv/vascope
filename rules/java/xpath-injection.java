import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.springframework.web.bind.annotation.RequestParam;

class XPathInjectionExamples {
    void query(HttpServletRequest request, Document document) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        String name = request.getHeader("X-Name");
        // ruleid: vascope-java-xpath-injection
        xpath.evaluate("//person[@name='" + name + "']", document);
        // ruleid: vascope-java-xpath-injection
        xpath.compile("//person[@name='" + name + "']");
        xpath.setXPathVariableResolver(variable -> name);
        // ok: vascope-java-xpath-injection
        xpath.evaluate("//person[@name=$name]", document);
        int id = Integer.parseInt(request.getParameter("id"));
        // ok: vascope-java-xpath-injection
        xpath.compile("//person[@id=" + id + "]");
    }

    void spring(@RequestParam("expr") String expression, Document document) throws Exception {
        // ruleid: vascope-java-xpath-injection
        XPathFactory.newInstance().newXPath().evaluate(expression, document);
    }
}
