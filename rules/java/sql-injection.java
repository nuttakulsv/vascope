import java.sql.Connection;
import java.util.HashMap;
import java.util.Map;
import java.sql.PreparedStatement;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

class SqlInjectionExamples {
    void jdbc(HttpServletRequest request, Connection connection) throws Exception {
        String name = request.getParameter("name");
        Statement statement = connection.createStatement();
        // ruleid: vascope-java-sql-injection
        statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        // ruleid: vascope-java-sql-injection
        connection.prepareStatement("SELECT * FROM users WHERE name = '" + name + "'");
        // ok: vascope-java-sql-injection
        PreparedStatement prepared = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        // ok: vascope-java-sql-injection
        prepared.setString(1, name);
        // ok: vascope-java-sql-injection
        prepared.executeQuery();
        int id = Integer.parseInt(request.getParameter("id"));
        // ok: vascope-java-sql-injection
        statement.executeQuery("SELECT * FROM users WHERE id = " + id);
        // ok: vascope-java-sql-injection
        statement.executeQuery("SELECT * FROM users");
    }

    void spring(@RequestParam String name, JdbcTemplate jdbc, NamedParameterJdbcTemplate named) {
        // ruleid: vascope-java-sql-injection
        jdbc.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
        String query = "DELETE FROM users WHERE name = '" + name + "'";
        // ruleid: vascope-java-sql-injection
        jdbc.update(query);
        // ok: vascope-java-sql-injection
        jdbc.update("DELETE FROM users WHERE name = ?", name);
        // ok: vascope-java-sql-injection
        named.update("DELETE FROM users WHERE name = :name", java.util.Map.of("name", name));
    }

    void storedValues(HttpServletRequest request, Statement statement) throws Exception {
        Map<String, String> queries = new HashMap<>();
        queries.put("dynamic", request.getParameter("query"));
        queries.put("fixed", "SELECT * FROM users");
        String dynamic = queries.get("dynamic");
        // ruleid: vascope-java-sql-injection
        statement.executeQuery(dynamic);
        dynamic = queries.get("fixed");
        // ok: vascope-java-sql-injection
        statement.executeQuery(dynamic);
    }

    void storedObjects(HttpServletRequest request, Statement statement) throws Exception {
        Map<String, Object> queries = new HashMap<>();
        queries.put("safe", "SELECT * FROM users");
        queries.put("query", request.getParameter("query"));
        String query = (String) queries.get("query");
        // ruleid: vascope-java-sql-injection
        statement.executeQuery(query);
        query = (String) queries.get("safe");
        // ok: vascope-java-sql-injection
        statement.executeQuery(query);
    }

    void client(@org.springframework.web.bind.annotation.RequestParam("name") String name,
                org.springframework.jdbc.core.simple.JdbcClient client) {
        // ruleid: vascope-java-sql-injection
        client.sql("SELECT * FROM users WHERE name = '" + name + "'");
        // ok: vascope-java-sql-injection
        client.sql("SELECT * FROM users WHERE name = :name").param("name", name);
    }

    void map(HttpServletRequest request, Statement statement) throws Exception {
        String[] names = request.getParameterMap().get("name");
        // ruleid: vascope-java-sql-injection
        statement.execute("DELETE FROM users WHERE name = '" + names[0] + "'");
    }

    @PostMapping(value = "/search")
    public java.util.List<?> implicit(String query, int limit, JdbcTemplate jdbc) {
        // ruleid: vascope-java-sql-injection
        return jdbc.queryForList("SELECT * FROM items WHERE name = '" + query + "' LIMIT " + limit);
    }

    java.util.List<?> notAHandler(String query, JdbcTemplate jdbc) {
        // ok: vascope-java-sql-injection
        return jdbc.queryForList("SELECT * FROM items WHERE name = '" + query + "'");
    }
}
