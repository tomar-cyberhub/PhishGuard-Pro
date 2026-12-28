package server;

import analyzer.PhishAnalyzer;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import model.AnalysisResult;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Set;

public class ApiHandler implements HttpHandler {

    private static final int MAX_REQUEST_BYTES = 1_048_576;
    private static final Set<String> DEMO_FILES = Set.of(
        "01_microsoft_365_credential_harvest.eml", "02_executive_bec_wire_fraud.eml",
        "03_docusign_macro_malware.eml", "04_it_mfa_reset_urgent.eml",
        "05_crypto_wallet_homograph.eml", "06_legitimate_newsletter_clean.eml");

    private final String samplesDir;

    public ApiHandler(String samplesDir) {
        this.samplesDir = samplesDir;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod().toUpperCase();
        String path = exchange.getRequestURI().getPath();

        // CORS alone does not prevent cross-origin text/plain POST requests.
        int port = exchange.getLocalAddress().getPort();
        String host = exchange.getRequestHeaders().getFirst("Host");
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        String suffix = port == 80 ? "" : ":" + port;
        if (!(("127.0.0.1" + suffix).equals(host) || ("localhost" + suffix).equalsIgnoreCase(host))
                || (origin != null && !("http://" + host).equalsIgnoreCase(origin))) {
            sendJsonResponse(exchange, 403, "{\"error\":\"Local requests only.\"}");
            return;
        }
        if ("OPTIONS".equals(method)) {
            sendJsonResponse(exchange, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }

        try {
            if ("/api/analyze".equals(path) && "POST".equals(method)) {
                handleAnalyze(exchange);
            } else if ("/api/samples".equals(path) && "GET".equals(method)) {
                handleSamples(exchange);
            } else if ("/api/health".equals(path) && "GET".equals(method)) {
                handleHealth(exchange);
            } else {
                sendJsonResponse(exchange, 404, "{\"error\":\"Endpoint not found\"}");
            }
        } catch (Exception e) {
            sendJsonResponse(exchange, 500, "{\"error\":\"Internal Server Error\"}");
        }
    }

    private void handleAnalyze(HttpExchange exchange) throws IOException {
        InputStream is = exchange.getRequestBody();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int n;
        while ((n = is.read(buffer)) != -1) {
            if (baos.size() + n > MAX_REQUEST_BYTES) {
                sendJsonResponse(exchange, 413, "{\"error\":\"Email input exceeds the 1 MiB limit.\"}");
                return;
            }
            baos.write(buffer, 0, n);
        }
        String body = new String(baos.toByteArray(), StandardCharsets.UTF_8);

        // Check if body is wrapped in JSON {"raw": "..."}
        String rawContent = body;
        if (body.trim().startsWith("{") && body.contains("\"raw\"")) {
            rawContent = extractJsonField(body, "raw");
            if (rawContent == null) {
                rawContent = body;
            }
        }

        AnalysisResult result;
        try {
            result = PhishAnalyzer.analyzeEmail(rawContent);
        } catch (IllegalArgumentException malformed) {
            sendJsonResponse(exchange, 400, "{\"error\":\"Malformed email or MIME structure.\"}");
            return;
        }
        sendJsonResponse(exchange, 200, result.toJson());
    }

    private void handleSamples(HttpExchange exchange) throws IOException {
        File dir = new File(samplesDir);
        StringBuilder sb = new StringBuilder();
        sb.append("[");

        if (dir.exists() && dir.isDirectory()) {
            File[] files = dir.listFiles((d, name) -> DEMO_FILES.contains(name));
            if (files != null) {
                int count = 0;
                for (File f : files) {
                    if (!Files.isRegularFile(f.toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                            || Files.size(f.toPath()) > MAX_REQUEST_BYTES) continue;
                    if (count++ > 0) sb.append(",");
                    String content = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
                    sb.append("{");
                    sb.append("\"filename\":").append(escapeJson(f.getName())).append(",");
                    sb.append("\"title\":").append(escapeJson(formatSampleTitle(f.getName()))).append(",");
                    sb.append("\"content\":").append(escapeJson(content));
                    sb.append("}");
                }
            }
        }

        sb.append("]");
        sendJsonResponse(exchange, 200, sb.toString());
    }

    private void handleHealth(HttpExchange exchange) throws IOException {
        String resp = "{\"status\":\"healthy\",\"service\":\"PhishGuard Pro Engine\",\"version\":\"1.0.0\",\"engine\":\"Java " + Runtime.version().feature() + "\"}";
        sendJsonResponse(exchange, 200, resp);
    }

    private void sendJsonResponse(HttpExchange exchange, int statusCode, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private String formatSampleTitle(String filename) {
        String name = filename.replace(".eml", "").replace(".txt", "");
        return name.replace('_', ' ').toUpperCase();
    }

    private String extractJsonField(String json, String fieldName) {
        String target = "\"" + fieldName + "\"";
        int idx = json.indexOf(target);
        if (idx == -1) return null;
        int colon = json.indexOf(':', idx + target.length());
        if (colon == -1) return null;
        int startQuote = json.indexOf('"', colon + 1);
        if (startQuote == -1) return null;

        StringBuilder sb = new StringBuilder();
        boolean escape = false;
        for (int i = startQuote + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escape) {
                if (c == 'n') sb.append('\n');
                else if (c == 'r') sb.append('\r');
                else if (c == 't') sb.append('\t');
                else if (c == '"') sb.append('"');
                else if (c == '\\') sb.append('\\');
                else sb.append(c);
                escape = false;
            } else if (c == '\\') {
                escape = true;
            } else if (c == '"') {
                break;
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private String escapeJson(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < ' ') {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        b.append("\"");
        return b.toString();
    }

    private String escapeJsonString(String s) {
        if (s == null) return "";
        return s.replace("\"", "\\\"");
    }
}
