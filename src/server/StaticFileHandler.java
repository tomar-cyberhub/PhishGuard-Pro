package server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

public class StaticFileHandler implements HttpHandler {

    private final String baseDir;
    private static final Map<String, String> MIME_TYPES = new HashMap<>();

    static {
        MIME_TYPES.put("html", "text/html; charset=UTF-8");
        MIME_TYPES.put("htm", "text/html; charset=UTF-8");
        MIME_TYPES.put("css", "text/css; charset=UTF-8");
        MIME_TYPES.put("js", "application/javascript; charset=UTF-8");
        MIME_TYPES.put("json", "application/json; charset=UTF-8");
        MIME_TYPES.put("svg", "image/svg+xml");
        MIME_TYPES.put("png", "image/png");
        MIME_TYPES.put("jpg", "image/jpeg");
        MIME_TYPES.put("ico", "image/x-icon");
        MIME_TYPES.put("txt", "text/plain; charset=UTF-8");
        MIME_TYPES.put("eml", "message/rfc822");
    }

    public StaticFileHandler(String baseDir) {
        this.baseDir = baseDir;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String uriPath = exchange.getRequestURI().getPath();
        if (uriPath.equals("/") || uriPath.isEmpty()) {
            uriPath = "/index.html";
        }

        // Prevent directory traversal
        if (uriPath.contains("..")) {
            sendResponse(exchange, 403, "Access Denied", "text/plain");
            return;
        }

        Path filePath;
        try {
            Path root = Paths.get(baseDir).toRealPath();

            Path candidate = root.resolve(
                uriPath.substring(1)
            ).normalize();

            if (!candidate.startsWith(root)) {
                sendResponse(exchange, 403,
                    "Access Denied", "text/plain");
                return;
            }

            filePath = candidate.toRealPath();

            if (!filePath.startsWith(root)) {
                sendResponse(exchange, 403,
                    "Access Denied", "text/plain");
                return;
            }

            if (!Files.isRegularFile(filePath)) {
                sendResponse(exchange, 404,
                    "Not Found", "text/plain");
                return;
            }
        } catch (java.nio.file.InvalidPathException e) {
            sendResponse(exchange, 400,
                "Invalid Path", "text/plain");
            return;
        } catch (IOException e) {
            sendResponse(exchange, 404,
                "Not Found", "text/plain");
            return;
        }

        if (!Files.exists(filePath) || Files.isDirectory(filePath)) {
            sendResponse(exchange, 404, "404 Not Found: " + uriPath, "text/plain");
            return;
        }

        String ext = getFileExtension(filePath.getFileName().toString());
        String contentType = MIME_TYPES.getOrDefault(ext.toLowerCase(), "application/octet-stream");

        byte[] bytes = Files.readAllBytes(filePath);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", "no-cache, no-store, must-revalidate");
        exchange.sendResponseHeaders(200, bytes.length);

        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private void sendResponse(HttpExchange exchange, int statusCode, String responseText, String contentType) throws IOException {
        byte[] bytes = responseText.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private String getFileExtension(String filename) {
        int dot = filename.lastIndexOf('.');
        return (dot != -1) ? filename.substring(dot + 1) : "";
    }
}
