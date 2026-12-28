package server;

import com.sun.net.httpserver.HttpServer;

import java.io.File;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.concurrent.Executors;

public class HttpServerEngine {

    private final int port;
    private final String publicDir;
    private final String samplesDir;
    private HttpServer server;

    public HttpServerEngine(int port, String publicDir, String samplesDir) {
        this.port = port;
        this.publicDir = publicDir;
        this.samplesDir = samplesDir;
    }

    public void start() throws IOException {
        // This is a local triage tool. Never expose submitted email content on every interface.
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor()); // Java 21+ virtual threads for ultra-fast async handling!

        // API routes
        ApiHandler apiHandler = new ApiHandler(samplesDir);
        server.createContext("/api/", apiHandler);

        // Static files routes
        StaticFileHandler staticHandler = new StaticFileHandler(publicDir);
        server.createContext("/", staticHandler);

        server.start();
        System.out.println("==================================================================");
        System.out.println("  PhishGuard Pro - Local Email Triage Started");
        System.out.println("  Local UI URL   : http://127.0.0.1:" + port);
        System.out.println("  API Endpoint   : http://127.0.0.1:" + port + "/api/analyze");
        System.out.println("  Samples Library: http://127.0.0.1:" + port + "/api/samples");
        System.out.println("  Bind address   : 127.0.0.1 (loopback only)");
        System.out.println("==================================================================");
    }

    public void stop() {
        if (server != null) {
            server.stop(0);
            System.out.println("Server stopped gracefully.");
        }
    }
}
