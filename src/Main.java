import analyzer.PhishAnalyzer;
import model.*;
import server.HttpServerEngine;
import test.EvaluationSuite;
import test.TestSuite;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public class Main {

    public static void main(String[] args) {
        if (args.length > 0) {
            String command = args[0];

            if ("--help".equalsIgnoreCase(command) || "-h".equalsIgnoreCase(command)) {
                printHelp();
                return;
            }

            if ("--test".equalsIgnoreCase(command) || "-t".equalsIgnoreCase(command)) {
                TestSuite.runTests();
                return;
            }

            if ("--evaluate".equalsIgnoreCase(command)) {
                String labels = args.length > 1 ? args[1] : "evaluation/labels.csv";
                EvaluationSuite.run(labels);
                return;
            }

            if ("--analyze".equalsIgnoreCase(command) || "-a".equalsIgnoreCase(command)) {
                if (args.length < 2) {
                    System.err.println("Error: Missing file path. Usage: java Main --analyze <path-to-email.eml>");
                    System.exit(1);
                }
                analyzeFileCli(args[1], args.length > 2 && "--json".equalsIgnoreCase(args[2]));
                return;
            }

            // If argument is a number, treat as port
            try {
                int port = Integer.parseInt(command);
                startServer(port);
                return;
            } catch (NumberFormatException ignored) {}
        }

        // Default: Start server on 8080
        startServer(8080);
    }

    private static void startServer(int port) {
        String baseDir = System.getProperty("user.dir");
        String publicDir = Paths.get(baseDir, "public").toString();
        String samplesDir = Paths.get(baseDir, "samples").toString();

        try {
            HttpServerEngine engine = new HttpServerEngine(port, publicDir, samplesDir);
            engine.start();

            // Keep main thread alive
            Thread.currentThread().join();
        } catch (Exception e) {
            System.err.println("Fatal: Failed to start PhishGuard server: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static void analyzeFileCli(String filePath, boolean outputJson) {
        try {
            File f = new File(filePath);
            if (!f.exists()) {
                System.err.println("File not found: " + filePath);
                System.exit(1);
            }

            byte[] bytes;
            try (var input = Files.newInputStream(f.toPath())) {
                bytes = input.readNBytes(1_048_577);
            }
            if (bytes.length > 1_048_576) {
                System.err.println("Email input exceeds the 1 MiB limit.");
                System.exit(1);
            }
            String content = new String(bytes, StandardCharsets.UTF_8);
            AnalysisResult res = PhishAnalyzer.analyzeEmail(content);

            if (outputJson) {
                System.out.println(res.toJson());
                return;
            }

            // CLI Pretty Print
            System.out.println("==================================================================");
            System.out.println("             PHISHGUARD PRO - THREAT REPORT                       ");
            System.out.println("==================================================================");
            System.out.printf("Report ID    : %s%n", res.getId());
            System.out.printf("Subject      : %s%n", res.getSubject());
            System.out.printf("Sender       : %s%n", res.getFrom());
            System.out.printf("Threat Level : %s (Score: %d/100)%n", res.getThreatLevel(), res.getOverallScore());
            System.out.printf("Summary      : %s%n", res.getSummary());
            System.out.println("------------------------------------------------------------------");
            System.out.printf("Breakdown    : Headers: %d/100 | URLs: %d/100 | Content: %d/100 | Attachments: %d/100%n",
                res.getHeaderScore(), res.getUrlScore(), res.getContentScore(), res.getAttachmentScore());
            System.out.println("------------------------------------------------------------------");
            System.out.println("MITRE ATT&CK TECHNIQUES:");
            for (String m : res.getMitreTechniques()) {
                System.out.println("  [+] " + m);
            }
            System.out.println("------------------------------------------------------------------");
            System.out.println("HEADER FINDINGS (" + res.getHeaderFindings().size() + "):");
            for (HeaderFinding hf : res.getHeaderFindings()) {
                System.out.printf("  [%s] %s (Impact: +%d) - %s%n", hf.getStatus(), hf.getCheckName(), hf.getScoreImpact(), hf.getDetails());
            }
            System.out.println("------------------------------------------------------------------");
            System.out.println("URL FINDINGS (" + res.getUrlFindings().size() + "):");
            for (UrlFinding uf : res.getUrlFindings()) {
                System.out.printf("  [%s] %s (Score: %d)%n", uf.getSeverity(), uf.getUrl(), uf.getRiskScore());
                for (String fl : uf.getFlags()) {
                    System.out.println("      - " + fl);
                }
            }
            System.out.println("------------------------------------------------------------------");
            System.out.println("SUGGESTED ANALYST REVIEW STEPS:");
            for (String act : res.getRecommendedActions()) {
                System.out.println("  [>] " + act);
            }
            System.out.println("==================================================================");
        } catch (Exception e) {
            System.err.println("Analysis failed. Check the input file and MIME structure.");
            System.exit(1);
        }
    }

    private static void printHelp() {
        System.out.println("PhishGuard Pro - Local Email Triage");
        System.out.println("Usage:");
        System.out.println("  java Main [port]                Start local UI and API (default: 8080)");
        System.out.println("  java Main --analyze <file.eml>  Analyze an email file directly in CLI");
        System.out.println("  java Main --analyze <file> --json Print raw JSON report to stdout");
        System.out.println("  java Main --test                Execute internal automated test suite");
        System.out.println("  java Main --evaluate [labels.csv] Evaluate the synthetic labeled corpus");
        System.out.println("  java Main --help                Show this help screen");
    }
}
