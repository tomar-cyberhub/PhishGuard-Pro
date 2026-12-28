package test;

import analyzer.*;
import model.*;
import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import server.ApiHandler;
import server.StaticFileHandler;

public class TestSuite {

    private static int passed = 0;
    private static int failed = 0;

    public static void runTests() {
        System.out.println("==================================================================");
        System.out.println("         RUNNING PHISHGUARD PRO AUTOMATED TEST SUITE              ");
        System.out.println("==================================================================");

        testSenderComparison();
        testActiveContent();
        testRfcParsing();
        testEmptyAndPlainTextInputs();
        testReportedAuthenticationBoundary();
        testHeaderSpoofingDetection();
        testUrlDeceptionAnalysis();
        testContentHeuristics();
        testAttachmentAnalysis();
        testOverallScoringAndMitre();
        testLocalBoundaries();

        System.out.println("------------------------------------------------------------------");
        System.out.printf("Test Execution Complete: %d PASSED, %d FAILED%n", passed, failed);
        System.out.println("==================================================================");

        if (failed > 0) {
            System.exit(1);
        }
    }

    private static void testLocalBoundaries() {
        try {
            Path dir = Files.createTempDirectory("phishguard-test-");
            Path extra = dir.resolve("unlisted.txt");
            Path demo = dir.resolve("01_microsoft_365_credential_harvest.eml");
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            try (HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build()) {
                Files.writeString(extra, "unlisted example");
                Files.writeString(demo, "listed fixture");
                server.createContext("/api/", new ApiHandler(dir.toString()));
                server.createContext("/", new StaticFileHandler(dir.toString()));
                server.start();
                String base = "http://127.0.0.1:" + server.getAddress().getPort();
                var body = HttpResponse.BodyHandlers.ofString();
                var samples = client.send(HttpRequest.newBuilder(URI.create(base + "/api/samples")).build(), body);
                assertTrue("Sample API limits disclosure to bundled files",
                    samples.statusCode() == 200 && samples.body().contains("listed fixture")
                        && !samples.body().contains("unlisted"), "Unexpected sample response");
                assertTrue("API prevents caching and grants no cross-origin access",
                    samples.headers().firstValue("Cache-Control").orElse("").equals("no-store")
                        && samples.headers().firstValue("Access-Control-Allow-Origin").isEmpty(), "Unsafe response headers");
                var post = HttpRequest.newBuilder(URI.create(base + "/api/analyze"))
                    .header("Content-Type", "text/plain").POST(HttpRequest.BodyPublishers.ofString("Hello"));
                var foreign = client.send(post.header("Origin", "https://demo.example").build(), body);
                assertTrue("Reject cross-origin submissions", foreign.statusCode() == 403, "Expected HTTP 403");
                var invalid = client.send(post.setHeader("Origin", base)
                    .POST(HttpRequest.BodyPublishers.ofString("Content-Type: multipart/mixed\r\n\r\nHello")).build(), body);
                assertTrue("Malformed MIME returns a generic error", invalid.statusCode() == 400
                    && invalid.body().equals("{\"error\":\"Malformed email or MIME structure.\"}"), "Unexpected error response");
                var denied = client.send(HttpRequest.newBuilder(URI.create(base + "/%2e%2e/example.txt")).build(), body);
                assertTrue("Reject paths outside static root", denied.statusCode() == 403, "Expected HTTP 403");
            } finally {
                server.stop(0);
                Files.deleteIfExists(extra);
                Files.deleteIfExists(demo);
                Files.deleteIfExists(dir);
            }
        } catch (Exception e) {
            assertTrue("Local server boundary checks", false, e.getClass().getSimpleName());
        }
    }

    private static void testEmptyAndPlainTextInputs() {
        EmailMessage empty = EmailParser.parse("");
        EmailMessage plainText = EmailParser.parse("This is body text without email headers.");
assertTrue(
    "Parser - Empty input returns an empty message",
    "(No Subject)".equals(empty.getSubject())
        && empty.getHeaders().isEmpty()
        && empty.getBodyPlain().isEmpty()
        && empty.getBodyHtml().isEmpty()
        && empty.getAttachments().isEmpty()
        && empty.getExtractedUrls().isEmpty(),
    "Empty input produced unexpected message data"
);
        assertTrue("Parser - Headerless text is retained as body", plainText.getBodyPlain().contains("body text"), "Plain-text body was lost");
    }

    private static void testReportedAuthenticationBoundary() {
        AnalysisResult result = PhishAnalyzer.analyzeEmail(
            "From: sender@example.test\r\nAuthentication-Results: mx.example.test; spf=pass; dkim=pass; dmarc=pass\r\n\r\nHello"
        );
        boolean allMarkedReported = true;
        for (HeaderFinding finding : result.getHeaderFindings()) {
            if (finding.getCheckName().contains("Authentication") || finding.getCheckName().contains("DKIM") || finding.getCheckName().contains("DMARC")) {
                allMarkedReported &= finding.getDetails().contains("untrusted")
                    && finding.getDetails().contains("not independently verified");
            }
        }
        assertTrue("Header analysis - Authentication results are labeled unverified", allMarkedReported,
            "A reported authentication value was described as independently verified");
    }

    private static void assertTrue(String testName, boolean condition, String errorDetail) {
        if (condition) {
            System.out.println("  [PASS] " + testName);
            passed++;
        } else {
            System.err.println("  [FAIL] " + testName + " -> " + errorDetail);
            failed++;
        }
    }

    private static void testSenderComparison() {
        for (String path : new String[]{null, "", "<>", "invalid", "<@site.test>", "<a@@site.test>",
                "<a@site.test", "<a@site.test> junk", "<a@bad..test>", "<a@-site.test>", "<.a@site.test>"}) {
            checkPath(path, "NOT_FOUND", 0);
        }
        checkPath("<a@site.test>\r\nReturn-Path: <>", "NOT_FOUND", 0);
        checkPath("<a@SITE.test>", "PASS", 0);
        checkPath("<a@mail.site.test>", "PASS", 0);
        checkPath("<a@othersite.test>", "WARNING", 22);
    }

    private static void checkPath(String path, String status, int score) {
        String raw = "From: sender@site.test\r\n" + (path == null ? "" : "Return-Path: " + path + "\r\n") + "\r\nHello";
        HeaderFinding finding = HeaderAnalyzer.analyze(EmailParser.parse(raw), null).stream()
            .filter(h -> h.getCheckName().startsWith("Sender Alignment")).findFirst().orElseThrow();
        assertTrue("Return-Path " + path, status.equals(finding.getStatus()) && score == finding.getScoreImpact(),
            finding.getStatus() + " / " + finding.getScoreImpact());
    }

    private static void testActiveContent() {
        String headers = "From: sender@site.test\r\nContent-Type: text/html\r\n\r\n";
        AnalysisResult ordinary = PhishAnalyzer.analyzeEmail(headers + "<table><tr><td title=' onload=x'>News</td></tr></table>");
        assertTrue("Ordinary HTML", ordinary.getContentScore() == 0 && "LOW RISK".equals(ordinary.getThreatLevel()),
            ordinary.getThreatLevel());
        EmailMessage msg = new EmailMessage();
        msg.setSubject("Example: <ScRiPt>");
        msg.setBodyPlain("> <img onLoad='x'> javascript:demo");
        var examples = ContentAnalyzer.analyze(msg);
        assertTrue("Quoted and subject syntax", examples.size() == 3 && examples.stream().allMatch(f -> f.getScoreImpact() == 0),
            "Expected informational evidence only");
        msg.setBodyHtml("<ScRiPt></script><script></script><img OnError = 'x'><IFRAME src='JaVaScript:x'></iframe>"
            + "<FORM action=VBScript:x></form>");
        var active = ContentAnalyzer.analyze(msg);
        for (String evidence : new String[]{"<ScRiPt", "OnError", "<IFRAME", "JaVaScript:", "<FORM", "VBScript:"}) {
            assertTrue("Unique HTML evidence " + evidence, active.size() == 6 && active.stream().anyMatch(
                f -> evidence.equals(f.getMatchedText()) && f.getScoreImpact() > 0), "Missing or duplicated evidence");
        }
        AnalysisResult script = PhishAnalyzer.analyzeEmail(headers + "<script></script>");
        assertTrue("Single script survives scoring", script.getContentScore() == 25
            && !script.getSummary().contains("No configured high-risk"), "Misleading summary or score");
        assertTrue("Escaped example", PhishAnalyzer.analyzeEmail(headers + "<code>&lt;script&gt;</code>").getContentScore() == 0,
            "Escaped markup was scored");
    }

    private static void testRfcParsing() {
        String raw = "From: \"CEO Example\" <ceo@legit-corp.example>\r\n" +
                     "To: employee@corp.example\r\n" +
                     "Subject: Urgent Payroll Review\r\n" +
                     "Date: Fri, 31 Oct 2026 12:00:00 +0000\r\n" +
                     "Received: from mail.attacker.example ([192.0.2.13]) by mx.corp.example; Fri, 31 Oct 2026 12:01:00 +0000\r\n" +
                     "\r\n" +
                     "Please review the attached invoice urgently.";

        EmailMessage msg = EmailParser.parse(raw);
        assertTrue("RFC Parser - Subject extraction", "Urgent Payroll Review".equals(msg.getSubject()), "Subject mismatch");
        assertTrue("RFC Parser - From Display Name", "CEO Example".equals(msg.getFromDisplay()), "Display name mismatch");
        assertTrue("RFC Parser - From Domain", "legit-corp.example".equals(msg.getFromDomain()), "Domain mismatch");
        assertTrue("RFC Parser - Received Hops count", msg.getReceivedHops().size() == 1, "Hop count mismatch");
    }

    private static void testHeaderSpoofingDetection() {
        String raw = "From: \"Microsoft Security\" <security@attacker-domain.example>\r\n" +
                     "Return-Path: <bounce@unrelated-server.example>\r\n" +
                     "Authentication-Results: mx.google.example; spf=fail (google.example: domain of security@attacker-domain.example does not designate IP); dkim=fail\r\n" +
                     "Subject: Your Microsoft 365 Password Expires Today\r\n" +
                     "\r\n" +
                     "Your password will expire in 2 hours. Log in immediately.";

        AnalysisResult result = PhishAnalyzer.analyzeEmail(raw);
        assertTrue("Header Analyzer - High risk score for SPF fail & spoofing", result.getHeaderScore() >= 40, "Header score was " + result.getHeaderScore());

        boolean hasSpfFail = false;
        boolean hasImpersonation = false;
        for (HeaderFinding hf : result.getHeaderFindings()) {
            if ("SPF Authentication".equals(hf.getCheckName()) && "FAIL".equals(hf.getStatus())) hasSpfFail = true;
            if (hf.getCheckName().contains("Impersonation") || hf.getCheckName().contains("Alignment")) hasImpersonation = true;
        }
        assertTrue("Header Analyzer - Detected SPF Hardfail", hasSpfFail, "SPF fail not flagged");
        assertTrue("Header Analyzer - Detected Brand Impersonation / Mismatch", hasImpersonation, "Impersonation not flagged");
    }

    private static void testUrlDeceptionAnalysis() {
        String raw = "From: alert@chase-security-notice.example\r\n" +
                     "Subject: Critical Notice\r\n" +
                     "Content-Type: text/html\r\n" +
                     "\r\n" +
                     "Please <a href=\"http://192.0.2.16/login.php\">https://chase.example/secure-login</a> to prevent account closure.";

        AnalysisResult result = PhishAnalyzer.analyzeEmail(raw);
        assertTrue("URL Analyzer - Flagged anchor mismatch or IP URL", result.getUrlScore() >= 50, "URL score was " + result.getUrlScore());

        boolean ipFlag = false;
        boolean anchorMismatch = false;
        for (UrlFinding uf : result.getUrlFindings()) {
            if (uf.isIpAddress()) ipFlag = true;
            if (uf.isAnchorMismatch()) anchorMismatch = true;
        }
        assertTrue("URL Analyzer - Identified IP as host", ipFlag, "IP flag missing");
        assertTrue("URL Analyzer - Identified Anchor text deception", anchorMismatch, "Anchor mismatch missing");
        AnalysisResult malformed = PhishAnalyzer.analyzeEmail("From: x@example.test\r\n\r\nhttp://.../example");
        assertTrue("Malformed host does not abort analysis", !malformed.getUrlFindings().isEmpty(), "Missing URL");
    }

    private static void testContentHeuristics() {
        String raw = "From: hr@external.example\r\n" +
                     "Subject: Final Warning: Immediate Action Required\r\n" +
                     "\r\n" +
                     "Dear Customer, your direct deposit wire transfer has failed. Log in to verify your credentials within 24 hours.";

        AnalysisResult result = PhishAnalyzer.analyzeEmail(raw);
        assertTrue("Content Analyzer - Triggered social engineering heuristics", result.getContentScore() >= 40, "Content score was " + result.getContentScore());

        boolean foundUrgency = false;
        boolean foundCreds = false;
        for (ContentFinding cf : result.getContentFindings()) {
            if (cf.getCategory().contains("URGENCY")) foundUrgency = true;
            if (cf.getCategory().contains("CREDENTIAL")) foundCreds = true;
        }
        assertTrue("Content Analyzer - Identified Urgency lure", foundUrgency, "Urgency not found");
        assertTrue("Content Analyzer - Identified Credential harvesting lure", foundCreds, "Credential harvest not found");
    }

    private static void testAttachmentAnalysis() {
        String raw = "From: invoices@company-billing.example\r\n" +
                     "Subject: Overdue Invoice\r\n" +
                     "Content-Type: multipart/mixed; boundary=\"BOUNDARY_XYZ\"\r\n" +
                     "\r\n" +
                     "--BOUNDARY_XYZ\r\n" +
                     "Content-Type: text/plain\r\n" +
                     "\r\n" +
                     "See invoice attached.\r\n" +
                     "--BOUNDARY_XYZ\r\n" +
                     "Content-Type: application/octet-stream; name=\"Invoice_2026_Q3.pdf.exe\"\r\n" +
                     "Content-Disposition: attachment; filename=\"Invoice_2026_Q3.pdf.exe\"\r\n" +
                     "Content-Transfer-Encoding: base64\r\n" +
                     "\r\n" +
                     "VHJhaW5pbmcgcGxhY2Vob2xkZXIu\r\n" +
                     "--BOUNDARY_XYZ--";

        AnalysisResult result = PhishAnalyzer.analyzeEmail(raw);
        assertTrue("Attachment Analyzer - High risk for double extension executable", result.getAttachmentScore() >= 70, "Attachment score was " + result.getAttachmentScore());

        boolean doubleExt = false;
        boolean isExe = false;
        for (AttachmentFinding af : result.getAttachmentFindings()) {
            if (af.isDoubleExtension()) doubleExt = true;
            if (af.isExecutable()) isExe = true;
        }
        assertTrue("Attachment Analyzer - Detected double extension (.pdf.exe)", doubleExt, "Double extension missing");
        assertTrue("Attachment Analyzer - Detected executable binary payload", isExe, "Executable flag missing");
    }

    private static void testOverallScoringAndMitre() {
        String raw = "From: \"CEO Finance\" <attacker@spoofed.example>\r\n" +
                     "Subject: URGENT: Wire Transfer Required\r\n" +
                     "Authentication-Results: spf=fail\r\n" +
                     "\r\n" +
                     "Wire transfer $45,000 immediately to account 1234. Click http://microsoft.login-verify.example/auth";

        AnalysisResult result = PhishAnalyzer.analyzeEmail(raw);
        assertTrue("Composite Scoring - Critical threat level", "CRITICAL MALICIOUS".equals(result.getThreatLevel()) || "HIGH RISK".equals(result.getThreatLevel()), "Level: " + result.getThreatLevel());
        assertTrue("MITRE ATT&CK - Techniques mapped", !result.getMitreTechniques().isEmpty(), "No MITRE techniques");
        assertTrue("Remediation Playbook - Actions generated", !result.getRecommendedActions().isEmpty(), "No recommended actions");
        assertTrue("JSON Serialization - Non-empty JSON", result.toJson().contains("\"threatLevel\":"), "JSON serialization failed");
    }
}
