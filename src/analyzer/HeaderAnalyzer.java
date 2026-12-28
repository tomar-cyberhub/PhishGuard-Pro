package analyzer;

import model.EmailMessage;
import model.HeaderFinding;

import java.util.*;
import java.util.regex.*;

public class HeaderAnalyzer {

    private static final Set<String> HIGH_PROFILE_BRANDS = new HashSet<>(Arrays.asList(
        "microsoft", "office365", "google", "apple", "paypal", "docusign", 
        "netflix", "chase", "wells fargo", "bank of america", "irs", "internal revenue",
        "human resources", "it helpdesk", "system administrator", "ceo", "cfo", "payroll"
    ));

    private static final Set<String> PUBLIC_WEBMAIL_DOMAINS = new HashSet<>(Arrays.asList(
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "protonmail.com",
        "yandex.com", "zoho.com", "mail.com", "gmx.com", "icloud.com"
    ));

    public static List<HeaderFinding> analyze(EmailMessage msg, List<Map<String, String>> relayHopsOut) {
        List<HeaderFinding> findings = new ArrayList<>();

        AuthenticationReports.analyze(msg, findings);

        // 4. From vs Return-Path Alignment
        analyzeSenderAlignment(msg, findings);

        // 5. Display Name Impersonation
        analyzeDisplayNameSpoofing(msg, findings);

        // 6. Reply-To Deviation
        analyzeReplyToDeviation(msg, findings);

        // 7. Received Relay Hops
        analyzeReceivedHops(msg, findings, relayHopsOut);

        // 8. Message-ID Anomaly
        analyzeMessageId(msg, findings);

        return findings;
    }

    private static void analyzeSenderAlignment(EmailMessage msg, List<HeaderFinding> findings) {
        String name = "Sender Alignment (From vs Return-Path)";
        String from = msg.getFromDomain().toLowerCase(Locale.ROOT);
        String domain = EmailParser.mailboxDomain(msg.getReturnPath(), true);
        if (from.isEmpty() || domain.isEmpty() || msg.getHeaderList("Return-Path").size() != 1) {
            findings.add(new HeaderFinding(name, "NOT_FOUND", 0,
                "Sender comparison unavailable. A domain is missing, ambiguous or unsupported.",
                "No usable From and Return-Path pair"));
            return;
        }

        boolean related = domain.equals(from) || domain.endsWith("." + from) || from.endsWith("." + domain);
        findings.add(new HeaderFinding(name, related ? "PASS" : "WARNING", related ? 0 : 22,
            related ? "Domains match or one is a subdomain. This heuristic does not verify DMARC."
                    : "Different domains are a heuristic clue, not proof of spoofing. Forwarders and mailing services can cause this.",
            "From: " + from + " / Return-Path: " + domain));
    }

    private static void analyzeDisplayNameSpoofing(EmailMessage msg, List<HeaderFinding> findings) {
        String display = msg.getFromDisplay().toLowerCase(Locale.ROOT);
        String domain = msg.getFromDomain().toLowerCase(Locale.ROOT);

        if (display.isEmpty()) return;

        // Check if display name mimics an executive, tech brand, or IT
        for (String brand : HIGH_PROFILE_BRANDS) {
            if (display.contains(brand)) {
                // If the domain does not contain that brand
                String cleanBrand = brand.replace(" ", "");
                if (!domain.contains(cleanBrand)) {
                    // Extra penalty if using public webmail
                    boolean isPublicWebmail = PUBLIC_WEBMAIL_DOMAINS.contains(domain);
                    int penalty = isPublicWebmail ? 30 : 20;
                    findings.add(new HeaderFinding(
                        "Display Name Impersonation",
                        "FAIL",
                        penalty,
                        String.format("HIGH SEVERITY: Display name claims to be '%s' (%s), but message is sent from unrelated domain '%s'%s.",
                            msg.getFromDisplay(), brand.toUpperCase(), domain, isPublicWebmail ? " (Free Webmail Service)" : ""),
                        "Display: \"" + msg.getFromDisplay() + "\" vs Domain: @" + domain
                    ));
                    return;
                }
            }
        }
    }

    private static void analyzeReplyToDeviation(EmailMessage msg, List<HeaderFinding> findings) {
        List<String> replies = msg.getHeaderList("Reply-To");
        if (replies.isEmpty()) return;
        String domain = replies.size() == 1 ? EmailParser.mailboxDomain(msg.getReplyTo(), false) : "";
        String from = msg.getFromDomain();
        if (domain.isEmpty() || from.isEmpty()) {
            findings.add(new HeaderFinding("Reply-To Redirection", "NOT_FOUND", 0,
                "Reply comparison unavailable. Missing, ambiguous or unsupported address.", "No usable address pair"));
        } else if (!domain.equals(from)) {
            findings.add(new HeaderFinding("Reply-To Redirection", "WARNING", 15,
                "Reply-To differs from From. Mailing lists and service providers can redirect replies.",
                "From: " + from + " / Reply-To: " + domain));
        }
    }

    private static void analyzeReceivedHops(EmailMessage msg, List<HeaderFinding> findings, List<Map<String, String>> relayHopsOut) {
        List<String> hops = msg.getReceivedHops();
        if (hops.isEmpty()) {
            findings.add(new HeaderFinding(
                "Received Relay Hops",
                "WARNING",
                10,
                "No 'Received:' headers found. Message origin and transit path cannot be traced.",
                "Missing hops"
            ));
            return;
        }

        // Trace hops from bottom (first relay) to top (last relay)
        int hopCount = 0;
        boolean incomplete = false;
        for (int i = hops.size() - 1; i >= 0; i--) {
            hopCount++;
            String hopText = hops.get(i);
            Map<String, String> hopData = parseHop(hopText, hopCount);
            incomplete |= "Unknown".equals(hopData.get("byHost"));
            if (relayHopsOut != null) {
                relayHopsOut.add(hopData);
            }
        }

        findings.add(new HeaderFinding(
            "Received Relay Hops",
            incomplete ? "WARNING" : "NEUTRAL", 0,
            incomplete ? "Missing or incomplete Received fields. Relay history is unverified."
                : "Reported relay history is unverified and does not establish origin.",
            "Hops traced: " + hopCount
        ));
    }

    private static Map<String, String> parseHop(String hopText, int index) {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("hop", String.valueOf(index));

        String trace = hopText.split(";", 2)[0];
        String hosts = Objects.toString(AuthenticationReports.visible(trace), "");
        Matcher from = Pattern.compile("^from\\s+([^\\s;]+)").matcher(hosts);
        Matcher by = Pattern.compile("(?:^|\\s)by\\s+([^\\s;]+)").matcher(hosts);
        boolean hasFrom = from.find(), hasBy = by.find();
        map.put("fromHost", hasFrom ? from.group(1) : "Unknown");
        map.put("byHost", hasBy ? by.group(1) : "Unknown");
        Matcher ip = Pattern.compile("(?:\\[|\\()((?:\\d{1,3}\\.){3}\\d{1,3})(?:\\]|\\))").matcher(trace);
        boolean usable = hasFrom && hasBy && ip.find()
            && Arrays.stream(ip.group(1).split("\\.")).allMatch(n -> Integer.parseInt(n) <= 255);
        map.put("ip", usable ? ip.group(1) : "Internal/Unknown");

        // Extract timestamp if present (after semicolon)
        int semi = hopText.lastIndexOf(';');
        String timestamp = (semi != -1) ? hopText.substring(semi + 1).trim() : "N/A";
        map.put("timestamp", timestamp);

        return map;
    }

    private static void analyzeMessageId(EmailMessage msg, List<HeaderFinding> findings) {
        String msgId = msg.getMessageId();
        if (msgId == null || msgId.isEmpty()) {
            findings.add(new HeaderFinding(
                "Message-ID Header",
                "WARNING",
                10,
                "Message-ID header is missing. Legitimate mail servers almost always generate a compliant RFC 5322 Message-ID.",
                "Missing Message-ID"
            ));
        } else if (!msgId.contains("@")) {
            findings.add(new HeaderFinding(
                "Message-ID Header",
                "WARNING",
                8,
                "Message-ID does not conform to RFC 5322 format (missing domain suffix).",
                msgId
            ));
        }
    }
}
