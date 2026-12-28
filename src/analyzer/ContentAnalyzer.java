package analyzer;

import model.ContentFinding;
import model.EmailMessage;

import java.util.*;
import java.util.regex.*;

public class ContentAnalyzer {

    // Rule definitions: Pattern, Category, ScoreImpact, Severity, Explanation
    private static class ContentRule {
        Pattern pattern;
        String category;
        int scoreImpact;
        String severity;
        String explanation;

        ContentRule(String regex, String category, int scoreImpact, String severity, String explanation) {
            this.pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
            this.category = category;
            this.scoreImpact = scoreImpact;
            this.severity = severity;
            this.explanation = explanation;
        }
    }

    private static final List<ContentRule> RULES = new ArrayList<>();

    static {
        // URGENCY & COERCION
        RULES.add(new ContentRule(
            "\\b(immediate(?:ly)?|urgent(?:ly)?|action required|within 24 hours|within 48 hours|suspended within|account will be (?:closed|locked|terminated|disabled)|final warning|critical alert)\\b",
            "URGENCY_PRESSURE",
            20,
            "HIGH",
            "Coercive urgency language designed to incite fear and prompt hurried, unverified action."
        ));

        // CREDENTIAL HARVESTING
        RULES.add(new ContentRule(
            "\\b(verify your (?:account|identity|password|credentials)|confirm your password|log ?in to (?:verify|restore|keep)|update your (?:login|password|security info)|enter your (?:password|pin|ssn|social security))\\b",
            "CREDENTIAL_HARVESTING",
            25,
            "CRITICAL",
            "Direct solicitation of user credentials, password entry, or personal security verification."
        ));

        // FINANCIAL / BEC FRAUD
        RULES.add(new ContentRule(
            "\\b(wire transfer|swift code|bank routing|routing number|direct deposit update|change of payroll|gift cards?|itunes card|amazon gift card|confidential transaction|unpaid invoice|overdue payment|remittance advice)\\b",
            "FINANCIAL_BEC",
            25,
            "CRITICAL",
            "Financial redirection or BEC (Business Email Compromise) wire transfer trigger."
        ));

        // IT / SECURITY HELPDESK IMPERSONATION
        RULES.add(new ContentRule(
            "\\b(it helpdesk|system administrator|microsoft security team|office 365 migration|mailbox (?:quota|storage) exceeded|duo push|mfa verification|session expired|re-authenticate)\\b",
            "IT_IMPERSONATION",
            20,
            "HIGH",
            "Impersonation of IT Support or Infrastructure administrators requesting authentication changes."
        ));

        // GENERIC GREETINGS
        RULES.add(new ContentRule(
            "\\b(dear (?:customer|user|client|member|account holder|sir/madam|undisclosed recipient))\\b",
            "GENERIC_GREETING",
            10,
            "MEDIUM",
            "Depersonalized generic salutation indicative of spray-and-pray automated phishing campaigns."
        ));

        // CRYPTO / EXTORTION
        RULES.add(new ContentRule(
            "\\b(bitcoin|btc wallet|cryptocurrency|wallet address|recorded you|compromised your webcam|ransom|transfer 0\\.\\d+ btc)\\b",
            "CRYPTO_EXTORTION",
            30,
            "CRITICAL",
            "Cryptocurrency extortion / sextortion or fraudulent wallet confiscation threat."
        ));

        // LEGAL / TAX INTIMIDATION
        RULES.add(new ContentRule(
            "\\b(irs notice|internal revenue service|court subpoena|law enforcement warrant|arrest warrant|legal litigation)\\b",
            "AUTHORITY_COERCION",
            25,
            "HIGH",
            "Impersonation of legal authority or government agency creating artificial legal jeopardy."
        ));
    }

    public static List<ContentFinding> analyze(EmailMessage msg) {
        List<ContentFinding> findings = new ArrayList<>();
        String fullText = msg.getSubject() + " " + msg.getBodyPlain() + " " + msg.getBodyHtml();

        // Prefer HTML evidence when MIME alternatives repeat the same indicator.
        Map<String, ContentFinding> active = new LinkedHashMap<>();
        scanActive(msg.getBodyHtml(), "HTML", active);
        scanActive(msg.getSubject(), "subject", active);
        scanActive(msg.getBodyPlain(), "plain text", active);
        findings.addAll(active.values());

        // Check defined heuristics
        for (ContentRule rule : RULES) {
            Matcher m = rule.pattern.matcher(fullText);
            if (m.find()) {
                String match = m.group(1) != null ? m.group(1) : m.group(0);
                findings.add(new ContentFinding(
                    rule.category,
                    match.trim(),
                    rule.scoreImpact,
                    rule.explanation,
                    rule.severity
                ));
            }
        }

        // Check for homoglyph obfuscation (Cyrillic characters in primarily Latin text)
        checkCyrillicHomoglyphs(msg.getBodyPlain(), findings);

        // Check for zero-width characters / hidden text tricks
        checkZeroWidthObfuscation(msg.getRaw(), findings);

        return findings;
    }

    // Bounded start tags only. Consume quoted attribute values as units.
    private static final Pattern TAG = Pattern.compile("<([a-z][a-z0-9:-]{0,63})(?=[\\s/>])([^<>]{0,4096}+)>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ATTRIBUTE = Pattern.compile(
        "[\\s/]([a-z_:][a-z0-9_:.-]{0,63})\\s*+=\\s*+(?:\"([^\"]*+)\"|'([^']*+)'|([^\\s\"']++))",
        Pattern.CASE_INSENSITIVE);
    private static final Pattern SCHEME = Pattern.compile("\\b(java|vb)script\\s{0,16}:", Pattern.CASE_INSENSITIVE);
    private static final Set<String> URI_ATTRIBUTES = Set.of("href", "src", "action", "formaction", "xlink:href", "data", "background");

    private static void scanActive(String text, String source, Map<String, ContentFinding> hits) {
        Matcher tags = TAG.matcher(text);
        while (tags.find()) {
            String tag = tags.group(1).toLowerCase(Locale.ROOT);
            switch (tag) {
                case "script", "iframe", "form" -> record(hits, "HTML_" + tag.toUpperCase(Locale.ROOT),
                    "<" + tags.group(1), source, tag.equals("form") ? 10 : 25);
            }
            Matcher attrs = ATTRIBUTE.matcher(tags.group(2));
            while (attrs.find()) {
                String name = attrs.group(1).toLowerCase(Locale.ROOT);
                if (name.startsWith("on") && name.length() > 2 && name.substring(2).matches("[a-z]+")) {
                    record(hits, "INLINE_EVENT_HANDLER", attrs.group(1), source, 25);
                }
                if (URI_ATTRIBUTES.contains(name)) {
                    String value = attrs.group(2) != null ? attrs.group(2) : attrs.group(3) != null ? attrs.group(3) : attrs.group(4);
                    Matcher scheme = SCHEME.matcher(value.stripLeading());
                    if (scheme.lookingAt()) recordScheme(hits, scheme, source);
                }
            }
        }
        if (!source.equals("HTML")) {
            Matcher scheme = SCHEME.matcher(text);
            while (scheme.find()) recordScheme(hits, scheme, source);
        }
    }

    private static void recordScheme(Map<String, ContentFinding> hits, Matcher scheme, String source) {
        record(hits, scheme.group(1).toUpperCase(Locale.ROOT) + "SCRIPT_URI", scheme.group(), source, 25);
    }

    private static void record(Map<String, ContentFinding> hits, String category, String evidence, String source, int points) {
        if (hits.containsKey(category)) return;
        boolean html = source.equals("HTML");
        hits.put(category, new ContentFinding(category, evidence, html ? points : 0,
            html ? "Potential active content in HTML. Review the markup without opening it."
                 : "Literal syntax in " + source + " may be a code example. No markup execution inferred.",
            !html ? "LOW" : points < 20 ? "MEDIUM" : "HIGH"));
    }

    private static void checkCyrillicHomoglyphs(String text, List<ContentFinding> findings) {
        if (text == null || text.isEmpty()) return;

        int cyrillicCount = 0;
        int latinCount = 0;

        for (char c : text.toCharArray()) {
            Character.UnicodeBlock block = Character.UnicodeBlock.of(c);
            if (block == Character.UnicodeBlock.CYRILLIC) {
                cyrillicCount++;
            } else if (block == Character.UnicodeBlock.BASIC_LATIN && Character.isLetter(c)) {
                latinCount++;
            }
        }

        if (cyrillicCount > 0 && latinCount > cyrillicCount * 3) {
            findings.add(new ContentFinding(
                "HOMOGLYPH_OBFUSCATION",
                cyrillicCount + " Cyrillic characters embedded in Latin text",
                30,
                "CRITICAL: IDN Homoglyph attack detected! Cyrillic characters mixed into Latin words to bypass keyword filters and fool visual inspection.",
                "CRITICAL"
            ));
        }
    }

    private static void checkZeroWidthObfuscation(String raw, List<ContentFinding> findings) {
        if (raw == null) return;

        // Zero-width space (\u200B), Zero-width non-joiner (\u200C), Zero-width joiner (\u200D), Word joiner (\u2060)
        int zwCount = 0;
        for (char c : raw.toCharArray()) {
            if (c == '\u200B' || c == '\u200C' || c == '\u200D' || c == '\u2060' || c == '\uFEFF') {
                zwCount++;
            }
        }

        if (zwCount >= 5) {
            findings.add(new ContentFinding(
                "ZERO_WIDTH_EVASION",
                zwCount + " zero-width hidden characters",
                25,
                "HIGH: Hidden zero-width unicode characters detected. Frequently utilized to evade spam/phishing NLP filters.",
                "HIGH"
            ));
        }
    }
}
