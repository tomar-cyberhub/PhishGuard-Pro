package analyzer;

import model.EmailMessage;
import model.HeaderFinding;
import java.util.*;
import java.util.regex.*;

/** Offline, conservative subset of reported authentication results. */
final class AuthenticationReports {
    private static final Pattern METHOD = Pattern.compile("^(spf|dkim|dmarc)\\b");
    private static final Pattern SERVICE = Pattern.compile("([a-z0-9.-]{1,253})(?:\\s+\\d+)?");
    private static final Pattern SPF_TOKEN = Pattern.compile("([a-z]+)(?:\\s+(.*))?");
    private static final Pattern RESULT = Pattern.compile("(?:/\\d+)?\\s*=\\s*([a-z]+)(?:\\s+(.*))?");
    private static final Pattern PROPERTY = Pattern.compile(
        "\\G\\s*(?:reason|action|[a-z][\\w-]*\\.[\\w-]+)\\s*=\\s*\\S+");
    private static final Set<String> COMMON = Set.of("pass", "fail", "none", "temperror", "permerror");

    // Hide quoted strings and nested comments before looking for separators.
    static String visible(String raw) {
        StringBuilder out = new StringBuilder();
        int depth = 0;
        boolean quoted = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if ((quoted || depth > 0) && c == '\\') { i++; continue; }
            if (quoted) {
                if (c == '"') quoted = false;
            } else if (c == '(') {
                depth++;
                out.append(' ');
            } else if (c == ')') {
                if (--depth < 0) return null;
            } else if (depth == 0) {
                if (c == '"') {
                    quoted = true;
                    out.append("\"\"");
                } else out.append(c);
            }
        }
        return quoted || depth != 0 ? null : out.toString().toLowerCase(Locale.ROOT);
    }

    private static boolean properties(String text) {
        if (text == null) return true;
        Matcher m = PROPERTY.matcher(text);
        int end = 0;
        while (m.find()) end = m.end();
        return end == text.length();
    }

    private static boolean validService(String value) {
        Matcher service = SERVICE.matcher(value);
        if (!service.matches()) return false;
        for (String label : service.group(1).split("\\.", -1)) {
            if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) return false;
        }
        return true;
    }

    private static String receivedSpf(String raw) {
        String text = visible(raw);
        Matcher token = SPF_TOKEN.matcher(text == null ? "" : text.trim());
        if (!token.matches()) return "malformed";
        if (token.group(2) != null) {
            String[] properties = token.group(2).split(";", -1);
            for (int i = 0; i < properties.length; i++) {
                String property = properties[i];
                if (i == properties.length - 1 && property.isEmpty()) break;
                if (!property.trim().matches("[a-z][a-z0-9-]*\\s*=\\s*\\S+")) return "malformed";
            }
        }
        return token.group(1);
    }

    static void analyze(EmailMessage msg, List<HeaderFinding> findings) {
        Map<String, List<String>> claims = new LinkedHashMap<>();
        for (String method : List.of("spf", "dkim", "dmarc")) claims.put(method, new ArrayList<>());
        for (String raw : msg.getHeaderList("Authentication-Results")) {
            String text = visible(raw);
            String[] parts = text == null ? new String[0] : text.split(";", -1);
            if (parts.length < 2 || !validService(parts[0].trim())
                    || text.substring(text.indexOf(';') + 1).isBlank()) {
                claims.values().forEach(list -> list.add("malformed"));
                continue;
            }
            boolean none = false;
            Set<String> present = new HashSet<>();
            for (int i = 1; i < parts.length; i++) {
                String clause = parts[i].trim();
                if (clause.equals("none")) none = true;
                Matcher method = METHOD.matcher(clause);
                if (!method.find()) continue;
                present.add(method.group());
                Matcher result = RESULT.matcher(clause.substring(method.end()));
                claims.get(method.group()).add(result.matches() && properties(result.group(2))
                    ? result.group(1) : "malformed");
            }
            if (none) present.forEach(method -> claims.get(method).add("malformed"));
        }
        for (String raw : msg.getHeaderList("Received-SPF")) {
            claims.get("spf").add(receivedSpf(raw));
        }
        boolean signed = msg.getHeaderList("DKIM-Signature").stream().anyMatch(s -> !s.isBlank());
        claims.forEach((method, values) -> findings.add(finding(method, values, signed)));
    }

    private static HeaderFinding finding(String method, List<String> values, boolean signed) {
        boolean spf = method.equals("spf"), dkim = method.equals("dkim");
        String name = spf ? "SPF Authentication" : dkim ? "DKIM Signature" : "DMARC Policy";
        int missing = spf ? 12 : 10;
        Set<String> results = new LinkedHashSet<>();
        for (String value : values) {
            boolean known = COMMON.contains(value) || (spf && Set.of("softfail", "hardfail", "neutral").contains(value))
                || (dkim && Set.of("neutral", "policy").contains(value));
            results.add(!known ? "malformed" : value.equals("hardfail") ? "fail" : value);
        }
        String status = "NOT_FOUND";
        int score = missing;
        String evidence = "No reported result";
        if (results.isEmpty()) {
            if (dkim && signed) {
                status = "WARNING";
                score = 5;
                evidence = "Signature header present without a reported result";
            }
        } else {
            boolean conflict = results.size() > 1;
            boolean malformed = results.contains("malformed");
            evidence = (conflict ? "Conflicting or ambiguous reports" : values.size() > 1 ? "Repeated report" : "Reported")
                + " " + method + "=" + String.join(", ", results);
            if (results.contains("fail")) score = spf ? 30 : 25;
            else if (results.contains("softfail")) score = 18;
            else if (!conflict && results.contains("pass")) score = 0;
            else if (spf && !malformed && Set.of("neutral", "none").containsAll(results)) score = 8;
            if (conflict || malformed) status = "WARNING";
            else if (results.contains("fail")) status = "FAIL";
            else if (results.contains("pass")) status = "REPORTED_PASS";
            else if (results.contains("neutral") || results.contains("none")) status = "NEUTRAL";
            else status = "WARNING";
        }
        return new HeaderFinding(name, status, score,
            evidence + ". Header claims are untrusted and not independently verified.", evidence);
    }
}
