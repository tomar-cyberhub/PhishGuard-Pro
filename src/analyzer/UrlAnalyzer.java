package analyzer;

import model.EmailMessage;
import model.UrlFinding;

import java.net.URI;
import java.util.*;
import java.util.regex.*;

public class UrlAnalyzer {

    private static final Set<String> HIGH_RISK_TLDS = new HashSet<>(Arrays.asList(
        "xyz", "top", "icu", "club", "work", "click", "buzz", "country", "stream",
        "tk", "ml", "ga", "cf", "gq", "rest", "cam", "fit", "surf", "monster", "date", "racing"
    ));

    private static final Set<String> URL_SHORTENERS = new HashSet<>(Arrays.asList(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly", "rb.gy", "buff.ly"
    ));

    private static final Map<String, List<String>> TARGET_BRANDS = new LinkedHashMap<>();
    static {
        TARGET_BRANDS.put("microsoft", Arrays.asList("microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com", "msftauth.net", "windows.net", "azure.com"));
        TARGET_BRANDS.put("paypal", Arrays.asList("paypal.com", "paypal-communication.com"));
        TARGET_BRANDS.put("apple", Arrays.asList("apple.com", "icloud.com"));
        TARGET_BRANDS.put("google", Arrays.asList("google.com", "youtube.com", "gmail.com", "gstatic.com", "googleapis.com"));
        TARGET_BRANDS.put("docusign", Arrays.asList("docusign.com", "docusign.net"));
        TARGET_BRANDS.put("dropbox", Arrays.asList("dropbox.com", "dropboxstatic.com"));
        TARGET_BRANDS.put("netflix", Arrays.asList("netflix.com"));
        TARGET_BRANDS.put("chase", Arrays.asList("chase.com", "jpmorganchase.com"));
        TARGET_BRANDS.put("wellsfargo", Arrays.asList("wellsfargo.com"));
        TARGET_BRANDS.put("bankofamerica", Arrays.asList("bankofamerica.com", "bofa.com"));
        TARGET_BRANDS.put("amazon", Arrays.asList("amazon.com", "aws.amazon.com", "media-amazon.com"));
    }

    public static List<UrlFinding> analyze(EmailMessage msg) {
        List<UrlFinding> findings = new ArrayList<>();
        List<String> rawUrls = msg.getExtractedUrls();

        // Extract HTML anchors for anchor-text correlation
        Map<String, String> urlToAnchor = extractAnchorMap(msg.getBodyHtml());

        for (String urlStr : rawUrls) {
            String anchor = urlToAnchor.getOrDefault(urlStr, "");
            UrlFinding finding = analyzeSingleUrl(urlStr, anchor);
            findings.add(finding);
        }

        return findings;
    }

    private static UrlFinding analyzeSingleUrl(String urlStr, String anchorText) {
        String host = extractHost(urlStr);
        UrlFinding finding = new UrlFinding(urlStr, host, anchorText);

        if (host == null || host.isEmpty()) {
            finding.addFlag("Invalid or unparseable URL format", 10);
            return finding;
        }

        String lowerHost = host.toLowerCase();
        String lowerUrl = urlStr.toLowerCase();

        // 1. Check if host is direct raw IP address
        if (isIpAddress(lowerHost)) {
            finding.setIpAddress(true);
            finding.addFlag("CRITICAL: Raw IP address used as URL host (" + host + "). Strongly correlates with phishing and malware C2 servers.", 40);
        }

        // 2. Check High-Risk TLDs
        String tld = extractTld(lowerHost);
        if (HIGH_RISK_TLDS.contains(tld)) {
            finding.addFlag("HIGH RISK: Uses high-abuse top-level domain (." + tld + ") frequently weaponized in phishing campaigns.", 25);
        }

        // 3. Check URL Shorteners
        for (String shortener : URL_SHORTENERS) {
            if (lowerHost.equals(shortener) || lowerHost.endsWith("." + shortener)) {
                finding.setShortened(true);
                finding.addFlag("SUSPICIOUS: URL shortening service detected (" + host + ") concealing final destination.", 20);
                break;
            }
        }

        // 4. Anchor text vs actual destination mismatch
        if (!anchorText.isEmpty()) {
            checkAnchorMismatch(urlStr, host, anchorText, finding);
        }

        // 5. Typosquatting / Brand impersonation in domain
        checkBrandImpersonation(lowerHost, finding);

        // 6. Excessive subdomains (e.g. paypal.security.login.attacker.com)
        int dotCount = countOccurrences(lowerHost, '.');
        if (dotCount >= 4) {
            finding.addFlag("SUSPICIOUS: Deeply nested subdomains (" + dotCount + " dots). Common evasion technique.", 15);
        }

        // 7. Dangerous download file types in URL path
        if (lowerUrl.endsWith(".exe") || lowerUrl.endsWith(".scr") || lowerUrl.endsWith(".bat") ||
            lowerUrl.endsWith(".vbs") || lowerUrl.endsWith(".ps1") || lowerUrl.endsWith(".iso") ||
            lowerUrl.endsWith(".zip") || lowerUrl.contains(".exe?") || lowerUrl.contains(".scr?")) {
            finding.addFlag("CRITICAL: URL directly downloads executable or dangerous script payload.", 45);
        }

        // 8. Open redirect / login parameter markers
        if (lowerUrl.contains("redirect=") || lowerUrl.contains("returnurl=") || lowerUrl.contains("dest=") ||
            lowerUrl.contains("next=") || lowerUrl.contains("goto=")) {
            finding.addFlag("WARNING: Potential open-redirect parameter observed in URL query string.", 15);
        }

        // 9. Base64 payload in URL parameters
        if (lowerUrl.matches(".*[?&][a-zA-Z0-9_-]+=[a-zA-Z0-9+/]{30,}={0,2}.*")) {
            finding.addFlag("SUSPICIOUS: High-entropy Base64-encoded parameters detected in URL query.", 15);
        }

        return finding;
    }

    private static void checkAnchorMismatch(String urlStr, String host, String anchorText, UrlFinding finding) {
        String cleanAnchor = anchorText.replaceAll("<[^>]*>", "").trim();
        if (cleanAnchor.startsWith("http://") || cleanAnchor.startsWith("https://") || cleanAnchor.startsWith("www.")) {
            String anchorHost = extractHost(cleanAnchor.startsWith("www.") ? "http://" + cleanAnchor : cleanAnchor);
            if (anchorHost != null && !anchorHost.equalsIgnoreCase(host)) {
                finding.setAnchorMismatch(true);
                finding.addFlag(String.format("CRITICAL: Deceptive hyperlink! Visible link text displays '%s' but href directs user to '%s'. Classic credential harvesting tactic.", cleanAnchor, host), 45);
            }
        }
    }

    private static void checkBrandImpersonation(String host, UrlFinding finding) {
        int dot = host.indexOf('.');
        String mainPart = dot < 0 ? host : host.substring(0, dot);
        for (Map.Entry<String, List<String>> entry : TARGET_BRANDS.entrySet()) {
            String brand = entry.getKey();
            List<String> officialDomains = entry.getValue();

            boolean isOfficial = false;
            for (String off : officialDomains) {
                if (host.equals(off) || host.endsWith("." + off)) {
                    isOfficial = true;
                    break;
                }
            }
            if (isOfficial) {
                // Legitimate official domain
                continue;
            }

            // Check if domain contains brand name combined with hyphens or words
            if (host.contains(brand)) {
                finding.setTargetBrandImpersonated(brand.toUpperCase());
                finding.addFlag(String.format("CRITICAL: Domain impersonation detected! Domain '%s' embeds brand keyword '%s' but is NOT an official domain (%s).", host, brand.toUpperCase(), officialDomains.get(0)), 40);
                return;
            }

            // Check Levenshtein distance against official brand name (typosquatting)
            if (Math.abs(mainPart.length() - brand.length()) > 2) continue;
            int dist = levenshteinDistance(mainPart, brand);
            if (dist > 0 && dist <= 2) {
                finding.setHasHomoglyph(true);
                finding.setTargetBrandImpersonated(brand.toUpperCase());
                finding.addFlag(String.format("CRITICAL: Typosquatting / Lookalike domain detected! '%s' mimics '%s' (Levenshtein edit distance: %d).", host, officialDomains.get(0), dist), 45);
                return;
            }
        }
    }

    private static String extractHost(String url) {
        try {
            URI uri = new URI(url);
            String h = uri.getHost();
            if (h != null) return h;
        } catch (Exception ignored) {}

        // Fallback regex
        Pattern p = Pattern.compile("https?://([^/:\t\r\n\\s?#]+)", Pattern.CASE_INSENSITIVE);
        Matcher m = p.matcher(url);
        return m.find() ? m.group(1) : "";
    }

    private static String extractTld(String host) {
        int idx = host.lastIndexOf('.');
        return (idx != -1 && idx < host.length() - 1) ? host.substring(idx + 1) : "";
    }

    private static boolean isIpAddress(String host) {
        return host.matches("^\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$");
    }

    private static int countOccurrences(String str, char c) {
        int count = 0;
        for (char ch : str.toCharArray()) {
            if (ch == c) count++;
        }
        return count;
    }

    private static int levenshteinDistance(String s1, String s2) {
        int[][] dp = new int[s1.length() + 1][s2.length() + 1];
        for (int i = 0; i <= s1.length(); i++) dp[i][0] = i;
        for (int j = 0; j <= s2.length(); j++) dp[0][j] = j;

        for (int i = 1; i <= s1.length(); i++) {
            for (int j = 1; j <= s2.length(); j++) {
                int cost = (s1.charAt(i - 1) == s2.charAt(j - 1)) ? 0 : 1;
                dp[i][j] = Math.min(
                    Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1),
                    dp[i - 1][j - 1] + cost
                );
            }
        }
        return dp[s1.length()][s2.length()];
    }

    private static Map<String, String> extractAnchorMap(String html) {
        Map<String, String> map = new HashMap<>();
        if (html == null || html.isEmpty()) return map;

        Pattern p = Pattern.compile("<a\\s+[^>]*href\\s*=\\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
        Matcher m = p.matcher(html);
        while (m.find()) {
            map.put(m.group(1).trim(), m.group(2).trim());
        }
        return map;
    }
}
