package analyzer;

import model.EmailMessage;
import model.EmailMessage.AttachmentInfo;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.*;

public class EmailParser {

    private static final Pattern URL_REGEX = Pattern.compile(
        "(https?://[a-zA-Z0-9\\-\\._~:/?#\\[\\]@!$&'()*+,;=%]+)",
        Pattern.CASE_INSENSITIVE
    );

    private static final Pattern HTML_ANCHOR_REGEX = Pattern.compile(
        "<a\\s+[^>]*href\\s*=\\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
        Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    public static EmailMessage parse(String rawContent) {
        EmailMessage msg = new EmailMessage();
        msg.setRaw(rawContent);

        if (rawContent == null || rawContent.trim().isEmpty()) {
            return msg;
        }

        // Split headers and body at the first blank line (\r\n\r\n or \n\n)
        Matcher separator = Pattern.compile("\\A\\r?\\n|\\r?\\n\\r?\\n").matcher(rawContent);
        int headerEnd = separator.find() ? separator.start() : -1;
        boolean headerOnly = headerEnd < 0 && Pattern.compile("^[!-9;-~]+:").matcher(rawContent).find();
        String headersPart = headerEnd >= 0 ? rawContent.substring(0, headerEnd) : headerOnly ? rawContent : "";
        String bodyPart = headerEnd >= 0 ? rawContent.substring(separator.end()) : headerOnly ? "" : rawContent;

        // Parse headers with folding support (RFC 5322 Section 2.2.3)
        parseHeaders(headersPart, msg, headerOnly);

        // Normalize essential fields
        msg.setFrom(msg.getFirstHeader("From"));
        parseFromAddress(msg);

        msg.setTo(msg.getFirstHeader("To"));
        msg.setReplyTo(msg.getFirstHeader("Reply-To"));
        msg.setReturnPath(msg.getFirstHeader("Return-Path"));
        msg.setSubject(msg.getFirstHeader("Subject"));
        msg.setDate(msg.getFirstHeader("Date"));
        msg.setMessageId(msg.getFirstHeader("Message-ID"));

        // Parse Received headers
        for (String received : msg.getHeaderList("Received")) {
            msg.addReceivedHop(received);
        }

        // Parse Body and Attachments
        String contentType = msg.getFirstHeader("Content-Type");
        if (contentType == null) contentType = "text/plain";

        String disposition = Objects.toString(msg.getFirstHeader("Content-Disposition"), "");
        if (isAttachment(disposition, contentType)) {
            if (headerEnd < 0) throw new IllegalArgumentException("Missing attachment body separator");
            List<String> encodings = msg.getHeaderList("Content-Transfer-Encoding");
            addAttachment(msg, disposition, contentType, bodyPart,
                encodings.size() > 1 ? "" : msg.getFirstHeader("Content-Transfer-Encoding"));
        } else if (contentType.toLowerCase(Locale.ROOT).startsWith("multipart/")) {
            parseMultipart(bodyPart, contentType, msg, 0);
        } else {
            // Single part
            String transferEncoding = msg.getFirstHeader("Content-Transfer-Encoding");
            String decodedBody = decodeBody(bodyPart, transferEncoding);
            if (contentType.toLowerCase().contains("text/html")) {
                msg.setBodyHtml(decodedBody);
                msg.setBodyPlain(stripHtmlTags(decodedBody));
            } else {
                msg.setBodyPlain(decodedBody);
            }
        }

        // If bodyHtml is present but plain is empty, create plain
        if (msg.getBodyPlain().isEmpty() && !msg.getBodyHtml().isEmpty()) {
            msg.setBodyPlain(stripHtmlTags(msg.getBodyHtml()));
        }

        // Extract URLs
        extractUrls(msg);

        return msg;
    }

    private static void parseHeaders(String headerSection, EmailMessage msg, boolean headerOnly) {
        String[] lines = headerSection.split("\\r?\\n");
        String currentKey = null;
        StringBuilder currentValue = new StringBuilder();

        for (String line : lines) {
            if (line.startsWith(" ") || line.startsWith("\t")) {
                // Continuation of previous header line
                if (currentKey != null) {
                    currentValue.append(" ").append(line.trim());
                }
            } else {
                if (currentKey != null) {
                    msg.addHeader(currentKey, currentValue.toString());
                }
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).matches("[!-9;-~]+")) {
                    currentKey = line.substring(0, colon);
                    currentValue = new StringBuilder(line.substring(colon + 1).trim());
                } else {
                    currentKey = null;
                    // A malformed field must not hide a later MIME declaration.
                    if (headerOnly) break;
                    if (msg.getHeaders().isEmpty() && colon < 0) break;
                }
            }
        }
        if (currentKey != null) {
            msg.addHeader(currentKey, currentValue.toString());
        }
    }

    // One ASCII mailbox only. Do not select a domain out of a list or trailing text.
    private static final Pattern MAILBOX = Pattern.compile(
        "([a-zA-Z0-9.!#$%&'*+/=?^_{|}~-]{1,64})@([a-zA-Z0-9.-]{1,253})");
    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");

    static String mailboxDomain(String value, boolean path) {
        int open = value.indexOf('<');
        if (path && open != 0) return "";
        if (open >= 0) {
            if (!value.endsWith(">") || !value.substring(0, open).trim().matches("\"[^\"]*\"|[^\"<>@,;:()]*")) return "";
            value = value.substring(open + 1, value.length() - 1);
        }
        Matcher m = MAILBOX.matcher(value);
        if (!m.matches()) return "";
        String local = m.group(1), domain = m.group(2).toLowerCase(Locale.ROOT);
        if (local.startsWith(".") || local.endsWith(".") || local.contains("..") || !domain.contains(".")) return "";
        for (String label : domain.split("\\.", -1)) if (!LABEL.matcher(label).matches()) return "";
        return domain;
    }

    private static void parseFromAddress(EmailMessage msg) {
        if (msg.getHeaderList("From").size() != 1) return;
        String value = msg.getFrom();
        String domain = mailboxDomain(value, false);
        msg.setFromDomain(domain);
        int open = value.indexOf('<');
        if (!domain.isEmpty() && open > 0) msg.setFromDisplay(value.substring(0, open).trim().replace("\"", ""));
    }

    private static boolean isAttachment(String disposition, String type) {
        return disposition.toLowerCase(Locale.ROOT).startsWith("attachment")
            || Pattern.compile("(?i);\\s*(?:file)?name\\*?\\s*=").matcher(disposition + ";" + type).find();
    }

    private static void addAttachment(EmailMessage msg, String disposition, String type, String payload, String encoding) {
        byte[] bytes = decodeAttachment(payload, Objects.toString(encoding, "7bit").toLowerCase(Locale.ROOT));
        msg.addAttachment(new AttachmentInfo(extractFilename(disposition, type), type,
            bytes == null ? -1 : bytes.length, bytes, bytes == null ? null : calculateSha256(bytes)));
    }

    private static byte[] decodeAttachment(String payload, String encoding) {
        if ("base64".equals(encoding)) {
            String compact = payload.replaceAll("[ \\t\\r\\n]", "");
            try {
                byte[] bytes = Base64.getDecoder().decode(compact);
                return Base64.getEncoder().encodeToString(bytes).equals(compact) ? bytes : null;
            } catch (IllegalArgumentException invalid) {
                return null;
            }
        }
        if (!StandardCharsets.US_ASCII.newEncoder().canEncode(payload)) return null;
        if ("7bit".equals(encoding)) return payload.getBytes(StandardCharsets.US_ASCII);
        if (!"quoted-printable".equals(encoding)) return null;

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < payload.length(); i++) {
            char c = payload.charAt(i);
            if (c == '=') {
                if (payload.startsWith("=\r\n", i)) { i += 2; continue; }
                if (payload.startsWith("=\n", i)) { i++; continue; }
                if (i + 2 >= payload.length()) return null;
                int high = Character.digit(payload.charAt(++i), 16);
                int low = Character.digit(payload.charAt(++i), 16);
                if (high < 0 || low < 0) return null;
                out.write(high * 16 + low);
            } else if (c == ' ' || c == '\t') {
                int start = i;
                while (i + 1 < payload.length() && " \t".indexOf(payload.charAt(i + 1)) >= 0) i++;
                if (i + 1 < payload.length() && "\r\n".indexOf(payload.charAt(i + 1)) < 0)
                    out.writeBytes(payload.substring(start, i + 1).getBytes(StandardCharsets.US_ASCII));
            } else if (c == '\r' || c == '\n' || (c >= 32 && c <= 126)) {
                out.write(c);
            } else return null;
        }
        return out.toByteArray();
    }

    private static void parseMultipart(String body, String contentType, EmailMessage msg, int depth) {
        if (depth > 12) throw new IllegalArgumentException("MIME nesting limit exceeded");
        String boundary = extractBoundary(contentType);
        if (boundary == null) throw new IllegalArgumentException("Missing MIME boundary");
        Matcher marker = Pattern.compile("(?m)^--" + Pattern.quote(boundary) + "(--)?[ \\t]*(?:\\r?\\n|\\z)").matcher(body);
        if (!marker.find() || marker.group(1) != null) throw new IllegalArgumentException("Missing opening MIME boundary");
        while (marker.group(1) == null) {
            int start = marker.end();
            if (!marker.find()) throw new IllegalArgumentException("Incomplete multipart message");
            String part = body.substring(start, marker.start());

            // Split part headers and body
            int partHeaderEnd = -1;
            int delim = 2;
            int idx1 = part.indexOf("\r\n\r\n");
            int idx2 = part.indexOf("\n\n");
            if (idx1 != -1 && (idx2 == -1 || idx1 < idx2)) {
                partHeaderEnd = idx1;
                delim = 4;
            } else if (idx2 != -1) {
                partHeaderEnd = idx2;
                delim = 2;
            }

            Map<String, String> partHeaders = new LinkedHashMap<>();
            String partBody = "";
            if (partHeaderEnd != -1) {
                String pHead = part.substring(0, partHeaderEnd).replaceAll("\\r?\\n[ \\t]+", " ");
                partBody = part.substring(partHeaderEnd + delim).replaceFirst("\\r?\\n\\z", "");
                for (String line : pHead.split("\\r?\\n")) {
                    int c = line.indexOf(':');
                    if (c != -1) {
                        String key = line.substring(0, c).trim().toLowerCase(Locale.ROOT);
                        String value = line.substring(c + 1).trim();
                        // Conflicting transfer headers cannot establish the attachment bytes.
                        if (key.equals("content-transfer-encoding") && partHeaders.containsKey(key)) value = "";
                        partHeaders.put(key, value);
                    }
                }
            } else {
                throw new IllegalArgumentException("Malformed MIME part headers");
            }

            String pContentType = partHeaders.getOrDefault("content-type", "text/plain");
            String pEncoding = partHeaders.get("content-transfer-encoding");
            String pDisposition = partHeaders.getOrDefault("content-disposition", "");

            if (isAttachment(pDisposition, pContentType)) {
                addAttachment(msg, pDisposition, pContentType, partBody, pEncoding);
            } else if (pContentType.toLowerCase(Locale.ROOT).startsWith("multipart/")) {
                parseMultipart(partBody, pContentType, msg, depth + 1);
            } else {
                String decoded = decodeBody(partBody, pEncoding);
                if (pContentType.toLowerCase().contains("text/html")) {
                    msg.setBodyHtml(decoded);
                } else {
                    if (msg.getBodyPlain().isEmpty()) {
                        msg.setBodyPlain(decoded);
                    } else {
                        msg.setBodyPlain(msg.getBodyPlain() + "\n" + decoded);
                    }
                }
            }
        }
    }

    private static String extractBoundary(String contentType) {
        Pattern p = Pattern.compile("boundary=[\"']?([^\"';\\s]+)[\"']?", Pattern.CASE_INSENSITIVE);
        Matcher m = p.matcher(contentType);
        return m.find() ? m.group(1) : null;
    }

    private static String extractFilename(String disposition, String contentType) {
        Pattern p1 = Pattern.compile("filename=[\"']?([^\"';\\r\\n]+)[\"']?", Pattern.CASE_INSENSITIVE);
        Matcher m1 = p1.matcher(disposition);
        if (m1.find()) return m1.group(1).trim();

        Pattern p2 = Pattern.compile("name=[\"']?([^\"';\\r\\n]+)[\"']?", Pattern.CASE_INSENSITIVE);
        Matcher m2 = p2.matcher(contentType);
        if (m2.find()) return m2.group(1).trim();

        return "attachment_" + System.currentTimeMillis() + ".bin";
    }

    private static String decodeBody(String body, String encoding) {
        if (body == null) return "";
        if ("base64".equalsIgnoreCase(encoding)) {
            try {
                byte[] decoded = decodeBase64Safe(body);
                return new String(decoded, StandardCharsets.UTF_8);
            } catch (Exception e) {
                return body;
            }
        } else if ("quoted-printable".equalsIgnoreCase(encoding)) {
            return decodeQuotedPrintable(body);
        }
        return body;
    }

    private static byte[] decodeBase64Safe(String data) {
        String cleaned = data.replaceAll("\\s+", "");
        try {
            return Base64.getDecoder().decode(cleaned);
        } catch (Exception e) {
            return data.getBytes(StandardCharsets.UTF_8);
        }
    }

    private static String decodeQuotedPrintable(String qp) {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new StringReader(qp))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.endsWith("=")) {
                    sb.append(decodeQpLine(line.substring(0, line.length() - 1)));
                } else {
                    sb.append(decodeQpLine(line)).append("\n");
                }
            }
        } catch (IOException e) {
            return qp;
        }
        return sb.toString();
    }

    private static String decodeQpLine(String line) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '=' && i + 2 < line.length()) {
                try {
                    int b = Integer.parseInt(line.substring(i + 1, i + 3), 16);
                    baos.write(b);
                    i += 2;
                } catch (NumberFormatException e) {
                    baos.write((byte) c);
                }
            } else {
                baos.write((byte) c);
            }
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static String stripHtmlTags(String html) {
        if (html == null) return "";
        return html.replaceAll("<[^>]*>", " ").replaceAll("\\s+", " ").trim();
    }

    private static void extractUrls(EmailMessage msg) {
        Set<String> urls = new LinkedHashSet<>();

        // From HTML anchor tags
        if (!msg.getBodyHtml().isEmpty()) {
            Matcher matcher = HTML_ANCHOR_REGEX.matcher(msg.getBodyHtml());
            while (matcher.find()) {
                String href = matcher.group(1).trim();
                if (!href.startsWith("mailto:") && !href.startsWith("#") && !href.startsWith("javascript:")) {
                    urls.add(href);
                }
            }
        }

        // From plain text
        Matcher textMatcher = URL_REGEX.matcher(msg.getBodyPlain());
        while (textMatcher.find()) {
            urls.add(textMatcher.group(1).trim());
        }

        // Also check raw HTML text for any other raw links
        Matcher rawHtmlMatcher = URL_REGEX.matcher(msg.getBodyHtml());
        while (rawHtmlMatcher.find()) {
            urls.add(rawHtmlMatcher.group(1).trim());
        }

        msg.setExtractedUrls(new ArrayList<>(urls));
    }

    public static String calculateSha256(byte[] data) {
        Objects.requireNonNull(data, "Hash input must not be null");

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(data));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 calculation failed", e);
        }
    }
}
