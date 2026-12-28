package model;

import java.util.*;

public class EmailMessage {
    private String raw;
    private Map<String, List<String>> headers = new LinkedHashMap<>();
    private String from;
    private String fromDisplay;
    private String fromDomain;
    private String to;
    private String replyTo;
    private String returnPath;
    private String subject;
    private String date;
    private String messageId;
    private List<String> receivedHops = new ArrayList<>();
    private String bodyPlain = "";
    private String bodyHtml = "";
    private List<AttachmentInfo> attachments = new ArrayList<>();
    private List<String> extractedUrls = new ArrayList<>();

    public static class AttachmentInfo {
        private String filename;
        private String contentType;
        private long size;
        private byte[] content;
        private String sha256;

        public AttachmentInfo(String filename, String contentType, long size, byte[] content, String sha256) {
            this.filename = filename;
            this.contentType = contentType;
            this.size = size;
            this.content = content;
            this.sha256 = sha256;
        }

        public String getFilename() { return filename; }
        public String getContentType() { return contentType; }
        public long getSize() { return size; }
        public byte[] getContent() { return content; }
        public String getSha256() { return sha256; }
    }

    // Getters and setters
    public String getRaw() { return raw; }
    public void setRaw(String raw) { this.raw = raw; }
    public Map<String, List<String>> getHeaders() { return headers; }
    public void addHeader(String key, String value) {
        headers.computeIfAbsent(key.toLowerCase(Locale.ROOT).trim(), k -> new ArrayList<>()).add(value.trim());
    }
    public String getFirstHeader(String key) {
        List<String> list = headers.get(key.toLowerCase(Locale.ROOT).trim());
        return (list != null && !list.isEmpty()) ? list.get(0) : null;
    }
    public List<String> getHeaderList(String key) {
        return headers.getOrDefault(key.toLowerCase(Locale.ROOT).trim(), Collections.emptyList());
    }

    public String getFrom() { return from != null ? from : ""; }
    public void setFrom(String from) { this.from = from; }
    public String getFromDisplay() { return fromDisplay != null ? fromDisplay : ""; }
    public void setFromDisplay(String fromDisplay) { this.fromDisplay = fromDisplay; }
    public String getFromDomain() { return fromDomain != null ? fromDomain : ""; }
    public void setFromDomain(String fromDomain) { this.fromDomain = fromDomain; }
    public String getTo() { return to != null ? to : ""; }
    public void setTo(String to) { this.to = to; }
    public String getReplyTo() { return replyTo != null ? replyTo : ""; }
    public void setReplyTo(String replyTo) { this.replyTo = replyTo; }
    public String getReturnPath() { return returnPath != null ? returnPath : ""; }
    public void setReturnPath(String returnPath) { this.returnPath = returnPath; }
    public String getSubject() { return subject != null ? subject : "(No Subject)"; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getDate() { return date != null ? date : ""; }
    public void setDate(String date) { this.date = date; }
    public String getMessageId() { return messageId != null ? messageId : ""; }
    public void setMessageId(String messageId) { this.messageId = messageId; }
    public List<String> getReceivedHops() { return receivedHops; }
    public void addReceivedHop(String hop) { this.receivedHops.add(hop); }
    public String getBodyPlain() { return bodyPlain != null ? bodyPlain : ""; }
    public void setBodyPlain(String bodyPlain) { this.bodyPlain = bodyPlain; }
    public String getBodyHtml() { return bodyHtml != null ? bodyHtml : ""; }
    public void setBodyHtml(String bodyHtml) { this.bodyHtml = bodyHtml; }
    public List<AttachmentInfo> getAttachments() { return attachments; }
    public void addAttachment(AttachmentInfo att) { this.attachments.add(att); }
    public List<String> getExtractedUrls() { return extractedUrls; }
    public void setExtractedUrls(List<String> extractedUrls) { this.extractedUrls = extractedUrls; }
}
