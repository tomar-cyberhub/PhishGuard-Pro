package model;

import java.util.*;

public class AnalysisResult {
    private String id;
    private long timestamp;
    private String subject;
    private String from;
    private String to;
    private String returnPath;
    private int overallScore; // 0 - 100
    private String threatLevel; // LOW RISK, LOW SUSPICION, SUSPICIOUS, HIGH RISK, CRITICAL
    private String summary;
    
    // Sub-scores
    private int headerScore;
    private int urlScore;
    private int contentScore;
    private int attachmentScore;

    private List<HeaderFinding> headerFindings = new ArrayList<>();
    private List<UrlFinding> urlFindings = new ArrayList<>();
    private List<ContentFinding> contentFindings = new ArrayList<>();
    private List<AttachmentFinding> attachmentFindings = new ArrayList<>();
    private List<String> mitreTechniques = new ArrayList<>();
    private List<String> recommendedActions = new ArrayList<>();
    private List<String> extractedIocs = new ArrayList<>();
    private List<Map<String, String>> relayHops = new ArrayList<>();

    public AnalysisResult() {
        this.id = "PHISH-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        this.timestamp = System.currentTimeMillis();
    }

    // Getters and setters
    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public long getTimestamp() { return timestamp; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getFrom() { return from; }
    public void setFrom(String from) { this.from = from; }
    public String getTo() { return to; }
    public void setTo(String to) { this.to = to; }
    public String getReturnPath() { return returnPath; }
    public void setReturnPath(String returnPath) { this.returnPath = returnPath; }
    public int getOverallScore() { return overallScore; }
    public void setOverallScore(int overallScore) { this.overallScore = overallScore; }
    public String getThreatLevel() { return threatLevel; }
    public void setThreatLevel(String threatLevel) { this.threatLevel = threatLevel; }
    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }
    public int getHeaderScore() { return headerScore; }
    public void setHeaderScore(int headerScore) { this.headerScore = headerScore; }
    public int getUrlScore() { return urlScore; }
    public void setUrlScore(int urlScore) { this.urlScore = urlScore; }
    public int getContentScore() { return contentScore; }
    public void setContentScore(int contentScore) { this.contentScore = contentScore; }
    public int getAttachmentScore() { return attachmentScore; }
    public void setAttachmentScore(int attachmentScore) { this.attachmentScore = attachmentScore; }

    public List<HeaderFinding> getHeaderFindings() { return headerFindings; }
    public void addHeaderFinding(HeaderFinding f) { this.headerFindings.add(f); }
    public List<UrlFinding> getUrlFindings() { return urlFindings; }
    public void addUrlFinding(UrlFinding f) { this.urlFindings.add(f); }
    public List<ContentFinding> getContentFindings() { return contentFindings; }
    public void addContentFinding(ContentFinding f) { this.contentFindings.add(f); }
    public List<AttachmentFinding> getAttachmentFindings() { return attachmentFindings; }
    public void addAttachmentFinding(AttachmentFinding f) { this.attachmentFindings.add(f); }
    public List<String> getMitreTechniques() { return mitreTechniques; }
    public void addMitreTechnique(String t) { this.mitreTechniques.add(t); }
    public List<String> getRecommendedActions() { return recommendedActions; }
    public void addRecommendedAction(String a) { this.recommendedActions.add(a); }
    public List<String> getExtractedIocs() { return extractedIocs; }
    public void addExtractedIoc(String ioc) { this.extractedIocs.add(ioc); }
    public List<Map<String, String>> getRelayHops() { return relayHops; }
    public void addRelayHop(Map<String, String> hop) { this.relayHops.add(hop); }

    /**
     * Serializes this analysis result to clean JSON format.
     */
    public String toJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"id\":").append(escapeJson(id)).append(",");
        sb.append("\"timestamp\":").append(timestamp).append(",");
        sb.append("\"subject\":").append(escapeJson(subject)).append(",");
        sb.append("\"from\":").append(escapeJson(from)).append(",");
        sb.append("\"to\":").append(escapeJson(to)).append(",");
        sb.append("\"returnPath\":").append(escapeJson(returnPath)).append(",");
        sb.append("\"overallScore\":").append(overallScore).append(",");
        sb.append("\"threatLevel\":").append(escapeJson(threatLevel)).append(",");
        sb.append("\"summary\":").append(escapeJson(summary)).append(",");
        sb.append("\"headerScore\":").append(headerScore).append(",");
        sb.append("\"urlScore\":").append(urlScore).append(",");
        sb.append("\"contentScore\":").append(contentScore).append(",");
        sb.append("\"attachmentScore\":").append(attachmentScore).append(",");

        // Header findings
        sb.append("\"headerFindings\":[");
        for (int i = 0; i < headerFindings.size(); i++) {
            HeaderFinding hf = headerFindings.get(i);
            if (i > 0) sb.append(",");
            sb.append("{");
            sb.append("\"checkName\":").append(escapeJson(hf.getCheckName())).append(",");
            sb.append("\"status\":").append(escapeJson(hf.getStatus())).append(",");
            sb.append("\"scoreImpact\":").append(hf.getScoreImpact()).append(",");
            sb.append("\"details\":").append(escapeJson(hf.getDetails())).append(",");
            sb.append("\"technicalData\":").append(escapeJson(hf.getTechnicalData()));
            sb.append("}");
        }
        sb.append("],");

        // URL findings
        sb.append("\"urlFindings\":[");
        for (int i = 0; i < urlFindings.size(); i++) {
            UrlFinding uf = urlFindings.get(i);
            if (i > 0) sb.append(",");
            sb.append("{");
            sb.append("\"url\":").append(escapeJson(uf.getUrl())).append(",");
            sb.append("\"domain\":").append(escapeJson(uf.getDomain())).append(",");
            sb.append("\"anchorText\":").append(escapeJson(uf.getAnchorText())).append(",");
            sb.append("\"riskScore\":").append(uf.getRiskScore()).append(",");
            sb.append("\"severity\":").append(escapeJson(uf.getSeverity())).append(",");
            sb.append("\"isIpAddress\":").append(uf.isIpAddress()).append(",");
            sb.append("\"isShortened\":").append(uf.isShortened()).append(",");
            sb.append("\"hasHomoglyph\":").append(uf.hasHomoglyph()).append(",");
            sb.append("\"isAnchorMismatch\":").append(uf.isAnchorMismatch()).append(",");
            sb.append("\"targetBrandImpersonated\":").append(escapeJson(uf.getTargetBrandImpersonated())).append(",");
            sb.append("\"flags\":[");
            for (int f = 0; f < uf.getFlags().size(); f++) {
                if (f > 0) sb.append(",");
                sb.append(escapeJson(uf.getFlags().get(f)));
            }
            sb.append("]");
            sb.append("}");
        }
        sb.append("],");

        // Content findings
        sb.append("\"contentFindings\":[");
        for (int i = 0; i < contentFindings.size(); i++) {
            ContentFinding cf = contentFindings.get(i);
            if (i > 0) sb.append(",");
            sb.append("{");
            sb.append("\"category\":").append(escapeJson(cf.getCategory())).append(",");
            sb.append("\"matchedText\":").append(escapeJson(cf.getMatchedText())).append(",");
            sb.append("\"scoreImpact\":").append(cf.getScoreImpact()).append(",");
            sb.append("\"explanation\":").append(escapeJson(cf.getExplanation())).append(",");
            sb.append("\"severity\":").append(escapeJson(cf.getSeverity()));
            sb.append("}");
        }
        sb.append("],");

        // Attachment findings
        sb.append("\"attachmentFindings\":[");
        for (int i = 0; i < attachmentFindings.size(); i++) {
            AttachmentFinding af = attachmentFindings.get(i);
            if (i > 0) sb.append(",");
            sb.append("{");
            sb.append("\"filename\":").append(escapeJson(af.getFilename())).append(",");
            sb.append("\"extension\":").append(escapeJson(af.getExtension())).append(",");
            sb.append("\"declaredMimeType\":").append(escapeJson(af.getDeclaredMimeType())).append(",");
            sb.append("\"sizeBytes\":").append(af.getSizeBytes() < 0 ? null : Long.valueOf(af.getSizeBytes())).append(",");
            sb.append("\"sha256\":").append(escapeJson(af.getSha256())).append(",");
            sb.append("\"riskScore\":").append(af.getRiskScore()).append(",");
            sb.append("\"severity\":").append(escapeJson(af.getSeverity())).append(",");
            sb.append("\"isExecutable\":").append(af.isExecutable()).append(",");
            sb.append("\"isMacroEnabled\":").append(af.isMacroEnabled()).append(",");
            sb.append("\"isDoubleExtension\":").append(af.isDoubleExtension()).append(",");
            sb.append("\"isArchive\":").append(af.isArchive()).append(",");
            sb.append("\"flags\":[");
            for (int f = 0; f < af.getFlags().size(); f++) {
                if (f > 0) sb.append(",");
                sb.append(escapeJson(af.getFlags().get(f)));
            }
            sb.append("]");
            sb.append("}");
        }
        sb.append("],");

        // MITRE ATT&CK techniques
        sb.append("\"mitreTechniques\":[");
        for (int i = 0; i < mitreTechniques.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(escapeJson(mitreTechniques.get(i)));
        }
        sb.append("],");

        // Recommended actions
        sb.append("\"recommendedActions\":[");
        for (int i = 0; i < recommendedActions.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(escapeJson(recommendedActions.get(i)));
        }
        sb.append("],");

        // IOCs
        sb.append("\"extractedIocs\":[");
        for (int i = 0; i < extractedIocs.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(escapeJson(extractedIocs.get(i)));
        }
        sb.append("],");

        // Relay hops
        sb.append("\"relayHops\":[");
        for (int i = 0; i < relayHops.size(); i++) {
            if (i > 0) sb.append(",");
            Map<String, String> hop = relayHops.get(i);
            sb.append("{");
            int k = 0;
            for (Map.Entry<String, String> e : hop.entrySet()) {
                if (k++ > 0) sb.append(",");
                sb.append(escapeJson(e.getKey())).append(":").append(escapeJson(e.getValue()));
            }
            sb.append("}");
        }
        sb.append("]");

        sb.append("}");
        return sb.toString();
    }

    private String escapeJson(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < ' ') {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        b.append("\"");
        return b.toString();
    }
}
