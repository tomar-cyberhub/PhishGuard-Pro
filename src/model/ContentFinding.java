package model;

public class ContentFinding {
    private String category; // URGENCY, CREDENTIAL_HARVEST, FINANCIAL_BEC, IMPERSONATION, SUSPICIOUS_REQUEST
    private String matchedText;
    private int scoreImpact;
    private String explanation;
    private String severity; // LOW, MEDIUM, HIGH, CRITICAL

    public ContentFinding(String category, String matchedText, int scoreImpact, String explanation, String severity) {
        this.category = category;
        this.matchedText = matchedText;
        this.scoreImpact = scoreImpact;
        this.explanation = explanation;
        this.severity = severity;
    }

    public String getCategory() { return category; }
    public String getMatchedText() { return matchedText; }
    public int getScoreImpact() { return scoreImpact; }
    public String getExplanation() { return explanation; }
    public String getSeverity() { return severity; }
}
