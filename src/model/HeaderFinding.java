package model;

public class HeaderFinding {
    private String checkName;
    private String status; // REPORTED_PASS, PASS, FAIL, WARNING, NEUTRAL, NOT_FOUND
    private int scoreImpact; // Points added to risk score
    private String details;
    private String technicalData;

    public HeaderFinding(String checkName, String status, int scoreImpact, String details, String technicalData) {
        this.checkName = checkName;
        this.status = status;
        this.scoreImpact = scoreImpact;
        this.details = details;
        this.technicalData = technicalData;
    }

    public String getCheckName() { return checkName; }
    public String getStatus() { return status; }
    public int getScoreImpact() { return scoreImpact; }
    public String getDetails() { return details; }
    public String getTechnicalData() { return technicalData; }
}
