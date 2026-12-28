package model;

import java.util.ArrayList;
import java.util.List;

public class UrlFinding {
    private String url;
    private String domain;
    private String anchorText;
    private int riskScore; // 0 - 100
    private String severity; // CLEAN, SUSPICIOUS, MALICIOUS
    private List<String> flags = new ArrayList<>();
    private boolean isIpAddress;
    private boolean isShortened;
    private boolean hasHomoglyph;
    private boolean isAnchorMismatch;
    private String targetBrandImpersonated;

    public UrlFinding(String url, String domain, String anchorText) {
        this.url = url;
        this.domain = domain;
        this.anchorText = anchorText;
        this.severity = "CLEAN";
        this.riskScore = 0;
    }

    public void addFlag(String flag, int impact) {
        flags.add(flag);
        this.riskScore = Math.min(100, this.riskScore + impact);
        if (this.riskScore >= 70) {
            this.severity = "MALICIOUS";
        } else if (this.riskScore >= 35) {
            this.severity = "SUSPICIOUS";
        } else {
            this.severity = "CLEAN";
        }
    }

    public String getUrl() { return url; }
    public String getDomain() { return domain; }
    public String getAnchorText() { return anchorText; }
    public int getRiskScore() { return riskScore; }
    public String getSeverity() { return severity; }
    public List<String> getFlags() { return flags; }
    public boolean isIpAddress() { return isIpAddress; }
    public void setIpAddress(boolean ipAddress) { isIpAddress = ipAddress; }
    public boolean isShortened() { return isShortened; }
    public void setShortened(boolean shortened) { isShortened = shortened; }
    public boolean hasHomoglyph() { return hasHomoglyph; }
    public void setHasHomoglyph(boolean hasHomoglyph) { this.hasHomoglyph = hasHomoglyph; }
    public boolean isAnchorMismatch() { return isAnchorMismatch; }
    public void setAnchorMismatch(boolean anchorMismatch) { isAnchorMismatch = anchorMismatch; }
    public String getTargetBrandImpersonated() { return targetBrandImpersonated; }
    public void setTargetBrandImpersonated(String targetBrand) { this.targetBrandImpersonated = targetBrand; }
}
