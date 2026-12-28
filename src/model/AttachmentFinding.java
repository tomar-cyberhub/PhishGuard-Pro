package model;

import java.util.ArrayList;
import java.util.List;

public class AttachmentFinding {
    private String filename;
    private String extension;
    private String declaredMimeType;
    private long sizeBytes;
    private String sha256;
    private int riskScore; // 0 - 100
    private String severity; // SAFE, SUSPICIOUS, DANGEROUS
    private List<String> flags = new ArrayList<>();
    private boolean isExecutable;
    private boolean isMacroEnabled;
    private boolean isDoubleExtension;
    private boolean isArchive;

    public AttachmentFinding(String filename, String declaredMimeType, long sizeBytes, String sha256) {
        this.filename = filename;
        this.declaredMimeType = declaredMimeType;
        this.sizeBytes = sizeBytes;
        this.sha256 = sha256;
        this.severity = "SAFE";
        this.riskScore = 0;
        int dot = filename.lastIndexOf('.');
        this.extension = (dot != -1) ? filename.substring(dot).toLowerCase() : "";
    }

    public void addFlag(String flag, int impact) {
        flags.add(flag);
        this.riskScore = Math.min(100, this.riskScore + impact);
        if (this.riskScore >= 70) {
            this.severity = "DANGEROUS";
        } else if (this.riskScore >= 35) {
            this.severity = "SUSPICIOUS";
        } else {
            this.severity = "SAFE";
        }
    }

    public String getFilename() { return filename; }
    public String getExtension() { return extension; }
    public String getDeclaredMimeType() { return declaredMimeType; }
    public long getSizeBytes() { return sizeBytes; }
    public String getSha256() { return sha256; }
    public int getRiskScore() { return riskScore; }
    public String getSeverity() { return severity; }
    public List<String> getFlags() { return flags; }
    public boolean isExecutable() { return isExecutable; }
    public void setExecutable(boolean executable) { isExecutable = executable; }
    public boolean isMacroEnabled() { return isMacroEnabled; }
    public void setMacroEnabled(boolean macroEnabled) { isMacroEnabled = macroEnabled; }
    public boolean isDoubleExtension() { return isDoubleExtension; }
    public void setDoubleExtension(boolean doubleExt) { isDoubleExtension = doubleExt; }
    public boolean isArchive() { return isArchive; }
    public void setArchive(boolean archive) { isArchive = archive; }
}
