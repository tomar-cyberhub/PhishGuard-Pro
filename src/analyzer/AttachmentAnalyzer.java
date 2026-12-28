package analyzer;

import model.AttachmentFinding;
import model.EmailMessage;
import model.EmailMessage.AttachmentInfo;

import java.util.*;

public class AttachmentAnalyzer {

    private static final Set<String> EXECUTABLE_EXTENSIONS = new HashSet<>(Arrays.asList(
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta", 
        ".cpl", ".msi", ".jar", ".ps1", ".psm1", ".lnk", ".pif", ".gadget"
    ));

    private static final Set<String> MACRO_EXTENSIONS = new HashSet<>(Arrays.asList(
        ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam"
    ));

    private static final Set<String> CONTAINER_EXTENSIONS = new HashSet<>(Arrays.asList(
        ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img", ".vhd", ".cab"
    ));

    public static List<AttachmentFinding> analyze(EmailMessage msg) {
        List<AttachmentFinding> findings = new ArrayList<>();

        for (AttachmentInfo att : msg.getAttachments()) {
            AttachmentFinding finding = new AttachmentFinding(
                att.getFilename(),
                att.getContentType(),
                att.getSize(),
                att.getSha256()
            );

            analyzeSingleAttachment(finding);
            findings.add(finding);
        }

        return findings;
    }

    private static void analyzeSingleAttachment(AttachmentFinding finding) {
        String filename = finding.getFilename().toLowerCase();
        String ext = finding.getExtension();

        // 1. Double extension check (e.g. invoice_2026.pdf.exe or statement.docx.scr)
        if (hasDoubleExtension(filename)) {
            finding.setDoubleExtension(true);
            finding.addFlag("CRITICAL: Double extension deception detected (" + filename + ")! Camouflages executable as harmless document.", 50);
        }

        // 2. Direct Executable / Script check
        if (EXECUTABLE_EXTENSIONS.contains(ext)) {
            finding.setExecutable(true);
            finding.addFlag("CRITICAL: High-risk executable or script payload (" + ext + "). Banned in secure enterprise email gateways.", 45);
        }

        // 3. Macro-enabled Office file
        if (MACRO_EXTENSIONS.contains(ext)) {
            finding.setMacroEnabled(true);
            finding.addFlag("HIGH RISK: Macro-enabled Office document (" + ext + "). High vector for VBA dropper trojans (e.g., Emotet/Qakbot).", 35);
        }

        // 4. Archive Container check
        if (CONTAINER_EXTENSIONS.contains(ext)) {
            finding.setArchive(true);
            finding.addFlag("SUSPICIOUS: Compressed archive container (" + ext + "). May encapsulate obfuscated malware to evade gateway sandbox.", 20);
        }

        // 5. MIME type discrepancy
        String mime = finding.getDeclaredMimeType().toLowerCase();
        if (ext.equals(".pdf") && (mime.contains("octet-stream") || mime.contains("x-msdownload"))) {
            finding.addFlag("WARNING: Mismatch between file extension (.pdf) and binary stream MIME type.", 20);
        }
    }

    private static boolean hasDoubleExtension(String filename) {
        // e.g. foo.pdf.exe, report.xlsx.vbs
        String[] parts = filename.split("\\.");
        if (parts.length >= 3) {
            String penultimate = "." + parts[parts.length - 2];
            String last = "." + parts[parts.length - 1];

            boolean looksLikeDocument = penultimate.matches("\\.(pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|png|txt)");
            boolean looksLikeExecutable = EXECUTABLE_EXTENSIONS.contains(last);

            return looksLikeDocument && looksLikeExecutable;
        }
        return false;
    }
}
