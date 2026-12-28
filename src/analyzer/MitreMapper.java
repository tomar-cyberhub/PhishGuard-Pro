package analyzer;

import model.*;

import java.util.*;

public class MitreMapper {

    public static List<String> mapTechniques(AnalysisResult result) {
        Set<String> techniques = new LinkedHashSet<>();

        // 1. Phishing via Spearphishing Attachment (T1566.001)
        for (AttachmentFinding af : result.getAttachmentFindings()) {
            if (af.isExecutable() || af.isMacroEnabled() || af.isArchive()) {
                techniques.add("T1566.001 - Phishing: Spearphishing Attachment");
                techniques.add("T1204.002 - User Execution: Malicious File");
            }
            if (af.isDoubleExtension()) {
                techniques.add("T1036.007 - Masquerading: Double File Extension");
            }
        }

        // 2. Phishing via Spearphishing Link (T1566.002)
        for (UrlFinding uf : result.getUrlFindings()) {
            if (uf.getRiskScore() >= 35) {
                techniques.add("T1566.002 - Phishing: Spearphishing Link");
                techniques.add("T1204.001 - User Execution: Malicious Link");
            }
            if (uf.hasHomoglyph() || uf.getTargetBrandImpersonated() != null) {
                techniques.add("T1583.001 - Resource Development: Domains (Typosquatting/Homoglyphs)");
            }
            if (uf.isAnchorMismatch()) {
                techniques.add("T1036 - Masquerading: Deceptive Hyperlink");
            }
        }

        // 3. Credential Harvesting & Information Gathering (T1056.001, T1598)
        for (ContentFinding cf : result.getContentFindings()) {
            if ("CREDENTIAL_HARVESTING".equals(cf.getCategory())) {
                techniques.add("T1056 - Input Capture: Credential Harvesting Lure");
                techniques.add("T1598.003 - Phishing for Information: Spearphishing Link");
            } else if ("FINANCIAL_BEC".equals(cf.getCategory())) {
                techniques.add("T1598 - Phishing for Information: Business Email Compromise (BEC)");
            } else if ("IT_IMPERSONATION".equals(cf.getCategory())) {
                techniques.add("T1534 - Internal Spearphishing / IT Admin Impersonation");
            }
        }

        // 4. Header Spoofing (T1585, T1566)
        for (HeaderFinding hf : result.getHeaderFindings()) {
            if ("FAIL".equals(hf.getStatus()) && (hf.getCheckName().contains("SPF") || hf.getCheckName().contains("Alignment") || hf.getCheckName().contains("Impersonation"))) {
                techniques.add("T1585.002 - Pre-Attack: Email Account / Domain Spoofing");
            }
        }

        return new ArrayList<>(techniques);
    }
}
