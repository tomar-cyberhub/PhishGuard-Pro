package analyzer;

import model.*;

import java.util.List;

public class ScoringEngine {

    public static void computeScores(
        AnalysisResult result,
        List<HeaderFinding> headerFindings,
        List<UrlFinding> urlFindings,
        List<ContentFinding> contentFindings,
        List<AttachmentFinding> attachmentFindings
    ) {
        // 1. Calculate Header Sub-score
        int hRaw = 0;
        for (HeaderFinding hf : headerFindings) {
            hRaw += hf.getScoreImpact();
        }
        int headerScore = Math.min(100, hRaw);

        // 2. Calculate URL Sub-score
        int uRaw = 0;
        int maxUrlScore = 0;
        for (UrlFinding uf : urlFindings) {
            uRaw += uf.getRiskScore();
            if (uf.getRiskScore() > maxUrlScore) {
                maxUrlScore = uf.getRiskScore();
            }
        }
        // If any single URL is critically malicious, URL score reflects that
        int urlScore = Math.min(100, Math.max(maxUrlScore, uRaw > 0 ? (uRaw / Math.max(1, urlFindings.size())) + 20 : 0));

        // 3. Calculate Content Sub-score
        int cRaw = 0;
        for (ContentFinding cf : contentFindings) {
            cRaw += cf.getScoreImpact();
        }
        int contentScore = Math.min(100, cRaw);

        // 4. Calculate Attachment Sub-score
        int aRaw = 0;
        int maxAttScore = 0;
        for (AttachmentFinding af : attachmentFindings) {
            aRaw += af.getRiskScore();
            if (af.getRiskScore() > maxAttScore) {
                maxAttScore = af.getRiskScore();
            }
        }
        int attachmentScore = Math.min(100, maxAttScore);

        // 5. Composite Weighted Score
        // Weight distribution:
        // Header (25%), URL (35%), Content (20%), Attachment (20%)
        double weighted = (headerScore * 0.25) + (urlScore * 0.35) + (contentScore * 0.20) + (attachmentScore * 0.20);
        int overall = (int) Math.round(weighted);

        // Critical overrides:
        // If there's an executable/macro attachment or malicious link with anchor mismatch/typosquatting
        if (maxAttScore >= 70 || maxUrlScore >= 70) {
            overall = Math.max(overall, 80);
        }
        if (maxAttScore >= 80 && maxUrlScore >= 60) {
            overall = Math.max(overall, 95);
        }
        if (headerScore >= 50 && (urlScore >= 40 || contentScore >= 40)) {
            overall = Math.max(overall, 75);
        }

        overall = Math.min(100, Math.max(0, overall));

        result.setHeaderScore(headerScore);
        result.setUrlScore(urlScore);
        result.setContentScore(contentScore);
        result.setAttachmentScore(attachmentScore);
        result.setOverallScore(overall);

        // Determine Threat Level
        String threatLevel;
        if (overall >= 85) {
            threatLevel = "CRITICAL MALICIOUS";
        } else if (overall >= 65) {
            threatLevel = "HIGH RISK";
        } else if (overall >= 40) {
            threatLevel = "SUSPICIOUS";
        } else if (overall >= 20) {
            threatLevel = "LOW SUSPICION";
        } else {
            threatLevel = "LOW RISK";
        }
        result.setThreatLevel(threatLevel);

        // Generate Executive Summary
        result.setSummary(generateSummary(overall, threatLevel, headerScore, urlScore, contentScore, attachmentScore));
    }

    private static String generateSummary(int score, String level, int h, int u, int c, int a) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("Threat Assessment: %s (Composite Risk Score: %d/100). ", level, score));

        if (score < 20) {
            sb.append("Review individual findings even when the composite score is low. This heuristic result does not establish that the email is benign; reported authentication headers are not independently verified.");
        } else if (score < 40) {
            sb.append("Email presents low anomaly indicators (such as missing optional authentication or vague greetings). Proceed with standard caution.");
        } else if (score < 65) {
            sb.append("Notable indicators of suspicion detected. Review sender headers and hyperlinks carefully before clicking or replying.");
        } else if (score < 85) {
            sb.append("Several configured risk indicators were detected. Prioritize manual review and validate important clues with trusted telemetry; this score is not a verdict.");
        } else {
            sb.append("CRITICAL RISK: Multiple high-risk indicators were detected. This heuristic assessment is not a confirmation of maliciousness. Do not interact with suspicious links or attachments; validate findings with trusted mail-system telemetry.");
        }

        return sb.toString();
    }
}
