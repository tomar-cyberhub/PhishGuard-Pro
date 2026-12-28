package analyzer;

import model.*;

import java.util.*;

public class PhishAnalyzer {

    public static AnalysisResult analyzeEmail(String rawContent) {
        EmailMessage msg = EmailParser.parse(rawContent);
        return analyzeParsedEmail(msg);
    }

    public static AnalysisResult analyzeParsedEmail(EmailMessage msg) {
        AnalysisResult result = new AnalysisResult();
        result.setSubject(msg.getSubject());
        result.setFrom(msg.getFrom());
        result.setTo(msg.getTo());
        result.setReturnPath(msg.getReturnPath());

        // 1. Header Analysis & Relay Hops
        List<Map<String, String>> hops = new ArrayList<>();
        List<HeaderFinding> headerFindings = HeaderAnalyzer.analyze(msg, hops);
        for (HeaderFinding hf : headerFindings) {
            result.addHeaderFinding(hf);
        }
        for (Map<String, String> hop : hops) {
            result.addRelayHop(hop);
        }

        // 2. URL Threat Analysis
        List<UrlFinding> urlFindings = UrlAnalyzer.analyze(msg);
        for (UrlFinding uf : urlFindings) {
            result.addUrlFinding(uf);
        }

        // 3. Content & Social Engineering Analysis
        List<ContentFinding> contentFindings = ContentAnalyzer.analyze(msg);
        for (ContentFinding cf : contentFindings) {
            result.addContentFinding(cf);
        }

        // 4. Attachment Threat Assessment
        List<AttachmentFinding> attachmentFindings = AttachmentAnalyzer.analyze(msg);
        for (AttachmentFinding af : attachmentFindings) {
            result.addAttachmentFinding(af);
        }

        // 5. Compute Risk Scoring
        ScoringEngine.computeScores(result, headerFindings, urlFindings, contentFindings, attachmentFindings);

        // 6. MITRE ATT&CK Mapping
        List<String> mitre = MitreMapper.mapTechniques(result);
        for (String t : mitre) {
            result.addMitreTechnique(t);
        }

        // 7. Remediation Playbook
        List<String> playbook = PlaybookGenerator.generate(result);
        for (String act : playbook) {
            result.addRecommendedAction(act);
        }

        // 8. Extract all IOCs (Indicators of Compromise)
        extractIocs(result, msg);

        return result;
    }

    private static void extractIocs(AnalysisResult result, EmailMessage msg) {
        Set<String> iocs = new LinkedHashSet<>();

        // Sender email & domain
        if (!msg.getFromDomain().isEmpty()) {
            iocs.add("EMAIL:" + msg.getFrom());
            iocs.add("DOMAIN:" + msg.getFromDomain());
        }

        // Reported relay IP from relay hops
        for (Map<String, String> hop : result.getRelayHops()) {
            String ip = hop.get("ip");
            if (ip != null && !ip.equals("Internal/Unknown")) {
                iocs.add("IP:" + ip);
            }
        }

        // Malicious or suspicious URLs & domains
        for (UrlFinding uf : result.getUrlFindings()) {
            if (uf.getRiskScore() >= 30) {
                iocs.add("URL:" + uf.getUrl());
                iocs.add("DOMAIN:" + uf.getDomain());
            }
        }

        // Attachment file hashes
        for (AttachmentFinding af : result.getAttachmentFindings()) {
            if (af.getSha256() != null && !af.getSha256().isEmpty()) {
                iocs.add("SHA256:" + af.getSha256());
            }
            iocs.add("FILE:" + af.getFilename());
        }

        for (String ioc : iocs) {
            result.addExtractedIoc(ioc);
        }
    }
}
