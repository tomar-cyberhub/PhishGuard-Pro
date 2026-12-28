package analyzer;

import model.AnalysisResult;
import model.AttachmentFinding;
import model.UrlFinding;

import java.util.ArrayList;
import java.util.List;

public class PlaybookGenerator {

    public static List<String> generate(AnalysisResult result) {
        List<String> actions = new ArrayList<>();
        int score = result.getOverallScore();

        if (score >= 70) {
            actions.add("High-priority review: Preserve the message and validate these clues with trusted mail-gateway or DNS telemetry before taking action.");
            actions.add("Check trusted mail-system logs to determine whether recipients interacted with links or attachments; follow your incident-response process if confirmed.");

            if (!result.getUrlFindings().isEmpty()) {
                for (UrlFinding uf : result.getUrlFindings()) {
                    if (uf.getRiskScore() >= 35) {
                        actions.add(String.format("Review trusted proxy or DNS logs for the extracted domain '%s' and related activity.", uf.getDomain()));
                    }
                }
            }

            if (!result.getAttachmentFindings().isEmpty()) {
                for (AttachmentFinding af : result.getAttachmentFindings()) {
                    if (af.getRiskScore() >= 35) {
                        actions.add(String.format("Search trusted endpoint telemetry for attachment '%s' or its available SHA-256; do not execute the file.", af.getFilename()));
                    }
                }
            }

            if (result.getFrom() != null && !result.getFrom().isEmpty()) {
                actions.add(String.format("Search trusted mail logs for messages from the reported sender '%s' before considering containment.", result.getFrom()));
            }

            actions.add("Treat extracted indicators as unverified until confirmed; share them only under your organization's review process.");
        } else if (score >= 40) {
            actions.add("Send the message for analyst review and verify sender identity using a trusted out-of-band channel.");
            actions.add("Review links and attachments without opening them; use trusted mail-system telemetry to validate important clues.");
            actions.add("If the message is confirmed suspicious, check whether other recipients received the same message.");
        } else {
            actions.add("Review individual findings even when the composite score is low. This result does not prove the message is benign.");
            actions.add("Use normal review procedures and validate authentication with trusted mail-system evidence when needed.");
        }

        return actions;
    }
}
