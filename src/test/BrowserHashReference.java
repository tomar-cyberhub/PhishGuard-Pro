package test;

import analyzer.EmailParser;
import java.util.HexFormat;

/** Prints Java digests of the byte vectors supplied by the offline browser test. */
public final class BrowserHashReference {
    public static void main(String[] args) throws java.io.IOException {
        if (args.length == 0) {
            String raw = new String(System.in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            System.out.print(analyzer.PhishAnalyzer.analyzeEmail(raw).toJson());
            return;
        }
        for (String hex : args) {
            System.out.println(EmailParser.calculateSha256(HexFormat.of().parseHex(hex)));
        }
    }
}
