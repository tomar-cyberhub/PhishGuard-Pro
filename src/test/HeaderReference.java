package test;

import analyzer.PhishAnalyzer;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Analyze one Base64-encoded synthetic message per line in a single JVM. */
public final class HeaderReference {
    public static void main(String[] args) throws IOException {
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        for (String line; (line = input.readLine()) != null;) {
            String raw = new String(Base64.getDecoder().decode(line), StandardCharsets.UTF_8);
            System.out.println(PhishAnalyzer.analyzeEmail(raw).toJson());
        }
    }
}
