package test;

import analyzer.EmailParser;
import java.nio.charset.StandardCharsets;

public class HashSecurityTest {

    private static int passed = 0;
    private static int failed = 0;

    private static void check(String name, boolean condition) {
        if (condition) {
            passed++;
            System.out.println("[PASS] " + name);
        } else {
            failed++;
            System.out.println("[FAIL] " + name);
        }
    }

    public static void main(String[] args) {

        String emptyHash = EmailParser.calculateSha256(new byte[0]);

        check("Empty data SHA-256",
            emptyHash.equals(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            ));

        byte[] abc = "abc".getBytes(StandardCharsets.UTF_8);
        String abcHash = EmailParser.calculateSha256(abc);

        check("Known SHA-256 test vector",
            abcHash.equals(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            ));

        check("Identical input produces identical hash",
            abcHash.equals(EmailParser.calculateSha256(abc)));

        check("Modified input produces different hash",
            !abcHash.equals(EmailParser.calculateSha256(
                "abd".getBytes(StandardCharsets.UTF_8))));

        boolean nullRejected = false;

        try {
            EmailParser.calculateSha256(null);
        } catch (NullPointerException e) {
            nullRejected = true;
        }

        check("Null input explicitly rejected", nullRejected);

        System.out.println("------------------------------");
        System.out.println("Security Tests: " + passed
            + " PASSED, " + failed + " FAILED");

        if (failed > 0) {
            System.exit(1);
        }
    }
}
