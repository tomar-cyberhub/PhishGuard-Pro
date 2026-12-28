# Contributing

Thanks for helping improve PhishGuard Pro.

## Before opening a pull request

1. Keep changes focused and describe the behavior they add or fix.
2. Do not add real personal email, credentials, live malicious links, or executable samples. Use reserved example domains and synthetic content.
3. Update `README.md` and `SRS.md` when behavior, limits, dependencies, or interfaces change.
4. Run the Java checks and corpus evaluator with JDK 21 or newer:

   ```powershell
   javac -d bin src\model\*.java src\analyzer\*.java src\server\*.java src\test\*.java src\Main.java
   java -cp bin Main --test
   java -cp bin Main --evaluate
   ```

5. Include test cases for parser or rule changes. Do not describe synthetic-corpus metrics as production accuracy.

## Scope

This is a local training and portfolio project. Changes must preserve the local-only server boundary and must not add automatic mail actions, URL fetching, or attachment execution without a separately reviewed design.
