package org.civicmesh.cacli;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import picocli.CommandLine;

/**
 * Runs the real {@code ca-cli} command line in-process, with a fixed clock, a fake environment and no terminal, and
 * captures what it prints.
 */
final class CliRunner {

    private final StringWriter out = new StringWriter();
    private final StringWriter err = new StringWriter();

    int run(Map<String, String> environment, Instant now, String... args) {
        out.getBuffer().setLength(0);
        err.getBuffer().setLength(0);
        var context = new CliContext(
                new Passphrases(environment, () -> null), Clock.fixed(now, ZoneOffset.UTC), new SecureRandom());
        CommandLine commandLine = CaCli.commandLine(context);
        commandLine.setOut(new PrintWriter(out, true));
        commandLine.setErr(new PrintWriter(err, true));
        return commandLine.execute(args);
    }

    String out() {
        return out.toString();
    }

    String err() {
        return err.toString();
    }
}
