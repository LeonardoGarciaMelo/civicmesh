package org.civicmesh.cacli;

import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * Offline certificate authority tool.
 *
 * <p>Runs during key ceremonies. It is the only program that ever touches the root CA private key (ADR-0007), and it
 * prepares the issuing CA key on the trust-ca host without that key ever leaving it.
 */
@Command(
        name = "ca-cli",
        mixinStandardHelpOptions = true,
        version = "ca-cli 0.1.0",
        description = "CivicMesh certificate authority tool for key ceremonies.",
        subcommands = {
            InitRootCommand.class,
            IssuingRequestCommand.class,
            IssuingSignCommand.class,
            IssuingInstallCommand.class,
            CommandLine.HelpCommand.class
        })
public class CaCli {

    /** PBKDF2-HMAC-SHA256 iterations protecting keystores (OWASP Password Storage Cheat Sheet). */
    static final int PBKDF2_ITERATIONS = 600_000;

    public static void main(String[] args) {
        System.exit(commandLine(CliContext.system()).execute(args));
    }

    /**
     * Builds the command line. Every command receives {@code context}; expected failures ({@link CliException}) print a
     * one-line message, without a stack trace, and exit with status 1.
     */
    static CommandLine commandLine(CliContext context) {
        hardenPkcs12Defaults();
        CommandLine commandLine = new CommandLine(new CaCli(), new ContextFactory(context));
        commandLine.setExecutionExceptionHandler((exception, failed, parseResult) -> {
            if (exception instanceof CliException) {
                failed.getErr().println("error: " + exception.getMessage());
                return 1;
            }
            throw exception;
        });
        return commandLine;
    }

    /**
     * Process-wide JDK settings for the PKCS #12 files this tool writes. They are JVM-global, which is why they are
     * set here, by the program that owns the process, and not in a library.
     *
     * <ul>
     *   <li>The file-level MAC is derived from the same passphrase, so an attacker could test passphrases against it:
     *       it gets the same iteration count as the key.
     *   <li>Certificates are public, so encrypting them protects nothing — and doing so with the default 10,000
     *       iterations would give attackers a cheaper way to test passphrases.
     * </ul>
     */
    static void hardenPkcs12Defaults() {
        System.setProperty("keystore.pkcs12.macIterationCount", String.valueOf(PBKDF2_ITERATIONS));
        System.setProperty("keystore.pkcs12.certProtectionAlgorithm", "NONE");
    }

    /** Creates commands through their {@code (CliContext)} constructor; anything else the default way. */
    private record ContextFactory(CliContext context) implements CommandLine.IFactory {
        @Override
        public <K> K create(Class<K> type) throws Exception {
            try {
                var constructor = type.getDeclaredConstructor(CliContext.class);
                return constructor.newInstance(context);
            } catch (NoSuchMethodException notACommandOfOurs) {
                return CommandLine.defaultFactory().create(type);
            }
        }
    }
}
