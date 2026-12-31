package org.civicmesh.cacli;

import org.civicmesh.pki.TokenException;
import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * Offline certificate authority tool.
 *
 * <p>Runs during key ceremonies. CA private keys are generated and used inside HSM tokens (ADR-0013); this tool asks the
 * token to sign but never sees a key. It is the only program that ever uses the root CA token.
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
            IssueOperatorCommand.class,
            RootCrlCommand.class,
            CommandLine.HelpCommand.class
        })
public class CaCli {

    public static void main(String[] args) {
        System.exit(commandLine(CliContext.system()).execute(args));
    }

    /**
     * Builds the command line. Every command receives {@code context}. Expected failures ({@link CliException},
     * {@link TokenException}) print a one-line message, without a stack trace, and exit with status 1.
     */
    static CommandLine commandLine(CliContext context) {
        CommandLine commandLine = new CommandLine(new CaCli(), new ContextFactory(context));
        commandLine.setExecutionExceptionHandler((exception, failed, parseResult) -> {
            if (exception instanceof CliException || exception instanceof TokenException) {
                failed.getErr().println("error: " + exception.getMessage());
                return 1;
            }
            throw exception;
        });
        return commandLine;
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
