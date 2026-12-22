package org.civicmesh.cacli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * The files a ceremony produces. All are public (certificates and requests): private keys never leave their token, so
 * no command writes one. Certificates still stay out of the repository (rule 6).
 */
final class OutputFiles {

    private OutputFiles() {}

    /** Checks, before anything irreversible happens, that {@code file} may be written; creates its directory. */
    static void prepare(Path file) throws IOException {
        Path directory = file.toAbsolutePath().normalize().getParent();
        for (Path current = directory; current != null; current = current.getParent()) {
            if (Files.exists(current.resolve(".git"))) {
                throw new CliException("Refusing to write CA material inside the git working tree at " + current
                        + ". Choose a location outside any repository.");
            }
        }
        if (Files.exists(file)) {
            throw alreadyExists(file);
        }
        Files.createDirectories(directory);
    }

    static void write(Path file, String pem) throws IOException {
        try {
            Files.writeString(file, pem, StandardCharsets.US_ASCII, StandardOpenOption.CREATE_NEW);
        } catch (FileAlreadyExistsException e) {
            throw alreadyExists(file);
        }
    }

    private static CliException alreadyExists(Path file) {
        return new CliException(file + " already exists; refusing to overwrite it.");
    }
}
