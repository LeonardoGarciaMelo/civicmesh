package org.civicmesh.cacli;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;

/** File-system safeguards for key material. */
final class SecureFiles {

    private static final boolean POSIX =
            Path.of(".").getFileSystem().supportedFileAttributeViews().contains("posix");

    private SecureFiles() {}

    /**
     * Refuses an output directory inside a git working tree: key material must never be one {@code git add} away from
     * the repository (rule 6). {@code .gitignore} is a second line of defense, not the first.
     */
    static void requireOutsideGitWorkingTree(Path directory) {
        for (Path current = directory.toAbsolutePath().normalize(); current != null; current = current.getParent()) {
            if (Files.exists(current.resolve(".git"))) {
                throw new CliException("Refusing to write key material inside the git working tree at " + current
                        + ". Choose a directory outside any repository.");
            }
        }
    }

    /** Creates the directory (owner-only access on POSIX systems) if it does not exist yet. */
    static void createPrivateDirectory(Path directory) throws IOException {
        if (Files.exists(directory)) {
            if (!Files.isDirectory(directory)) {
                throw new CliException(directory + " exists and is not a directory.");
            }
            return;
        }
        Files.createDirectories(directory, attributes("rwx------"));
    }

    /** Fails if any of the files exists: a CA key must never be overwritten by accident. */
    static void requireAbsent(List<Path> files) {
        for (Path file : files) {
            if (Files.exists(file)) {
                throw new CliException(file + " already exists; refusing to overwrite it.");
            }
        }
    }

    /** Writes a file readable only by its owner (on POSIX systems). Fails if the file already exists. */
    static void writePrivate(Path file, byte[] content) throws IOException {
        create(file, "rw-------", content);
    }

    /** Writes a file readable by everyone; for public material such as certificates. */
    static void writePublic(Path file, byte[] content) throws IOException {
        create(file, "rw-r--r--", content);
    }

    /**
     * Replaces an existing private file atomically: the new content goes to a temporary file in the same directory,
     * which is then renamed over the old one. A crash or full disk midway leaves the old file intact — never a
     * half-written keystore, which would mean a lost CA key.
     */
    static void replacePrivate(Path file, byte[] content) throws IOException {
        Path directory = file.toAbsolutePath().getParent();
        Path temporary = Files.createTempFile(directory, ".replace-", ".tmp", attributes("rw-------"));
        try {
            Files.write(temporary, content);
            Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static void create(Path file, String permissions, byte[] content) throws IOException {
        try {
            // Permissions are applied at creation, so the file is never readable by others, not even for an instant.
            Files.createFile(file, attributes(permissions));
        } catch (FileAlreadyExistsException e) {
            throw new CliException(file + " already exists; refusing to overwrite it.");
        }
        Files.write(file, content);
    }

    private static FileAttribute<?>[] attributes(String permissions) {
        return POSIX
                ? new FileAttribute<?>[] {
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(permissions))
                }
                : new FileAttribute<?>[0];
    }
}
