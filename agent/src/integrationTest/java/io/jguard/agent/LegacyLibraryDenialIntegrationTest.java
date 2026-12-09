/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The jGuard Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package io.jguard.agent;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.legacylib.LegacyFontLibrary;
import io.jguard.policy.model.ApplicationPolicy;
import io.jguard.policy.model.CapabilityArgument;
import io.jguard.policy.model.CapabilityGrant;
import io.jguard.policy.model.Entitlement;
import io.jguard.policy.model.ModulePolicy;
import io.jguard.policy.model.SubjectPattern;
import io.jguard.policy.serialization.BinaryPolicyWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Libraries from the Security Manager era must handle a jGuard denial the way they handled a
 * Security Manager denial.
 *
 * <p>PDFBox 3's {@code FileSystemFontProvider} scans system font directories in a static
 * initialiser and catches {@code AccessControlException} to fall back when that is refused. A
 * denial that is only a {@code SecurityException} passed straight through the catch, escaped the
 * initialiser, and PDF parsing died with {@code ExceptionInInitializerError}.
 *
 * <p>This forks a JVM with the real agent and a real compiled policy that refuses the scan, and
 * runs {@link LegacyFontLibrary} -- a library-shaped class that catches {@code
 * AccessControlException} -- once from an ordinary method and once from a static initialiser.
 */
class LegacyLibraryDenialIntegrationTest {

  private static final String AGENT_JAR_PROPERTY = "jguard.agent.jar";

  @TempDir Path tempDir;

  private Path policyFile;
  private Path fontDir;

  @BeforeEach
  void writePolicy() throws IOException {
    fontDir = Files.createDirectories(tempDir.resolve("fonts"));
    Files.writeString(fontDir.resolve("font.ttf"), "not really a font");

    // The library may read its own classpath -- loading a nested class reads its .class file with
    // the library on the stack -- and nothing else, so the font scan is denied.
    List<Entitlement> entitlements = new ArrayList<>();
    for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
      Path path = Path.of(entry).toAbsolutePath().normalize();
      entitlements.add(
          Files.isDirectory(path)
              ? fsRead(path.toString(), "**")
              : fsRead(path.getParent().toString(), path.getFileName().toString()));
    }
    ModulePolicy library = new ModulePolicy("com.example.legacylib", entitlements);
    policyFile = tempDir.resolve("policy.bin");
    Files.write(policyFile, BinaryPolicyWriter.toBytes(ApplicationPolicy.single(library)));
  }

  private static Entitlement fsRead(String root, String glob) {
    return new Entitlement(
        SubjectPattern.module(),
        CapabilityGrant.of(
            "fs.read",
            List.of(
                new CapabilityArgument.StringArg(root), new CapabilityArgument.StringArg(glob))));
  }

  @Test
  @DisplayName("a library catching AccessControlException falls back when jGuard denies it")
  void deniedScan_isCaughtAsAccessControlException() throws Exception {
    String output = runWithAgent("method");

    assertThat(output)
        .as("the scan must actually have been denied, or this test proves nothing")
        .contains("DENIED FS_READ");
    assertThat(output)
        .as("the library's catch (AccessControlException) must see the denial")
        .contains("METHOD-OK fallback");
  }

  @Test
  @DisplayName("a denied scan in a static initialiser does not become ExceptionInInitializerError")
  void deniedScanInStaticInitializer_doesNotKillClassInit() throws Exception {
    String output = runWithAgent("static");

    assertThat(output)
        .doesNotContain("java.lang.ExceptionInInitializerError")
        .doesNotContain("Exception in thread");
    assertThat(output)
        .as(
            "the class must initialise; the denial is either caught as AccessControlException or"
                + " recorded and not thrown inside the initialiser")
        .contains("STATIC-INIT-OK");
  }

  private String runWithAgent(String variant) throws IOException, InterruptedException {
    String agentJar = System.getProperty(AGENT_JAR_PROPERTY);
    assertThat(agentJar)
        .as("the build must pass -D%s pointing at the shaded agent jar", AGENT_JAR_PROPERTY)
        .isNotNull();

    List<String> command = new ArrayList<>();
    command.add(currentJavaBinary());
    command.add("-javaagent:" + agentJar + "=" + policyFile);
    command.add("-Djguard.mode=strict");
    command.add("-cp");
    command.add(System.getProperty("java.class.path"));
    command.add(LegacyFontLibrary.class.getName());
    command.add(fontDir.toString());
    command.add(variant);

    // Output goes to a file, not a pipe: reading a pipe to EOF would block before the timed wait,
    // so a JVM that hung with stdout open would hang the test instead of failing it.
    Path log = tempDir.resolve("target-" + variant + ".log");
    Process process =
        new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
    if (!process.waitFor(2, TimeUnit.MINUTES)) {
      process.destroyForcibly().waitFor(30, TimeUnit.SECONDS);
      throw new IllegalStateException(
          "target JVM did not exit:\n" + Files.readString(log, StandardCharsets.UTF_8));
    }
    String output = Files.readString(log, StandardCharsets.UTF_8);
    assertThat(process.exitValue()).as("target JVM output:%n%s", output).isZero();
    return output;
  }

  private static String currentJavaBinary() {
    return ProcessHandle.current()
        .info()
        .command()
        .orElse(System.getProperty("java.home") + "/bin/java");
  }
}
