/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The jGuard Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package com.example.legacylib;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AccessControlException;
import java.util.stream.Stream;

/**
 * A stand-in for a library written for the Security Manager era.
 *
 * <p>It mirrors what PDFBox 3's {@code FileSystemFontProvider} does: scan a directory for optional
 * resources and, if the scan is refused, catch {@link AccessControlException} and fall back. The
 * scan runs in a static initialiser, so a denial that escapes the catch becomes an {@link
 * ExceptionInInitializerError}.
 *
 * <p>It lives outside {@code io.jguard.*} on purpose: the agent attributes a call to the first
 * frame that is not its own, so a fixture under {@code io.jguard.agent} would never be denied at
 * all. Launched as a separate process; see {@code LegacyLibraryDenialIntegrationTest}.
 */
@SuppressWarnings("removal")
public final class LegacyFontLibrary {

  private LegacyFontLibrary() {}

  /** Set before {@link StaticFontRegistry} is first touched; the initialiser reads it. */
  static Path fontDir;

  /** Scans the font directory once, in its static initialiser -- the PDFBox shape. */
  static final class StaticFontRegistry {
    static final String FONTS = scan(fontDir);

    private StaticFontRegistry() {}
  }

  /**
   * Lists the directory, or falls back if access is denied the Security Manager way.
   *
   * @param dir the directory to scan
   * @return a description of what was found, or {@code "fallback"} if access was denied
   */
  static String scan(Path dir) {
    try (Stream<Path> entries = Files.list(dir)) {
      return "listed:" + entries.count();
    } catch (AccessControlException e) {
      return "fallback";
    } catch (IOException e) {
      return "io-error:" + e;
    }
  }

  /**
   * Entry point for the forked JVM.
   *
   * @param args the directory to scan, then {@code static} or {@code method}
   */
  public static void main(String[] args) {
    fontDir = Path.of(args[0]);
    if ("static".equals(args[1])) {
      System.out.println("STATIC-INIT-OK " + StaticFontRegistry.FONTS);
    } else {
      System.out.println("METHOD-OK " + scan(fontDir));
    }
  }
}
