/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The jGuard Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package io.jguard.bootstrap;

import java.security.AccessControlException;

/**
 * The exception jGuard throws when it blocks an operation.
 *
 * <p>It extends {@link AccessControlException}, which extends {@link SecurityException}, so code
 * written for the Java Security Manager handles a jGuard denial the way it handled a Security
 * Manager denial. Many libraries guard optional work -- scanning system font directories, reading a
 * cache under {@code user.home} -- with {@code catch (AccessControlException e)} and fall back when
 * it is denied. A plain {@code SecurityException} passes straight through that catch, and when the
 * guarded code runs in a static initialiser the host sees an {@code ExceptionInInitializerError}
 * instead of a fallback. PDFBox 3's {@code FileSystemFontProvider} is one such library.
 * Elasticsearch's entitlements made the same choice for the same reason.
 *
 * <p>Callers that catch {@code SecurityException} are unaffected: this is still one.
 *
 * <p>{@code AccessControlException} is deprecated for removal since JDK 17 but remains present in
 * every JDK jGuard supports. A later release will stop depending on it, most likely by letting
 * denied file probes fail softly the way the libraries above expect, rather than by throwing.
 */
@SuppressWarnings("removal")
public class EntitlementDeniedException extends AccessControlException {

  private static final long serialVersionUID = 1L;

  /**
   * Creates a denial with the given message.
   *
   * @param message the denial message, unchanged from what jGuard has always reported
   */
  public EntitlementDeniedException(String message) {
    super(message);
  }
}
