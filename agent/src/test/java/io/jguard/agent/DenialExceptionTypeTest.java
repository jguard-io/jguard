/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The jGuard Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */
package io.jguard.agent;

import static org.assertj.core.api.Assertions.assertThat;

import io.jguard.bootstrap.AgentConfig;
import io.jguard.bootstrap.CallerContext;
import io.jguard.bootstrap.EnforcementMode;
import io.jguard.bootstrap.EntitlementDeniedException;
import io.jguard.bootstrap.Operation;
import io.jguard.bootstrap.SuppressedDenial;
import io.jguard.policy.model.CapabilityArgument;
import io.jguard.policy.model.CapabilityGrant;
import io.jguard.policy.model.Entitlement;
import io.jguard.policy.model.PolicyDescriptor;
import io.jguard.policy.model.SubjectPattern;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A denial must be catchable the way a Security Manager denial was.
 *
 * <p>Libraries from the Security Manager era guard optional work with {@code catch
 * (AccessControlException e)}. A denial that is only a {@code SecurityException} escapes that
 * catch, so every denial jGuard produces must be an {@code AccessControlException} -- and must
 * still be a {@code SecurityException}, with the message it has always had.
 */
@SuppressWarnings("removal")
class DenialExceptionTypeTest {

  @TempDir Path tempDir;

  @Test
  @DisplayName("a 'not entitled' denial is an AccessControlException with the unchanged message")
  void notEntitledDenial_isAccessControlException() {
    PolicyEnforcer enforcer =
        enforcer(
            PolicyDescriptor.create(
                "com.example.app",
                List.of(
                    new Entitlement(
                        SubjectPattern.module(),
                        CapabilityGrant.of(
                            "fs.read",
                            List.of(
                                new CapabilityArgument.StringArg(tempDir.resolve("a").toString()),
                                new CapabilityArgument.StringArg("*")))))));
    Path denied = tempDir.resolve("b/file.txt");

    SecurityException denial =
        enforcer.check(
            new CallerContext("com.example.app", "com.example.app"), Operation.FS_READ, denied, 0);

    assertThat(denial)
        .isInstanceOf(EntitlementDeniedException.class)
        .isInstanceOf(java.security.AccessControlException.class)
        .isInstanceOf(SecurityException.class);
    assertThat(denial.getMessage())
        .isEqualTo(
            "jGuard: access denied - package 'com.example.app' is not entitled to 'fs.read' ("
                + denied.toAbsolutePath().normalize()
                + ")");
  }

  @Test
  @DisplayName("a 'no policy' denial is an AccessControlException with the unchanged message")
  void noPolicyDenial_isAccessControlException() {
    PolicyEnforcer enforcer =
        enforcer(
            PolicyDescriptor.create(
                "com.example.app",
                List.of(
                    new Entitlement(
                        SubjectPattern.module(), CapabilityGrant.of("threads.create")))));

    SecurityException denial =
        enforcer.check(
            new CallerContext("org.other.pkg", "org.other"),
            Operation.FS_READ,
            tempDir.resolve("x"),
            0);

    assertThat(denial)
        .isInstanceOf(java.security.AccessControlException.class)
        .isInstanceOf(SecurityException.class);
    assertThat(denial.getMessage())
        .startsWith(
            "jGuard: access denied - no policy for module 'org.other' (package='org.other.pkg',"
                + " operation=")
        .contains("Known modules: ");
  }

  @Test
  @DisplayName("the stackless storm-suppressed denial is also an AccessControlException")
  void suppressedDenial_isAccessControlException() {
    assertThat(SuppressedDenial.INSTANCE)
        .isInstanceOf(EntitlementDeniedException.class)
        .isInstanceOf(java.security.AccessControlException.class)
        .isInstanceOf(SecurityException.class);
    assertThat(SuppressedDenial.INSTANCE.getMessage()).startsWith("jGuard: access denied.");
  }

  private PolicyEnforcer enforcer(PolicyDescriptor policy) {
    AgentConfig config =
        new AgentConfig.Builder()
            .policyPath(tempDir.resolve("policy.bin"))
            .mode(EnforcementMode.STRICT)
            .build();
    return new PolicyEnforcer(policy, config);
  }
}
