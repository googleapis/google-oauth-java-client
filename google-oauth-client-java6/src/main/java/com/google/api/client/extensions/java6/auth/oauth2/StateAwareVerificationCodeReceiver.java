/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */

package com.google.api.client.extensions.java6.auth.oauth2;

import java.io.IOException;

/**
 * Extension of {@link VerificationCodeReceiver} that validates the OAuth 2.0 {@code state}
 * parameter returned in the authorization callback against an expected value.
 *
 * <p>When a receiver implements this interface, {@link AuthorizationCodeInstalledApp#authorize}
 * automatically generates a random {@code state} parameter on the authorization request URL and
 * passes it to {@link #waitForCode(String)} before exchanging the authorization code for tokens.
 *
 * <p>Custom delegating wrappers around a {@link StateAwareVerificationCodeReceiver} should also
 * implement this interface and forward {@link #waitForCode(String)} so {@code state} validation is
 * preserved.
 *
 * <p>Implementation should be thread-safe.
 */
public interface StateAwareVerificationCodeReceiver extends VerificationCodeReceiver {

  /**
   * Waits for an authorization callback and validates that the returned {@code state} parameter
   * matches {@code expectedState} before returning the verification code.
   *
   * @param expectedState non-null, non-empty expected OAuth 2.0 {@code state} parameter value
   * @return verification code received from the authorization server
   * @throws IOException if {@code expectedState} is null or empty, the receiver is stopped before a
   *     callback arrives, the callback {@code state} parameter is missing or does not match {@code
   *     expectedState}, the authorization server returned an error, or no authorization code was
   *     present
   */
  String waitForCode(String expectedState) throws IOException;
}
