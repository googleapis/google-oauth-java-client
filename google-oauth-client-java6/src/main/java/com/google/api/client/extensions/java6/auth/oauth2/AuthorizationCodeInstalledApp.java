/*
 * Copyright (c) 2012 Google Inc.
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

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.auth.oauth2.AuthorizationCodeRequestUrl;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.auth.oauth2.TokenResponse;
import com.google.api.client.util.Base64;
import com.google.api.client.util.Preconditions;
import java.awt.Desktop;
import java.awt.Desktop.Action;
import java.io.IOException;
import java.net.URI;
import java.security.SecureRandom;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * OAuth 2.0 authorization code flow for an installed Java application that persists end-user
 * credentials.
 *
 * <p>Implementation is thread-safe.
 *
 * @since 1.11
 * @author Yaniv Inbar
 * @author Philipp Hanslovsky
 */
public class AuthorizationCodeInstalledApp {

  /** Helper interface to allow caller to browse. */
  public static interface Browser {
    /**
     * @param url url to browse
     * @throws IOException
     */
    public void browse(String url) throws IOException;
  }

  /**
   * Default browser that just delegates to {@link AuthorizationCodeInstalledApp#browse(String)}.
   */
  public static class DefaultBrowser implements Browser {

    @Override
    public void browse(String url) throws IOException {
      AuthorizationCodeInstalledApp.browse(url);
    }
  }

  /** Authorization code flow. */
  private final AuthorizationCodeFlow flow;

  /** Verification code receiver. */
  private final VerificationCodeReceiver receiver;

  private static final Logger LOGGER =
      Logger.getLogger(AuthorizationCodeInstalledApp.class.getName());

  /**
   * Default OS-seeded CSPRNG for OAuth 2.0 {@code state} generation. Uses the no-arg constructor
   * (never manually seeded) rather than {@code SecureRandom.getInstanceStrong()} to avoid blocking
   * on {@code /dev/random} in headless or low-entropy environments.
   */
  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

  /**
   * 32 random bytes (256 bits of entropy) encode to 43 unpadded Base64URL characters, providing a
   * 128-bit collision and post-quantum margin (matching RFC 7636 PKCE verifiers) while staying
   * compact in authorization URLs and CLI output.
   */
  private static final int STATE_BYTE_LENGTH = 32;

  private final Browser browser;

  /**
   * @param flow authorization code flow
   * @param receiver verification code receiver
   */
  public AuthorizationCodeInstalledApp(
      AuthorizationCodeFlow flow, VerificationCodeReceiver receiver) {
    this(flow, receiver, new DefaultBrowser());
  }

  /**
   * @param flow authorization code flow
   * @param receiver verification code receiver
   */
  public AuthorizationCodeInstalledApp(
      AuthorizationCodeFlow flow, VerificationCodeReceiver receiver, Browser browser) {
    this.flow = Preconditions.checkNotNull(flow);
    this.receiver = Preconditions.checkNotNull(receiver);
    this.browser = browser;
  }

  /**
   * Authorizes the installed application to access user's protected data.
   *
   * <p>When the configured receiver implements {@link StateAwareVerificationCodeReceiver}, this
   * method generates a fresh 256-bit random {@code state} parameter on the authorization request
   * URL before invoking {@link #onAuthorization(AuthorizationCodeRequestUrl)} and validates the
   * returned {@code state} via {@link StateAwareVerificationCodeReceiver#waitForCode(String)}
   * before exchanging the authorization code for tokens.
   *
   * @param userId user ID or {@code null} if not using a persisted credential store
   * @return credential
   * @throws IOException if authorization fails, the callback {@code state} parameter is invalid, or
   *     token exchange fails
   */
  public Credential authorize(String userId) throws IOException {
    try {
      Credential credential = flow.loadCredential(userId);
      if (credential != null
          && (credential.getRefreshToken() != null
              || credential.getExpiresInSeconds() == null
              || credential.getExpiresInSeconds() > 60)) {
        return credential;
      }
      // open in browser
      String redirectUri = receiver.getRedirectUri();
      AuthorizationCodeRequestUrl authorizationUrl =
          flow.newAuthorizationUrl().setRedirectUri(redirectUri);
      boolean stateAware = receiver instanceof StateAwareVerificationCodeReceiver;
      if (stateAware) {
        // Populate a fresh random state token before calling onAuthorization so subclasses can
        // inspect or customize the URL while still validating the final state on callback.
        authorizationUrl.setState(generateState());
      } else if (!(receiver instanceof AbstractPromptReceiver)) {
        // Prompt receivers read codes pasted manually from the terminal rather than accepting a
        // browser HTTP redirect, so only warn for non-prompt receivers (such as custom HTTP
        // receivers or delegating wrappers) where omitting state leaves the callback exposed.
        LOGGER.log(
            Level.WARNING,
            "VerificationCodeReceiver {0} does not implement StateAwareVerificationCodeReceiver;"
                + " OAuth 2.0 state parameter validation is skipped.",
            receiver.getClass().getName());
      }
      onAuthorization(authorizationUrl);
      // receive authorization code and exchange it for an access token
      String code;
      if (stateAware) {
        // Re-read state after onAuthorization so custom subclass overrides are validated, and fail
        // closed here rather than relying solely on the receiver if a subclass cleared state.
        String expectedState = authorizationUrl.getState();
        if (expectedState == null || expectedState.isEmpty()) {
          throw new IOException("Invalid OAuth 2.0 state parameter");
        }
        code = ((StateAwareVerificationCodeReceiver) receiver).waitForCode(expectedState);
      } else {
        code = receiver.waitForCode();
      }
      TokenResponse response = flow.newTokenRequest(code).setRedirectUri(redirectUri).execute();
      // store credential and return it
      return flow.createAndStoreCredential(response, userId);
    } finally {
      receiver.stop();
    }
  }

  /**
   * Handles user authorization by redirecting to the OAuth 2.0 authorization server.
   *
   * <p>Default implementation is to call {@code browse(authorizationUrl.build())}. Subclasses may
   * override to inspect or add optional query parameters before opening the browser.
   *
   * <p>When the receiver implements {@link StateAwareVerificationCodeReceiver}, {@code
   * authorizationUrl} already contains a freshly generated random {@code state} parameter.
   * Subclasses overriding this method should preserve that value and must not clear it or replace
   * it with a static or predictable string. If a subclass sets a custom {@code state} value, it
   * must include sufficient cryptographic randomness, and the final value on {@code
   * authorizationUrl} will be passed to {@link
   * StateAwareVerificationCodeReceiver#waitForCode(String)}.
   *
   * @param authorizationUrl authorization URL
   * @throws IOException I/O exception
   */
  protected void onAuthorization(AuthorizationCodeRequestUrl authorizationUrl) throws IOException {
    String url = authorizationUrl.build();
    Preconditions.checkNotNull(url);
    browser.browse(url);
  }

  /**
   * Generates a 256-bit URL-safe Base64 random value for the OAuth 2.0 {@code state} parameter.
   *
   * <p>Uses {@link Base64#encodeBase64URLSafeString(byte[])} for Java 7 compatibility without
   * adding a compile-time Guava dependency, and because unpadded Base64URL emits only {@code
   * [A-Za-z0-9_-]} characters that require no URL percent-encoding.
   */
  private static String generateState() {
    byte[] bytes = new byte[STATE_BYTE_LENGTH];
    SECURE_RANDOM.nextBytes(bytes);
    return Base64.encodeBase64URLSafeString(bytes);
  }

  /**
   * Open a browser at the given URL using {@link Desktop} if available, or alternatively output the
   * URL to {@link System#out} for command-line applications.
   *
   * @param url URL to browse
   */
  public static void browse(String url) {
    Preconditions.checkNotNull(url);
    // Ask user to open in their browser using copy-paste
    System.out.println("Please open the following address in your browser:");
    System.out.println("  " + url);
    // Attempt to open it in the browser
    try {
      if (Desktop.isDesktopSupported()) {
        Desktop desktop = Desktop.getDesktop();
        if (desktop.isSupported(Action.BROWSE)) {
          System.out.println("Attempting to open that address in the default browser now...");
          desktop.browse(URI.create(url));
        }
      }
    } catch (IOException e) {
      LOGGER.log(Level.WARNING, "Unable to open browser", e);
    } catch (InternalError e) {
      // A bug in a JRE can cause Desktop.isDesktopSupported() to throw an
      // InternalError rather than returning false. The error reads,
      // "Can't connect to X11 window server using ':0.0' as the value of the
      // DISPLAY variable." The exact error message may vary slightly.
      LOGGER.log(Level.WARNING, "Unable to open browser", e);
    }
  }

  /** Returns the authorization code flow. */
  public final AuthorizationCodeFlow getFlow() {
    return flow;
  }

  /** Returns the verification code receiver. */
  public final VerificationCodeReceiver getReceiver() {
    return receiver;
  }
}
