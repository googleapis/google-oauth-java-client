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

package com.google.api.client.extensions.servlet.auth.oauth2.jakarta;

import com.google.api.client.util.Base64;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Binds the OAuth 2.0 {@code state} parameter to the user's browser between {@link
 * AbstractAuthorizationCodeServlet} and {@link AbstractAuthorizationCodeCallbackServlet}.
 *
 * <p>Stores the SHA-256 hash of the most recent {@code state} in an {@code HttpOnly}, {@code
 * SameSite=Lax} cookie instead of {@code HttpSession}, so multi-instance and serverless deployments
 * work without sticky sessions. Hashing turns any caller-supplied state into a fixed cookie-safe
 * value. Only one login can be pending per browser: starting a new login replaces the previous
 * state, so an older login tab fails with HTTP 403 and the user can retry.
 */
final class OAuth2StateCookie {

  private static final Logger LOGGER = Logger.getLogger(OAuth2StateCookie.class.getName());

  /** Cookie name used on plain HTTP requests (for example, local development on localhost). */
  static final String PLAIN_COOKIE_NAME = "oauth2_state";

  /**
   * Cookie name used on HTTPS requests. Browsers only accept a {@code __Host-} cookie that is
   * {@code Secure}, has {@code Path=/}, and has no {@code Domain}, so sibling subdomains and plain
   * HTTP origins cannot set or shadow it.
   */
  static final String HOST_COOKIE_NAME = "__Host-oauth2_state";

  /** 256 bits of random entropy, encoded as a 43-character URL-safe Base64 string. */
  private static final int STATE_BYTE_LENGTH = 32;

  /**
   * Minimum recommended length for caller-supplied custom {@code state} values (strings shorter
   * than 16 characters cannot hold 128 bits of cryptographic entropy).
   */
  static final int MIN_CUSTOM_STATE_LENGTH = 16;

  /** Cookie lifetime in seconds (15 minutes to accommodate multi-factor login flows). */
  private static final int COOKIE_MAX_AGE_SECONDS = 900;

  private static final String EPOCH_EXPIRES = "Thu, 01 Jan 1970 00:00:00 GMT";

  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

  /** Whether the missing-cookie warning was already logged at WARNING level. */
  private static volatile boolean missingCookieWarned;

  private OAuth2StateCookie() {}

  /** Generates a 256-bit URL-safe Base64 random value for the OAuth 2.0 {@code state} parameter. */
  static String generateState() {
    byte[] bytes = new byte[STATE_BYTE_LENGTH];
    SECURE_RANDOM.nextBytes(bytes);
    return Base64.encodeBase64URLSafeString(bytes);
  }

  /** Returns the state cookie name appropriate for the request transport scheme. */
  static String cookieName(HttpServletRequest req) {
    return req.isSecure() ? HOST_COOKIE_NAME : PLAIN_COOKIE_NAME;
  }

  /**
   * Writes the hash of {@code state} to the browser's state cookie, replacing any earlier pending
   * state.
   */
  static void save(HttpServletRequest req, HttpServletResponse resp, String state) {
    if (state == null || state.isEmpty()) {
      return;
    }
    writeCookie(req, resp, hashState(state), COOKIE_MAX_AGE_SECONDS);
  }

  /**
   * Returns whether the callback carries exactly one {@code state} query parameter whose hash
   * matches the browser's single state cookie, and clears the cookie on a match.
   *
   * <p>Leaves the cookie untouched on a mismatch, so a forged callback cannot cancel the user's
   * pending login.
   */
  static boolean consume(HttpServletRequest req, HttpServletResponse resp, String state) {
    if (state == null || state.isEmpty()) {
      return false;
    }
    // AuthorizationCodeResponseUrl keeps the last "state" value while getParameter() returns the
    // first. Rejecting duplicates ensures validation and subclasses never see different values.
    String[] stateParams = req.getParameterValues("state");
    if (stateParams != null && stateParams.length > 1) {
      return false;
    }

    String name = cookieName(req);
    List<String> cookieValues = findCookieValues(req, name);
    if (cookieValues.isEmpty()) {
      logMissingCookie(name);
      return false;
    }
    // Two cookies with the same name means one was planted (for example, with a different Path),
    // so reject rather than guess which one the browser meant.
    if (cookieValues.size() > 1) {
      return false;
    }
    String storedHash = cookieValues.get(0);
    if (storedHash == null) {
      return false;
    }

    boolean matches =
        MessageDigest.isEqual(
            hashState(state).getBytes(StandardCharsets.UTF_8),
            storedHash.getBytes(StandardCharsets.UTF_8));
    if (matches) {
      writeCookie(req, resp, "", 0);
    }
    return matches;
  }

  /**
   * Computes a URL-safe Base64 SHA-256 hash of {@code state}. Creates a fresh {@link MessageDigest}
   * per call because {@link MessageDigest} is not thread-safe.
   */
  static String hashState(String state) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      byte[] hashed = digest.digest(state.getBytes(StandardCharsets.UTF_8));
      return Base64.encodeBase64URLSafeString(hashed);
    } catch (NoSuchAlgorithmException e) {
      throw new AssertionError("SHA-256 must be supported", e);
    }
  }

  private static List<String> findCookieValues(HttpServletRequest req, String name) {
    List<String> values = new ArrayList<String>();
    Cookie[] cookies = req.getCookies();
    if (cookies != null) {
      for (Cookie cookie : cookies) {
        if (cookie != null && name.equals(cookie.getName())) {
          values.add(cookie.getValue());
        }
      }
    }
    return values;
  }

  /**
   * Logs at WARNING the first time a callback arrives without a state cookie, then at FINE, because
   * bots and scanners hitting the callback URL would otherwise flood the logs.
   */
  private static void logMissingCookie(String name) {
    Level level = missingCookieWarned ? Level.FINE : Level.WARNING;
    missingCookieWarned = true;
    if (LOGGER.isLoggable(level)) {
      LOGGER.log(
          level,
          "Rejected OAuth 2.0 callback because no state cookie ("
              + name
              + ") was present. If your application initiates authorization outside"
              + " AbstractAuthorizationCodeServlet, override isValidState() to validate your state"
              + " parameter. Behind a TLS-terminating proxy, ensure HttpServletRequest.isSecure()"
              + " matches the external scheme.");
    }
  }

  /**
   * Writes the {@code Set-Cookie} header directly rather than calling {@link
   * HttpServletResponse#addCookie(Cookie)} so {@code SameSite=Lax} is set consistently across
   * Servlet 5.0 and older Jakarta containers.
   *
   * <p>Uses {@code Path=/} with no {@code Domain} attribute so auth and callback servlets at
   * different paths share the cookie and browsers accept the {@code __Host-} prefix on HTTPS,
   * {@code SameSite=Lax} so top-level IdP redirects include the cookie while cross-site subrequests
   * and iframes omit it, and both {@code Max-Age=0} and {@code Expires} when clearing for broad
   * browser compatibility. {@code value} is always empty or a hash computed by this class, so no
   * browser-supplied bytes reach the header.
   */
  private static void writeCookie(
      HttpServletRequest req, HttpServletResponse resp, String value, int maxAgeSeconds) {
    StringBuilder header = new StringBuilder();
    header.append(cookieName(req)).append('=').append(value);
    header.append("; Path=/");
    header.append("; Max-Age=").append(maxAgeSeconds);
    if (maxAgeSeconds == 0) {
      header.append("; Expires=").append(EPOCH_EXPIRES);
    }
    header.append("; HttpOnly; SameSite=Lax");
    if (req.isSecure()) {
      header.append("; Secure");
    }
    resp.addHeader("Set-Cookie", header.toString());
  }
}
