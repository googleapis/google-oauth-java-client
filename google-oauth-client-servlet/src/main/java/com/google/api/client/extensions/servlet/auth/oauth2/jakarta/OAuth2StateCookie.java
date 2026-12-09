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
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;

/**
 * Stateless browser-cookie helper for binding OAuth 2.0 {@code state} parameters between {@link
 * AbstractAuthorizationCodeServlet} and {@link AbstractAuthorizationCodeCallbackServlet}.
 *
 * <p>Uses a stateless cookie rather than {@code HttpSession} so multi-instance and serverless
 * deployments work without sticky sessions. Stores a bounded FIFO ring of up to {@value
 * #MAX_PENDING_STATES} SHA-256 hashes (dot-delimited URL-safe Base64) in an {@code HttpOnly},
 * {@code SameSite=Lax} cookie so concurrent login tabs can complete independently while arbitrary
 * caller-supplied states are normalized into fixed cookie-safe digests and each matched hash is
 * removed upon verification.
 */
final class OAuth2StateCookie {

  private static final Logger LOGGER = Logger.getLogger(OAuth2StateCookie.class.getName());

  /** Cookie name used on plain HTTP requests (for example, local development on localhost). */
  static final String PLAIN_COOKIE_NAME = "oauth2_state";

  /**
   * Cookie name used on HTTPS requests. The {@code __Host-} prefix is enforced by browsers to
   * require {@code Secure}, {@code Path=/}, and no {@code Domain} attribute, preventing sibling
   * subdomains or plain HTTP origins from setting or shadowing the cookie.
   */
  static final String HOST_COOKIE_NAME = "__Host-oauth2_state";

  /** 256 bits of random entropy, encoded as a 43-character URL-safe Base64 string. */
  private static final int STATE_BYTE_LENGTH = 32;

  /** Expected length of an unpadded URL-safe Base64 SHA-256 digest (32 bytes -> 43 characters). */
  private static final int HASH_LENGTH = 43;

  /**
   * Minimum recommended length for caller-supplied custom {@code state} values (strings shorter
   * than 16 characters cannot hold 128 bits of cryptographic entropy).
   */
  static final int MIN_CUSTOM_STATE_LENGTH = 16;

  /** Maximum number of concurrent in-flight state hashes retained in the cookie value. */
  static final int MAX_PENDING_STATES = 5;

  /** Cookie lifetime in seconds (15 minutes to accommodate multi-factor login flows). */
  private static final int COOKIE_MAX_AGE_SECONDS = 900;

  private static final String ENTRY_SEPARATOR = ".";

  private static final String EPOCH_EXPIRES = "Thu, 01 Jan 1970 00:00:00 GMT";

  private static final SecureRandom SECURE_RANDOM = new SecureRandom();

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
   * Appends the SHA-256 hash of {@code state} to the browser's state cookie ring (keeping at most
   * {@value #MAX_PENDING_STATES} recent entries) and writes the {@code Set-Cookie} response header.
   */
  static void setCookie(HttpServletRequest req, HttpServletResponse resp, String state) {
    if (state == null || state.isEmpty()) {
      return;
    }
    String newHash = hashState(state);
    String name = cookieName(req);

    // Only carry forward existing hashes when exactly one state cookie is present so duplicated or
    // shadowed cookies are never merged into the ring. Filtering and deduplicating entries ensures
    // malformed values cannot reach Set-Cookie and repeated hashes cannot evict other login tabs.
    List<String> hashes = new ArrayList<String>();
    CookieLookup lookup = findCookie(req, name);
    if (lookup.matchCount == 1 && lookup.value != null && !lookup.value.isEmpty()) {
      for (String entry : lookup.value.split("\\.")) {
        if (isValidHashEntry(entry) && !entry.equals(newHash) && !hashes.contains(entry)) {
          hashes.add(entry);
        }
      }
    }
    hashes.add(newHash);
    while (hashes.size() > MAX_PENDING_STATES) {
      hashes.remove(0);
    }

    writeCookie(req, resp, name, joinEntries(hashes), COOKIE_MAX_AGE_SECONDS, false);
  }

  /**
   * Verifies that the callback carries a single {@code state} query parameter matching one of the
   * hashes in the browser's single state cookie, removing the matched hash upon success.
   *
   * <p>Returns {@code false} without modifying the browser's cookie when no state cookie was sent
   * or when the hash does not match, so unrelated requests cannot wipe valid in-flight login tabs.
   */
  static boolean verifyAndClear(HttpServletRequest req, HttpServletResponse resp, String state) {
    if (state == null || state.isEmpty()) {
      return false;
    }
    if (hasDuplicateStateParam(req)) {
      return false;
    }

    String name = cookieName(req);
    CookieLookup lookup = findCookie(req, name);
    if (lookup.matchCount == 0) {
      LOGGER.warning(
          "Rejected OAuth 2.0 callback because no state cookie ("
              + name
              + ") was present. If your application initiates authorization outside"
              + " AbstractAuthorizationCodeServlet, override isValidState() to validate your state"
              + " parameter. Behind a TLS-terminating proxy, ensure HttpServletRequest.isSecure()"
              + " matches the external scheme.");
      return false;
    }
    if (lookup.matchCount > 1 || lookup.value == null || lookup.value.isEmpty()) {
      // Reject duplicate cookies with the same name so a shadowed cookie cannot satisfy validation.
      return false;
    }

    byte[] expectedHashBytes = hashState(state).getBytes(StandardCharsets.UTF_8);
    String[] entries = lookup.value.split("\\.", -1);
    List<String> remaining = new ArrayList<String>();
    boolean matched = false;
    // Scan every entry in constant time without short-circuiting so timing does not leak ring
    // position. Drop all matching copies (preventing duplicate entries from surviving single-use
    // consumption) and retain only validated, deduplicated hashes so untrusted or RFC 2109 quoted
    // cookie bytes can never be reflected into the raw Set-Cookie header.
    for (String entry : entries) {
      if (entry.isEmpty()) {
        continue;
      }
      boolean entryMatches =
          MessageDigest.isEqual(expectedHashBytes, entry.getBytes(StandardCharsets.UTF_8));
      if (entryMatches) {
        matched = true;
      } else if (isValidHashEntry(entry) && !remaining.contains(entry)) {
        remaining.add(entry);
      }
    }

    if (!matched) {
      return false;
    }

    // Cap rewritten entries to MAX_PENDING_STATES so oversized incoming cookies cannot amplify
    // Set-Cookie header size.
    while (remaining.size() > MAX_PENDING_STATES) {
      remaining.remove(0);
    }

    if (remaining.isEmpty()) {
      writeCookie(req, resp, name, "", 0, true);
    } else {
      writeCookie(req, resp, name, joinEntries(remaining), COOKIE_MAX_AGE_SECONDS, false);
    }
    return true;
  }

  /**
   * Returns whether the request contains more than one {@code state} query parameter.
   *
   * <p>{@code AuthorizationCodeResponseUrl} uses last-value-wins parsing while {@link
   * HttpServletRequest#getParameter(String)} uses first-value-wins. Rejecting duplicate {@code
   * state} parameters prevents validation and downstream handlers from observing different values.
   */
  static boolean hasDuplicateStateParam(HttpServletRequest req) {
    String[] values = req.getParameterValues("state");
    if (values != null && values.length > 1) {
      return true;
    }
    // Also inspect the raw query string directly because unit tests and wrappers sometimes populate
    // getQueryString() without getParameterValues().
    String rawQuery = req.getQueryString();
    if (rawQuery == null || rawQuery.isEmpty()) {
      return false;
    }
    int stateCount = 0;
    for (String param : rawQuery.split("&")) {
      if (param.isEmpty()) {
        continue;
      }
      int equalsIndex = param.indexOf('=');
      String rawKey = equalsIndex >= 0 ? param.substring(0, equalsIndex) : param;
      String key;
      try {
        // Use the Charset-name overload for Java 7 binary compatibility.
        key = URLDecoder.decode(rawKey, StandardCharsets.UTF_8.name());
      } catch (IllegalArgumentException e) {
        // Fail closed on malformed percent-encoding so parsers cannot disagree on parameter names.
        return true;
      } catch (UnsupportedEncodingException e) {
        throw new AssertionError("UTF-8 must be supported", e);
      }
      if ("state".equals(key)) {
        stateCount++;
        if (stateCount > 1) {
          return true;
        }
      }
    }
    return false;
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

  private static CookieLookup findCookie(HttpServletRequest req, String name) {
    Cookie[] cookies = req.getCookies();
    if (cookies == null) {
      return new CookieLookup(0, null);
    }
    int count = 0;
    String value = null;
    for (Cookie cookie : cookies) {
      if (cookie != null && name.equals(cookie.getName())) {
        count++;
        value = cookie.getValue();
      }
    }
    return new CookieLookup(count, value);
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
   * browser compatibility.
   */
  private static void writeCookie(
      HttpServletRequest req,
      HttpServletResponse resp,
      String name,
      String value,
      int maxAgeSeconds,
      boolean expire) {
    StringBuilder header = new StringBuilder();
    header.append(name).append('=').append(value);
    header.append("; Path=/");
    header.append("; Max-Age=").append(maxAgeSeconds);
    if (expire) {
      header.append("; Expires=").append(EPOCH_EXPIRES);
    }
    header.append("; HttpOnly; SameSite=Lax");
    if (req.isSecure()) {
      header.append("; Secure");
    }
    resp.addHeader("Set-Cookie", header.toString());
  }

  /**
   * Validates that {@code entry} is an exact 43-character unpadded URL-safe Base64 SHA-256 digest
   * ({@code [A-Za-z0-9_-]}), preventing delimiter or attribute injection when rewriting the raw
   * {@code Set-Cookie} header.
   */
  private static boolean isValidHashEntry(String entry) {
    if (entry.length() != HASH_LENGTH) {
      return false;
    }
    for (int i = 0; i < entry.length(); i++) {
      char c = entry.charAt(i);
      boolean valid =
          (c >= 'A' && c <= 'Z')
              || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9')
              || c == '-'
              || c == '_';
      if (!valid) {
        return false;
      }
    }
    return true;
  }

  private static String joinEntries(List<String> entries) {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < entries.size(); i++) {
      if (i > 0) {
        sb.append(ENTRY_SEPARATOR);
      }
      sb.append(entries.get(i));
    }
    return sb.toString();
  }

  private static final class CookieLookup {
    final int matchCount;
    final String value;

    CookieLookup(int matchCount, String value) {
      this.matchCount = matchCount;
      this.value = value;
    }
  }
}
