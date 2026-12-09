/*
 * Copyright (c) 2024 Google Inc.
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

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.auth.oauth2.AuthorizationCodeRequestUrl;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.http.HttpResponseException;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Logger;

/**
 * Thread-safe OAuth 2.0 authorization code flow HTTP servlet using the jakarta namespace that
 * manages and persists end-user credentials.
 *
 * <p>This is designed to simplify the flow in which an end-user authorizes your web application to
 * access their protected data. Your application then has access to their data based on an access
 * token and a refresh token to refresh that access token when it expires. Your main servlet class
 * should extend {@link AbstractAuthorizationCodeServlet} and implement the abstract methods. To get
 * the persisted credential associated with the current request, call {@link #getCredential()}. It
 * is assumed that the end-user is authenticated by some external means by which a user ID is
 * obtained. This user ID is used as the primary key for persisting the end-user credentials, and
 * passed in via {@link #getUserId(HttpServletRequest)}. The first time an end-user arrives at your
 * servlet, they will be redirected in the browser to an authorization page. Next, they will be
 * redirected back to your site at the redirect URI selected in {@link
 * #getRedirectUri(HttpServletRequest)}. The servlet to process that should extend {@link
 * AbstractAuthorizationCodeCallbackServlet}, which should redirect back to this servlet on success.
 *
 * <p>Although this implementation is thread-safe, it can only process one request at a time. For a
 * more performance-critical multi-threaded web application, instead use {@link
 * AuthorizationCodeFlow} directly.
 *
 * <p>By default, {@link #onAuthorization} binds a cryptographically random OAuth 2.0 {@code state}
 * parameter to the user's browser via {@link #saveState} before redirecting so {@link
 * AbstractAuthorizationCodeCallbackServlet} can verify that incoming callbacks correspond to
 * requests initiated by the same browser.
 *
 * <p>Sample usage:
 *
 * <pre>{@code
 * public class ServletSample extends AbstractAuthorizationCodeServlet {
 *
 * &#64;Override
 * protected void doGet(HttpServletRequest request, HttpServletResponse response)
 * throws IOException {
 * // do stuff
 * }
 *
 * &#64;Override
 * protected String getRedirectUri(HttpServletRequest req) throws ServletException, IOException {
 * GenericUrl url = new GenericUrl(req.getRequestURL().toString());
 * url.setRawPath("/oauth2callback");
 * return url.build();
 * }
 *
 * &#64;Override
 * protected AuthorizationCodeFlow initializeFlow() throws IOException {
 * return new AuthorizationCodeFlow.Builder(BearerToken.authorizationHeaderAccessMethod(),
 * new NetHttpTransport(),
 * new GsonFactory(),
 * new GenericUrl("https://server.example.com/token"),
 * new BasicAuthentication("s6BhdRkqt3", "7Fjfp0ZBr1KtDRbnfVdmIw"),
 * "s6BhdRkqt3",
 * "https://server.example.com/authorize").setCredentialStore(
 * new JdoCredentialStore(JDOHelper.getPersistenceManagerFactory("transactions-optional")))
 * .build();
 * }
 *
 * &#64;Override
 * protected String getUserId(HttpServletRequest req) throws ServletException, IOException {
 * // return user ID
 * }
 * }
 * }</pre>
 *
 * @since 1.36.0
 */
public abstract class AbstractAuthorizationCodeServlet extends HttpServlet {

  private static final long serialVersionUID = 1L;

  private static final Logger LOGGER =
      Logger.getLogger(AbstractAuthorizationCodeServlet.class.getName());

  /** Lock on the flow and credential. */
  private final Lock lock = new ReentrantLock();

  /** Persisted credential associated with the current request or {@code null} for none. */
  private Credential credential;

  /**
   * Authorization code flow to be used across all HTTP servlet requests or {@code null} before
   * initialized in {@link #initializeFlow()}.
   */
  private AuthorizationCodeFlow flow;

  @Override
  protected void service(HttpServletRequest req, HttpServletResponse resp)
      throws IOException, ServletException {
    lock.lock();
    try {
      // load credential from persistence store
      String userId = getUserId(req);
      if (flow == null) {
        flow = initializeFlow();
      }
      credential = flow.loadCredential(userId);
      // if credential found with an access token, invoke the user code
      if (credential != null && credential.getAccessToken() != null) {
        try {
          super.service(req, resp);
          return;
        } catch (HttpResponseException e) {
          // if access token is null, assume it is because auth failed and we need to re-authorize
          // but if access token is not null, it is some other problem
          if (credential.getAccessToken() != null) {
            throw e;
          }
        }
      }
      // redirect to the authorization flow
      AuthorizationCodeRequestUrl authorizationUrl = flow.newAuthorizationUrl();
      authorizationUrl.setRedirectUri(getRedirectUri(req));
      onAuthorization(req, resp, authorizationUrl);
      credential = null;
    } finally {
      lock.unlock();
    }
  }

  /**
   * Loads the authorization code flow to be used across all HTTP servlet requests (only called
   * during the first HTTP servlet request).
   */
  protected abstract AuthorizationCodeFlow initializeFlow() throws ServletException, IOException;

  /** Returns the redirect URI for the given HTTP servlet request. */
  protected abstract String getRedirectUri(HttpServletRequest req)
      throws ServletException, IOException;

  /**
   * Returns the user ID for the given HTTP servlet request. This identifies your application's user
   * and is used to fetch persisted credentials for that user. Most commonly, this will be a user id
   * stored in the session or even the session id itself.
   */
  protected abstract String getUserId(HttpServletRequest req) throws ServletException, IOException;

  /**
   * Return the persisted credential associated with the current request or {@code null} for none.
   */
  protected final Credential getCredential() {
    return credential;
  }

  /**
   * Handles user authorization by binding an OAuth 2.0 {@code state} parameter to the user's
   * browser and redirecting to the OAuth 2.0 authorization server.
   *
   * <p>If {@code authorizationUrl} does not already contain a non-empty {@code state} parameter,
   * this method generates a fresh 256-bit cryptographically random value and sets it on {@code
   * authorizationUrl}. Existing non-empty {@code state} values set by subclasses are preserved so
   * callers carrying custom or encrypted payloads continue to work, though values shorter than 16
   * characters trigger a warning because they cannot hold 128 bits of entropy. It then calls {@link
   * #saveState(HttpServletRequest, HttpServletResponse, String)} before calling {@code
   * resp.sendRedirect(authorizationUrl.build())}.
   *
   * <p>Subclasses overriding this method to customize query parameters must call {@code
   * super.onAuthorization(req, resp, authorizationUrl)} (or call {@link #saveState} before
   * redirecting) so the callback servlet can validate {@code state}. If a subclass provides its own
   * custom {@code state} value, it must include at least 128 bits of cryptographic randomness and
   * must never be a static or predictable string.
   *
   * @param req HTTP servlet request
   * @param resp HTTP servlet response
   * @param authorizationUrl authorization code request URL
   * @throws ServletException servlet exception
   * @throws IOException I/O exception
   */
  protected void onAuthorization(
      HttpServletRequest req,
      HttpServletResponse resp,
      AuthorizationCodeRequestUrl authorizationUrl)
      throws ServletException, IOException {
    // Preserve caller-supplied state (for example, encrypted return-URL payloads) while generating
    // a fresh 256-bit token when unset. Persist state before redirecting so the paired callback
    // servlet can verify the browser initiated this authorization request.
    String state = authorizationUrl.getState();
    if (state == null || state.isEmpty()) {
      state = OAuth2StateCookie.generateState();
      authorizationUrl.setState(state);
    } else if (state.length() < OAuth2StateCookie.MIN_CUSTOM_STATE_LENGTH) {
      // Log only the length, never the state value itself, to avoid exposing tokens in logs.
      LOGGER.warning(
          "AuthorizationCodeRequestUrl carries a short custom state parameter (length "
              + state.length()
              + "). Custom OAuth 2.0 state values must include at least 128 bits of cryptographic"
              + " randomness and must never be static or predictable.");
    }
    // Warn when redirectUri is https:// while isSecure() is false so operators notice an
    // unconfigured TLS-terminating proxy instead of silently downgrading off __Host- and Secure
    // cookies (while avoiding false warnings on plain-HTTP localhost development).
    String redirectUri = authorizationUrl.getRedirectUri();
    if (!req.isSecure()
        && redirectUri != null
        && redirectUri.regionMatches(true, 0, "https://", 0, "https://".length())) {
      LOGGER.warning(
          "OAuth 2.0 redirect URI uses https:// while HttpServletRequest.isSecure() is false."
              + " Falling back to the plain oauth2_state cookie without __Host- or Secure"
              + " attributes. Behind a TLS-terminating reverse proxy, configure the servlet"
              + " container so HttpServletRequest.isSecure() returns true.");
    }
    saveState(req, resp, state);
    resp.sendRedirect(authorizationUrl.build());
  }

  /**
   * Persists the OAuth 2.0 {@code state} parameter for validation in {@link
   * AbstractAuthorizationCodeCallbackServlet#isValidState}.
   *
   * <p>The default implementation stores a SHA-256 hash of {@code state} in an {@code HttpOnly},
   * {@code SameSite=Lax} cookie ({@code __Host-oauth2_state} when {@link
   * HttpServletRequest#isSecure()} is {@code true}, or {@code oauth2_state} otherwise). Hashing
   * turns any custom state into a fixed cookie-safe value without exposing the raw token. {@code
   * SameSite=Lax} sends the cookie on the top-level redirect back from the authorization server but
   * not on cross-site subrequests or iframes. Each call replaces the previous cookie, so if a user
   * starts several logins in one browser, only the most recent one can complete and older tabs get
   * HTTP 403.
   *
   * <p>Subclasses that need several concurrent logins per browser, server-side storage, or
   * cross-site embedded {@code <iframe>} flows can override this method together with {@link
   * AbstractAuthorizationCodeCallbackServlet#isValidState}.
   *
   * @param req HTTP servlet request
   * @param resp HTTP servlet response
   * @param state non-empty OAuth 2.0 {@code state} parameter value to bind to the user's session
   * @throws ServletException servlet exception
   * @throws IOException I/O exception
   */
  protected void saveState(HttpServletRequest req, HttpServletResponse resp, String state)
      throws ServletException, IOException {
    OAuth2StateCookie.save(req, resp, state);
  }
}
