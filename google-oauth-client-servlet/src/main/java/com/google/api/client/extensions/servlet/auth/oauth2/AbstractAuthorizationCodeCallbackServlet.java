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

package com.google.api.client.extensions.servlet.auth.oauth2;

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.auth.oauth2.AuthorizationCodeResponseUrl;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.auth.oauth2.TokenResponse;
import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Map;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Logger;
import javax.servlet.ServletConfig;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Thread-safe OAuth 2.0 authorization code callback servlet to process the authorization code or
 * error response from authorization page redirect.
 *
 * <p>This is designed to simplify the flow in which an end-user authorizes your web application to
 * access their protected data. The main servlet class extends {@link
 * AbstractAuthorizationCodeServlet} which if the end-user credentials are not found, will redirect
 * the end-user to an authorization page. If the end-user grants authorization, they will be
 * redirected to this servlet that extends {@link AbstractAuthorizationCodeCallbackServlet} and the
 * {@link #onSuccess} will be called. Similarly, if the end-user grants authorization, they will be
 * redirected to this servlet and {@link #onError} will be called.
 *
 * <p>By default, {@link #doGet} validates the OAuth 2.0 {@code state} parameter via {@link
 * #isValidState} against the cookie set by {@link AbstractAuthorizationCodeServlet#saveState}
 * before handling errors, exchanging the authorization code, or storing credentials, preventing
 * cross-site callback forgery (OAuth 2.0 Login CSRF). Because {@link #doGet} is {@code final},
 * subclasses that initiate authorization outside {@link AbstractAuthorizationCodeServlet} or store
 * state server-side should override {@link #isValidState} (and optionally {@link #onInvalidState})
 * rather than bypassing {@link #doGet}.
 *
 * <p>Sample usage:
 *
 * <pre>{@code
 * public class ServletCallbackSample extends AbstractAuthorizationCodeCallbackServlet {
 *
 * &#64;Override
 * protected void onSuccess(HttpServletRequest req, HttpServletResponse resp, Credential credential)
 * throws ServletException, IOException {
 * resp.sendRedirect("/");
 * }
 *
 * &#64;Override
 * protected void onError(
 * HttpServletRequest req, HttpServletResponse resp, AuthorizationCodeResponseUrl errorResponse)
 * throws ServletException, IOException {
 * // handle error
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
 * @since 1.7
 * @author Yaniv Inbar
 */
public abstract class AbstractAuthorizationCodeCallbackServlet extends HttpServlet {

  private static final long serialVersionUID = 1L;

  private static final Logger LOGGER =
      Logger.getLogger(AbstractAuthorizationCodeCallbackServlet.class.getName());

  /** Lock on the flow. */
  private final Lock lock = new ReentrantLock();

  /**
   * Authorization code flow to be used across all HTTP servlet requests or {@code null} before
   * initialized in {@link #initializeFlow()}.
   */
  private AuthorizationCodeFlow flow;

  @Override
  public void init(ServletConfig config) throws ServletException {
    // Override init(ServletConfig) rather than no-arg init() because subclasses commonly override
    // init() without calling super.init(), whereas servlet containers always call this method.
    super.init(config);
    warnIfPotentiallyUnpaired();
  }

  @Override
  protected final void doGet(HttpServletRequest req, HttpServletResponse resp)
      throws ServletException, IOException {
    StringBuffer buf = req.getRequestURL();
    if (req.getQueryString() != null) {
      buf.append('?').append(req.getQueryString());
    }
    AuthorizationCodeResponseUrl responseUrl = new AuthorizationCodeResponseUrl(buf.toString());
    // Reject forged or unverified callbacks before invoking onError, exchanging the authorization
    // code, or storing credentials under the current user's account.
    if (!isValidState(req, resp, responseUrl)) {
      onInvalidState(req, resp, responseUrl);
      return;
    }
    String code = responseUrl.getCode();
    if (responseUrl.getError() != null) {
      onError(req, resp, responseUrl);
    } else if (code == null) {
      resp.setStatus(HttpServletResponse.SC_BAD_REQUEST);
      resp.getWriter().print("Missing authorization code");
    } else {
      lock.lock();
      try {
        if (flow == null) {
          flow = initializeFlow();
        }
        String redirectUri = getRedirectUri(req);
        TokenResponse response = flow.newTokenRequest(code).setRedirectUri(redirectUri).execute();
        String userId = getUserId(req);
        Credential credential = flow.createAndStoreCredential(response, userId);
        onSuccess(req, resp, credential);
      } finally {
        lock.unlock();
      }
    }
  }

  /**
   * Validates the OAuth 2.0 {@code state} parameter on the callback request before handling errors,
   * exchanging the authorization code, or storing credentials.
   *
   * <p>The default implementation verifies {@link AuthorizationCodeResponseUrl#getState()} against
   * the {@code HttpOnly}, {@code SameSite=Lax} cookie set by {@link
   * AbstractAuthorizationCodeServlet#saveState} ({@code __Host-oauth2_state} when {@link
   * HttpServletRequest#isSecure()} is {@code true}, or {@code oauth2_state} otherwise), rejects
   * duplicate {@code state} query parameters and duplicate state cookies, and removes the matched
   * hash upon success.
   *
   * <p>Applications that extend only {@link AbstractAuthorizationCodeCallbackServlet} without using
   * {@link AbstractAuthorizationCodeServlet} to start authorization must override this method to
   * validate their own {@code state} token. Otherwise, callbacks will be rejected with HTTP 403.
   * Applications running behind a TLS-terminating reverse proxy should configure the servlet
   * container so {@link HttpServletRequest#isSecure()} returns {@code true} (for example, via
   * Tomcat's {@code RemoteIpValve} or Jetty's {@code ForwardedRequestCustomizer}) to enable the
   * {@code __Host-} prefix and {@code Secure} cookie attribute.
   *
   * <p>Cookie expiration (15 minutes) is enforced by the browser. Applications requiring
   * server-enforced TTL or cross-site embedded {@code <iframe>} support should override {@link
   * AbstractAuthorizationCodeServlet#saveState} and this method with server-side storage.
   *
   * @param req HTTP servlet request
   * @param resp HTTP servlet response
   * @param responseUrl parsed authorization code callback URL
   * @return {@code true} if the {@code state} parameter is valid and the callback may proceed
   * @throws ServletException servlet exception
   * @throws IOException I/O exception
   */
  protected boolean isValidState(
      HttpServletRequest req, HttpServletResponse resp, AuthorizationCodeResponseUrl responseUrl)
      throws ServletException, IOException {
    return OAuth2StateCookie.verifyAndClear(req, resp, responseUrl.getState());
  }

  /**
   * Handles a callback whose {@code state} parameter failed {@link #isValidState}.
   *
   * <p>The default implementation sends HTTP {@code 403 Forbidden} (indicating failed CSRF
   * authorization verification, distinct from HTTP {@code 400 Bad Request} for a missing code) if
   * the response has not already been committed by a custom {@link #isValidState} override.
   *
   * @param req HTTP servlet request
   * @param resp HTTP servlet response
   * @param responseUrl parsed authorization code callback URL
   * @throws ServletException servlet exception
   * @throws IOException I/O exception
   */
  protected void onInvalidState(
      HttpServletRequest req, HttpServletResponse resp, AuthorizationCodeResponseUrl responseUrl)
      throws ServletException, IOException {
    // Guard against IllegalStateException if a subclass already redirected or wrote an error in
    // isValidState().
    if (!resp.isCommitted()) {
      resp.sendError(HttpServletResponse.SC_FORBIDDEN, "Invalid state parameter");
    }
  }

  /**
   * Logs a startup warning when this callback servlet is registered directly in the servlet
   * container, does not override {@link #isValidState}, and no paired {@link
   * AbstractAuthorizationCodeServlet} registration is present.
   *
   * <p>This check is purely diagnostic and never relaxes {@link #doGet} enforcement.
   */
  private void warnIfPotentiallyUnpaired() {
    try {
      if (overridesIsValidState()) {
        return;
      }
      ServletContext context = getServletContext();
      if (context == null) {
        return;
      }
      if (Boolean.FALSE.equals(hasRegisteredAuthorizationServlet(context))) {
        LOGGER.warning(
            "AbstractAuthorizationCodeCallbackServlet validates the OAuth 2.0 state parameter by"
                + " default using a cookie set by AbstractAuthorizationCodeServlet, but no"
                + " AbstractAuthorizationCodeServlet registration was detected and isValidState()"
                + " is not overridden. If your application initiates OAuth authorization outside"
                + " AbstractAuthorizationCodeServlet, override isValidState() to validate your"
                + " state parameter. Otherwise, callbacks will be rejected with HTTP 403.");
      }
    } catch (Throwable ignored) {
      // Purely diagnostic; never fail servlet initialization (for example, when initialized
      // without a ServletConfig in unit tests or under a restrictive SecurityManager).
    }
  }

  /**
   * Walks the subclass hierarchy up to (but excluding) {@link
   * AbstractAuthorizationCodeCallbackServlet} so intermediate base classes overriding {@link
   * #isValidState} are recognized without matching this class's default implementation.
   */
  private boolean overridesIsValidState() {
    Class<?> clazz = getClass();
    while (clazz != null && clazz != AbstractAuthorizationCodeCallbackServlet.class) {
      try {
        clazz.getDeclaredMethod(
            "isValidState",
            HttpServletRequest.class,
            HttpServletResponse.class,
            AuthorizationCodeResponseUrl.class);
        return true;
      } catch (NoSuchMethodException e) {
        clazz = clazz.getSuperclass();
      }
    }
    return false;
  }

  /**
   * Inspects container servlet registrations reflectively (because this module compiles against
   * Servlet 2.5 where {@code getServletRegistrations()} is not in the compile-time API).
   *
   * <p>Returns {@code Boolean.TRUE} if an {@link AbstractAuthorizationCodeServlet} subclass is
   * registered, {@code Boolean.FALSE} if this callback servlet is directly registered without any
   * {@link AbstractAuthorizationCodeServlet}, or {@code null} if servlet registrations are
   * unavailable or managed indirectly (for example, via a Guice or Spring dispatcher filter).
   */
  private Boolean hasRegisteredAuthorizationServlet(ServletContext context) {
    Object registrationsObj;
    try {
      Method getRegistrations = findPublicMethod(context.getClass(), "getServletRegistrations");
      if (getRegistrations == null) {
        return null;
      }
      registrationsObj = getRegistrations.invoke(context);
    } catch (Throwable e) {
      return null;
    }
    if (!(registrationsObj instanceof Map)) {
      return null;
    }
    Map<?, ?> registrations = (Map<?, ?>) registrationsObj;
    if (registrations.isEmpty()) {
      return null;
    }
    ClassLoader classLoader = getClass().getClassLoader();
    String selfClassName = getClass().getName();
    boolean callbackRegistered = false;
    for (Object registration : registrations.values()) {
      if (registration == null) {
        continue;
      }
      String className;
      try {
        Method getClassName = findPublicMethod(registration.getClass(), "getClassName");
        if (getClassName == null) {
          continue;
        }
        Object nameObj = getClassName.invoke(registration);
        className = nameObj instanceof String ? (String) nameObj : null;
      } catch (Throwable e) {
        continue;
      }
      if (className == null || className.isEmpty()) {
        continue;
      }
      if (selfClassName.equals(className)) {
        callbackRegistered = true;
      }
      try {
        Class<?> registeredClass = Class.forName(className, false, classLoader);
        if (AbstractAuthorizationCodeServlet.class.isAssignableFrom(registeredClass)) {
          return Boolean.TRUE;
        }
      } catch (Throwable ignored) {
        // Ignore classes that cannot be loaded by this ClassLoader.
      }
    }
    // Only return FALSE when this servlet itself is directly registered; otherwise servlets may be
    // dispatched through a front-controller filter (e.g., Guice/Spring), where returning null
    // avoids false-positive warnings.
    return callbackRegistered ? Boolean.FALSE : null;
  }

  private static Method findPublicMethod(Class<?> clazz, String methodName) {
    // Prefer public interfaces so reflection works when containers return non-public
    // implementations (for example, Jetty's protected ServletRegistration inner class).
    for (Class<?> current = clazz; current != null; current = current.getSuperclass()) {
      for (Class<?> iface : current.getInterfaces()) {
        Method method = findPublicInterfaceMethod(iface, methodName);
        if (method != null) {
          return method;
        }
      }
      if (isPubliclyAccessible(current)) {
        try {
          Method method = current.getMethod(methodName);
          if (isPubliclyAccessible(method.getDeclaringClass())) {
            return method;
          }
        } catch (NoSuchMethodException ignored) {
          // Continue searching superclasses.
        }
      }
    }
    return null;
  }

  private static Method findPublicInterfaceMethod(Class<?> iface, String methodName) {
    if (isPubliclyAccessible(iface)) {
      try {
        Method method = iface.getMethod(methodName);
        if (isPubliclyAccessible(method.getDeclaringClass())) {
          return method;
        }
      } catch (NoSuchMethodException ignored) {
        // Continue searching super-interfaces.
      }
    }
    for (Class<?> superIface : iface.getInterfaces()) {
      Method method = findPublicInterfaceMethod(superIface, methodName);
      if (method != null) {
        return method;
      }
    }
    return null;
  }

  private static boolean isPubliclyAccessible(Class<?> clazz) {
    for (Class<?> current = clazz; current != null; current = current.getEnclosingClass()) {
      if (!Modifier.isPublic(current.getModifiers())) {
        return false;
      }
    }
    return true;
  }

  /**
   * Loads the authorization code flow to be used across all HTTP servlet requests (only called
   * during the first HTTP servlet request with an authorization code).
   */
  protected abstract AuthorizationCodeFlow initializeFlow() throws ServletException, IOException;

  /** Returns the redirect URI for the given HTTP servlet request. */
  protected abstract String getRedirectUri(HttpServletRequest req)
      throws ServletException, IOException;

  /**
   * Returns the user ID for the given HTTP servlet request. This identifies your application's user
   * and is used to assign and persist credentials to that user. Most commonly, this will be a user
   * id stored in the session or even the session id itself.
   */
  protected abstract String getUserId(HttpServletRequest req) throws ServletException, IOException;

  /**
   * Handles a successfully granted authorization.
   *
   * <p>Default implementation is to do nothing, but subclasses should override and implement.
   * Sample implementation:
   *
   * <pre>
   * resp.sendRedirect("/granted");
   * </pre>
   *
   * @param req HTTP servlet request
   * @param resp HTTP servlet response
   * @param credential credential
   * @throws ServletException HTTP servlet exception
   * @throws IOException some I/O exception
   */
  protected void onSuccess(HttpServletRequest req, HttpServletResponse resp, Credential credential)
      throws ServletException, IOException {}

  /**
   * Handles an error to the authorization, such as when an end user denies authorization.
   *
   * <p>Default implementation is to do nothing, but subclasses should override and implement.
   * Sample implementation:
   *
   * <pre>
   * resp.sendRedirect("/denied");
   * </pre>
   *
   * @param req HTTP servlet request
   * @param resp HTTP servlet response
   * @param errorResponse error response ({@link AuthorizationCodeResponseUrl#getError()} is not
   *     {@code null})
   * @throws ServletException HTTP servlet exception
   * @throws IOException some I/O exception
   */
  protected void onError(
      HttpServletRequest req, HttpServletResponse resp, AuthorizationCodeResponseUrl errorResponse)
      throws ServletException, IOException {}
}
