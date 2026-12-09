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

package com.google.api.client.extensions.jetty.auth.oauth2;

import static java.net.HttpURLConnection.HTTP_BAD_METHOD;
import static java.net.HttpURLConnection.HTTP_BAD_REQUEST;
import static java.net.HttpURLConnection.HTTP_MOVED_TEMP;
import static java.net.HttpURLConnection.HTTP_NOT_FOUND;
import static java.net.HttpURLConnection.HTTP_OK;

import com.google.api.client.extensions.java6.auth.oauth2.StateAwareVerificationCodeReceiver;
import com.google.api.client.util.Throwables;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.UnsupportedEncodingException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Semaphore;

/**
 * OAuth 2.0 verification code receiver that runs an embedded HTTP server on a free port, waiting
 * for a redirect with the verification code.
 *
 * <p>By default, the server binds to {@link #getHost()} ({@code "localhost"} by default), which
 * restricts callbacks to the local machine. Most callers should rely on this default. To listen on
 * a different network interface than the {@code redirect_uri} host (for example, inside a container
 * using port forwarding), configure {@link Builder#setBindAddress(String)}.
 *
 * <p>Implementation is thread-safe for a single active authorization cycle across the caller
 * thread, the embedded HTTP handler thread, and concurrent {@link #stop()} calls. Sequential reuse
 * across multiple authorizations is supported after {@link #stop()}, while concurrent overlapping
 * authorizations must use separate {@code LocalServerReceiver} instances.
 *
 * @author Yaniv Inbar
 * @since 1.11
 */
public final class LocalServerReceiver implements StateAwareVerificationCodeReceiver {

  private static final String LOCALHOST = "localhost";

  private static final String CALLBACK_PATH = "/Callback";

  /** Guards server lifecycle and callback result fields across the HTTP handler and caller. */
  private final Object lock = new Object();

  /** Server or {@code null} before {@link #getRedirectUri()}. */
  private HttpServer server;

  /** Verification code or {@code null} for none. */
  String code;

  /** Error code or {@code null} for none. */
  String error;

  /** State parameter received in the OAuth callback or {@code null} for none. */
  private String state;

  /** Whether an OAuth callback carrying {@code code} or {@code error} has been latched. */
  private boolean callbackReceived;

  /** Whether {@link #stop()} has been called for the current server lifecycle. */
  private boolean stopped;

  /** To block until receiving an authorization response or stop() is called. */
  final Semaphore waitUnlessSignaled = new Semaphore(0 /* initially zero permit */);

  /** Configured port ({@code -1} to allocate a fresh ephemeral port on each start). */
  private final int configuredPort;

  /** Active bound port after {@link #getRedirectUri()}, or {@link #configuredPort} before. */
  private int port;

  /** Host name to use in redirect_uri. */
  private final String host;

  /** Local network interface address to bind the embedded HTTP server to. */
  private final String bindAddress;

  /** Callback path of redirect_uri. */
  private final String callbackPath;

  /**
   * URL to an HTML page to be shown (via redirect) after successful login. If null, a canned
   * default landing page will be shown (via direct response).
   */
  private String successLandingPageUrl;

  /**
   * URL to an HTML page to be shown (via redirect) after failed login. If null, a canned default
   * landing page will be shown (via direct response).
   */
  private String failureLandingPageUrl;

  /**
   * Constructor that binds the server to {@code "localhost"} on an unused port and uses {@code
   * "localhost"} in {@code redirect_uri}.
   *
   * <p>Use {@link Builder} if you need to specify any of the optional parameters.
   */
  public LocalServerReceiver() {
    this(LOCALHOST, null, -1, CALLBACK_PATH, null, null);
  }

  /**
   * Constructor.
   *
   * @param host Host name to use in {@code redirect_uri} and as the default bind address
   * @param port Port to use or {@code -1} to select an unused port
   */
  LocalServerReceiver(
      String host, int port, String successLandingPageUrl, String failureLandingPageUrl) {
    this(host, null, port, CALLBACK_PATH, successLandingPageUrl, failureLandingPageUrl);
  }

  /**
   * Constructor.
   *
   * @param host Host name to use in {@code redirect_uri}
   * @param bindAddress Local address to bind the HTTP server to, or {@code null}/empty to bind to
   *     {@code host}
   * @param port Port to use or {@code -1} to select an unused port
   */
  LocalServerReceiver(
      String host,
      String bindAddress,
      int port,
      String callbackPath,
      String successLandingPageUrl,
      String failureLandingPageUrl) {
    this.host = host;
    // Default bindAddress to host so normal callers bind to the redirect_uri host (localhost).
    this.bindAddress = (bindAddress != null && !bindAddress.isEmpty()) ? bindAddress : host;
    this.configuredPort = port;
    this.port = port;
    this.callbackPath = callbackPath;
    this.successLandingPageUrl = successLandingPageUrl;
    this.failureLandingPageUrl = failureLandingPageUrl;
  }

  /**
   * Starts the embedded HTTP server bound to {@link #getBindAddress()} (which defaults to {@link
   * #getHost()}) and returns the {@code redirect_uri} for the OAuth authorization request.
   *
   * <p>When no explicit port was configured ({@code -1}), each call asks the operating system to
   * allocate a fresh unused ephemeral port on the bound address rather than reusing a previously
   * bound ephemeral port. If a server from an earlier {@code getRedirectUri()} call is still
   * running on this instance without an intervening {@link #stop()}, it is stopped before starting
   * the new server. The returned URI always uses {@link #getHost()} as its host component: {@code
   * http://<host>:<port><callbackPath>}.
   *
   * @return redirect URI for the OAuth authorization request
   * @throws IOException if the embedded HTTP server cannot bind to {@link #getBindAddress()} or
   *     fails to start
   */
  @Override
  public String getRedirectUri() throws IOException {
    HttpServer previousServer;
    synchronized (lock) {
      previousServer = server;
      server = null;
      // Reset callback state and drain leftover permits so a receiver instance can be safely
      // reused across multiple authorization attempts.
      code = null;
      error = null;
      state = null;
      callbackReceived = false;
      stopped = false;
      waitUnlessSignaled.drainPermits();
    }
    if (previousServer != null) {
      previousServer.stop(0);
    }

    // Create unbound first so createContext/setExecutor failures never leave a bound socket behind.
    HttpServer startedServer = HttpServer.create();
    int boundPort;
    try {
      startedServer.createContext(callbackPath, new CallbackHandler());
      startedServer.setExecutor(null);
      // Pass port 0 when unset so the OS atomically allocates a fresh unused ephemeral port on
      // bindAddress on each authorization attempt.
      startedServer.bind(
          new InetSocketAddress(bindAddress, configuredPort != -1 ? configuredPort : 0), 0);
      startedServer.start();
      boundPort = startedServer.getAddress().getPort();
    } catch (Exception e) {
      try {
        startedServer.stop(0);
      } catch (RuntimeException stopException) {
        e.addSuppressed(stopException);
      }
      Throwables.propagateIfPossible(e);
      throw new IOException(e);
    }

    boolean alreadyStopped;
    HttpServer supersededServer = null;
    synchronized (lock) {
      port = boundPort;
      alreadyStopped = stopped;
      if (!alreadyStopped) {
        supersededServer = server;
        server = startedServer;
      }
    }
    if (alreadyStopped) {
      startedServer.stop(0);
    } else if (supersededServer != null) {
      supersededServer.stop(0);
    }
    return "http://" + this.getHost() + ":" + boundPort + callbackPath;
  }

  /** Returns the bound socket address of the running server, or {@code null} if not started. */
  InetSocketAddress getBoundAddress() {
    synchronized (lock) {
      return server != null ? server.getAddress() : null;
    }
  }

  /**
   * Blocks until the server receives a login result, or the server is stopped by {@link #stop()},
   * to return an authorization code without validating the OAuth 2.0 {@code state} parameter.
   *
   * <p>Omitting {@code state} validation leaves the callback endpoint exposed to OAuth 2.0 login
   * cross-site request forgery (CSRF). Prefer {@link #waitForCode(String)} whenever a {@code state}
   * parameter was included in the authorization request.
   *
   * @return authorization code if login succeeds; may return {@code null} if the server is stopped
   *     by {@link #stop()}
   * @throws IOException if the server receives an error code (through an HTTP request parameter
   *     {@code error})
   */
  @Override
  public String waitForCode() throws IOException {
    CallbackResult result = waitForCallbackResult();
    if (result.error != null) {
      throw new IOException("User authorization failed (" + result.error + ")");
    }
    return result.code;
  }

  /**
   * Blocks until the server receives an OAuth callback or {@link #stop()} is called, validates that
   * the callback {@code state} parameter matches {@code expectedState} in constant time, and
   * returns the authorization code.
   *
   * <p>The {@code state} parameter is validated before checking {@code error} or returning {@code
   * code}, ensuring callbacks with a missing or mismatched {@code state} cannot inject error
   * messages or authorization codes.
   *
   * @param expectedState non-null, non-empty expected OAuth 2.0 {@code state} parameter value
   * @return authorization code received from the authorization server
   * @throws IOException if {@code expectedState} is null or empty, the receiver is stopped before a
   *     callback arrives, the callback {@code state} is missing or does not match {@code
   *     expectedState}, the authorization server returned an error, or no authorization code was
   *     present
   */
  @Override
  public String waitForCode(String expectedState) throws IOException {
    if (expectedState == null || expectedState.isEmpty()) {
      throw new IOException("Invalid OAuth 2.0 state parameter");
    }
    CallbackResult result = waitForCallbackResult();
    if (!result.callbackReceived) {
      throw new IOException("Verification code receiver stopped");
    }
    // Validate state in constant time before inspecting error or code so unauthenticated callbacks
    // cannot inject error messages or authorization codes.
    if (result.state == null
        || !MessageDigest.isEqual(
            expectedState.getBytes(StandardCharsets.UTF_8),
            result.state.getBytes(StandardCharsets.UTF_8))) {
      throw new IOException("Invalid OAuth 2.0 state parameter");
    }
    if (result.error != null) {
      throw new IOException("User authorization failed (" + result.error + ")");
    }
    if (result.code == null || result.code.isEmpty()) {
      throw new IOException("Missing authorization code");
    }
    return result.code;
  }

  private CallbackResult waitForCallbackResult() {
    waitUnlessSignaled.acquireUninterruptibly();
    // Snapshot all callback fields atomically under lock so the state check and returned code
    // always belong to the exact same latched HTTP request.
    synchronized (lock) {
      return new CallbackResult(callbackReceived, code, error, state);
    }
  }

  @Override
  public void stop() throws IOException {
    HttpServer serverToStop;
    synchronized (lock) {
      serverToStop = server;
      server = null;
      // Release at most one permit when stopping before a callback arrives so repeated stop()
      // calls remain idempotent and do not leave spare permits behind.
      if (!callbackReceived && !stopped) {
        stopped = true;
        waitUnlessSignaled.release();
      } else {
        stopped = true;
      }
    }
    // Stop the HTTP server outside lock to avoid deadlocking with an in-flight CallbackHandler
    // waiting to acquire lock.
    if (serverToStop != null) {
      try {
        serverToStop.stop(0);
      } catch (Exception e) {
        Throwables.propagateIfPossible(e);
        throw new IOException(e);
      }
    }
  }

  /**
   * Returns the host name used in {@code redirect_uri} (defaults to {@code "localhost"}).
   *
   * <p>This host is also used as the server bind address when {@link
   * Builder#setBindAddress(String)} is not set.
   */
  public String getHost() {
    return host;
  }

  /**
   * Returns the local network address that the embedded HTTP server binds to.
   *
   * <p>Defaults to {@link #getHost()} ({@code "localhost"} by default). Most callers do not need to
   * override this value because binding to the {@code redirect_uri} host keeps the callback server
   * on the local loopback interface. Override it via {@link Builder#setBindAddress(String)} only
   * when the server must listen on a different network interface than the host in {@code
   * redirect_uri} (for example, binding to {@code "0.0.0.0"} inside a container behind port
   * forwarding while keeping {@code "localhost"} in {@code redirect_uri}).
   */
  public String getBindAddress() {
    return bindAddress;
  }

  /**
   * Returns the bound port after {@link #getRedirectUri()}, or the configured port ({@code -1} to
   * allocate a fresh OS ephemeral port on each {@link #getRedirectUri()} call) before starting.
   */
  public int getPort() {
    synchronized (lock) {
      return port;
    }
  }

  /** Returns callback path used in redirect_uri. */
  public String getCallbackPath() {
    return callbackPath;
  }

  /**
   * Builder.
   *
   * <p>Implementation is not thread-safe.
   */
  public static final class Builder {

    /** Host name to use in redirect_uri. */
    private String host = LOCALHOST;

    /**
     * Optional local address to bind the HTTP server to, or {@code null} to bind to {@link #host}.
     */
    private String bindAddress;

    /** Port to use or {@code -1} to select an unused port. */
    private int port = -1;

    private String successLandingPageUrl;
    private String failureLandingPageUrl;

    private String callbackPath = CALLBACK_PATH;

    /** Builds the {@link LocalServerReceiver}. */
    public LocalServerReceiver build() {
      return new LocalServerReceiver(
          host, bindAddress, port, callbackPath, successLandingPageUrl, failureLandingPageUrl);
    }

    /**
     * Returns the host name used in {@code redirect_uri} (defaults to {@code "localhost"}).
     *
     * <p>Also used as the server bind address when {@link #setBindAddress(String)} is not set.
     */
    public String getHost() {
      return host;
    }

    /**
     * Sets the host name used in {@code redirect_uri} (defaults to {@code "localhost"}).
     *
     * <p>Unless {@link #setBindAddress(String)} is also set, the embedded HTTP server binds to this
     * host as well. For standard local desktop or CLI flows, leave this as {@code "localhost"} or
     * set a loopback IP such as {@code "127.0.0.1"}.
     *
     * @param host host name to use in {@code redirect_uri}
     * @return this builder
     */
    public Builder setHost(String host) {
      this.host = host;
      return this;
    }

    /**
     * Returns the explicit local bind address override, or {@code null} or an empty string to bind
     * to {@link #getHost()} (the default).
     *
     * @see #setBindAddress(String)
     */
    public String getBindAddress() {
      return bindAddress;
    }

    /**
     * Sets an explicit local network address for the embedded HTTP server to bind to, independent
     * of {@link #getHost()}.
     *
     * <p>Most callers should leave this unset ({@code null} or empty). By default, the server binds
     * to {@link #getHost()} ({@code "localhost"}), which listens only on the local loopback
     * interface and matches {@code redirect_uri}.
     *
     * <p>Set this only when the server must listen on a different network interface than the host
     * name sent in {@code redirect_uri}. For example, inside a container or VM using port
     * forwarding, the browser on the host machine redirects to {@code
     * http://localhost:<port>/Callback} while the container process must bind to {@code "0.0.0.0"}
     * or its container interface address to receive forwarded traffic.
     *
     * <p>Binding to a non-loopback address such as {@code "0.0.0.0"} makes the callback server
     * reachable from other hosts on that network interface. Avoid setting a non-loopback bind
     * address unless your deployment requires it.
     *
     * @param bindAddress local IP address or host name to bind the embedded HTTP server to, or
     *     {@code null}/empty to bind to {@link #getHost()}
     * @return this builder
     */
    public Builder setBindAddress(String bindAddress) {
      this.bindAddress = bindAddress;
      return this;
    }

    /** Returns the port to use or {@code -1} to select an unused port. */
    public int getPort() {
      return port;
    }

    /** Sets the port to use or {@code -1} to select an unused port. */
    public Builder setPort(int port) {
      this.port = port;
      return this;
    }

    /** Returns the callback path of redirect_uri. */
    public String getCallbackPath() {
      return callbackPath;
    }

    /** Set the callback path of redirect_uri. */
    public Builder setCallbackPath(String callbackPath) {
      this.callbackPath = callbackPath;
      return this;
    }

    public Builder setLandingPages(String successLandingPageUrl, String failureLandingPageUrl) {
      this.successLandingPageUrl = successLandingPageUrl;
      this.failureLandingPageUrl = failureLandingPageUrl;
      return this;
    }
  }

  /** Immutable snapshot of a latched OAuth callback result. */
  private static final class CallbackResult {
    final boolean callbackReceived;
    final String code;
    final String error;
    final String state;

    CallbackResult(boolean callbackReceived, String code, String error, String state) {
      this.callbackReceived = callbackReceived;
      this.code = code;
      this.error = error;
      this.state = state;
    }
  }

  /**
   * HttpServer handler that takes the verifier token passed over from the OAuth provider and
   * stashes it where {@link #waitForCode} will find it.
   */
  class CallbackHandler implements HttpHandler {

    @Override
    public void handle(HttpExchange httpExchange) throws IOException {
      try {
        if (!callbackPath.equals(httpExchange.getRequestURI().getPath())) {
          httpExchange.sendResponseHeaders(HTTP_NOT_FOUND, -1);
          return;
        }

        // Only accept GET requests so stray browser OPTIONS/HEAD/POST probes cannot abort an
        // in-progress authorization flow.
        if (!"GET".equals(httpExchange.getRequestMethod())) {
          httpExchange.sendResponseHeaders(HTTP_BAD_METHOD, -1);
          return;
        }

        Map<String, String> parms;
        try {
          // Parse the raw query string so percent-encoded delimiters (such as %26 or %3D) inside
          // parameter values are decoded after splitting on '&' and '='.
          parms = queryToMap(httpExchange.getRequestURI().getRawQuery());
        } catch (IllegalArgumentException e) {
          httpExchange.sendResponseHeaders(HTTP_BAD_REQUEST, -1);
          return;
        }

        String callbackError = parms.get("error");
        String callbackCode = parms.get("code");
        String callbackState = parms.get("state");

        // Ignore bare requests to callbackPath that carry neither code nor error (for example,
        // browser prefetches or connectivity checks) without latching or unblocking waitForCode.
        if (callbackCode == null && callbackError == null) {
          writeLandingHtml(httpExchange, httpExchange.getResponseHeaders());
          return;
        }

        // Latch only the first OAuth callback so subsequent requests cannot overwrite the paired
        // code, error, and state fields before waitForCode reads them.
        boolean latched = false;
        synchronized (lock) {
          if (!callbackReceived && !stopped) {
            error = callbackError;
            code = callbackCode;
            state = callbackState;
            callbackReceived = true;
            latched = true;
          }
        }

        try {
          Headers respHeaders = httpExchange.getResponseHeaders();
          if (callbackError == null && successLandingPageUrl != null) {
            respHeaders.add("Location", successLandingPageUrl);
            httpExchange.sendResponseHeaders(HTTP_MOVED_TEMP, -1);
          } else if (callbackError != null && failureLandingPageUrl != null) {
            respHeaders.add("Location", failureLandingPageUrl);
            httpExchange.sendResponseHeaders(HTTP_MOVED_TEMP, -1);
          } else {
            writeLandingHtml(httpExchange, respHeaders);
          }
        } finally {
          if (latched) {
            waitUnlessSignaled.release();
          }
        }
      } finally {
        httpExchange.close();
      }
    }

    private Map<String, String> queryToMap(String rawQuery) {
      Map<String, String> result = new HashMap<String, String>();
      if (rawQuery != null && !rawQuery.isEmpty()) {
        for (String param : rawQuery.split("&")) {
          if (param.isEmpty()) {
            continue;
          }
          int equalsIndex = param.indexOf('=');
          String key;
          String value;
          if (equalsIndex >= 0) {
            key = decodeQueryComponent(param.substring(0, equalsIndex));
            value = decodeQueryComponent(param.substring(equalsIndex + 1));
          } else {
            key = decodeQueryComponent(param);
            value = "";
          }
          // Reject duplicate OAuth response parameters per RFC 6749 section 3.1 so ambiguous
          // callbacks cannot pick a different parameter occurrence than expected.
          if (("code".equals(key) || "error".equals(key) || "state".equals(key))
              && result.containsKey(key)) {
            throw new IllegalArgumentException("Duplicate OAuth 2.0 parameter: " + key);
          }
          result.put(key, value);
        }
      }
      return result;
    }

    private String decodeQueryComponent(String component) {
      try {
        // Use the Charset-name overload for Java 7 binary compatibility.
        return URLDecoder.decode(component, StandardCharsets.UTF_8.name());
      } catch (UnsupportedEncodingException e) {
        throw new AssertionError("UTF-8 must be supported", e);
      }
    }

    private void writeLandingHtml(HttpExchange exchange, Headers headers) throws IOException {
      headers.set("Content-Type", "text/html; charset=UTF-8");
      headers.set("Cache-Control", "no-store");
      exchange.sendResponseHeaders(HTTP_OK, 0);
      try (OutputStream os = exchange.getResponseBody()) {
        OutputStreamWriter doc = new OutputStreamWriter(os, StandardCharsets.UTF_8);
        doc.write("<html>");
        doc.write("<head><title>OAuth 2.0 Authentication Token Received</title></head>");
        doc.write("<body>");
        doc.write("Received verification code. You may now close this window.");
        doc.write("</body>");
        doc.write("</html>\n");
        doc.flush();
      }
    }
  }
}
