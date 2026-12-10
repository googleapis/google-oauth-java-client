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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.auth.oauth2.AuthorizationCodeRequestUrl;
import com.google.api.client.auth.oauth2.AuthorizationCodeResponseUrl;
import com.google.api.client.auth.oauth2.AuthorizationCodeTokenRequest;
import com.google.api.client.auth.oauth2.BearerToken;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.auth.oauth2.TokenResponse;
import com.google.api.client.http.BasicAuthentication;
import com.google.api.client.http.GenericUrl;
import com.google.api.client.testing.http.MockHttpTransport;
import com.google.api.client.testing.json.MockJsonFactory;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.Test;

/**
 * Tests OAuth 2.0 {@code state} generation and validation across the jakarta {@link
 * AbstractAuthorizationCodeServlet} and {@link AbstractAuthorizationCodeCallbackServlet}.
 */
public class AbstractAuthorizationCodeServletStateTest {

  private static final String AUTH_BASE_URL = "https://app.example.com/auth";
  private static final String CALLBACK_BASE_URL = "https://app.example.com/oauth2callback";

  @Test
  public void testPairedServletsHttpsHappyPathAndCookieExpiry() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    AuthorizationCodeFlow flow = newStubFlow(tokenExchanges);
    TestAuthServlet authServlet = new TestAuthServlet(flow);
    TestCallbackServlet callbackServlet = new TestCallbackServlet(flow);

    FakeResponse authResp = new FakeResponse();
    authServlet.service(
        newRequest(AUTH_BASE_URL, null, true, null), authResp.asHttpServletResponse());

    assertNotNull(authResp.redirectLocation);
    GenericUrl redirectUrl = new GenericUrl(authResp.redirectLocation);
    String state = (String) redirectUrl.getFirst("state");
    assertNotNull(state);
    assertEquals(43, state.length());
    assertEquals(1, authResp.setCookieHeaders.size());
    String setCookie = authResp.setCookieHeaders.get(0);
    assertTrue(setCookie.startsWith(OAuth2StateCookie.HOST_COOKIE_NAME + "="));
    assertTrue(setCookie.contains("; Path=/; Max-Age=900; HttpOnly; SameSite=Lax; Secure"));

    Cookie browserCookie = parseCookie(setCookie);
    FakeResponse cbResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=valid-code&state=" + state,
            true,
            new Cookie[] {browserCookie}),
        cbResp.asHttpServletResponse());

    assertEquals(1, tokenExchanges.get());
    assertEquals(1, callbackServlet.successCount);
    assertEquals(0, cbResp.errorCode);
    assertEquals(1, cbResp.setCookieHeaders.size());
    String clearCookie = cbResp.setCookieHeaders.get(0);
    assertTrue(clearCookie.startsWith(OAuth2StateCookie.HOST_COOKIE_NAME + "=;"));
    assertTrue(clearCookie.contains("Max-Age=0"));
    assertTrue(clearCookie.contains("Expires=Thu, 01 Jan 1970 00:00:00 GMT"));
    assertTrue(clearCookie.contains("; Secure"));
  }

  @Test
  public void testPairedServletsPlainHttpUsesPlainCookieName() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    AuthorizationCodeFlow flow = newStubFlow(tokenExchanges);
    TestAuthServlet authServlet = new TestAuthServlet(flow);
    TestCallbackServlet callbackServlet = new TestCallbackServlet(flow);

    FakeResponse authResp = new FakeResponse();
    authServlet.service(
        newRequest("http://localhost:8080/auth", null, false, null),
        authResp.asHttpServletResponse());

    String state = (String) new GenericUrl(authResp.redirectLocation).getFirst("state");
    String setCookie = authResp.setCookieHeaders.get(0);
    assertTrue(setCookie.startsWith(OAuth2StateCookie.PLAIN_COOKIE_NAME + "="));
    assertFalse(setCookie.contains("; Secure"));

    Cookie browserCookie = parseCookie(setCookie);
    FakeResponse cbResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            "http://localhost:8080/oauth2callback",
            "code=local-code&state=" + state,
            false,
            new Cookie[] {browserCookie}),
        cbResp.asHttpServletResponse());

    assertEquals(1, tokenExchanges.get());
    assertEquals(1, callbackServlet.successCount);
    assertTrue(
        cbResp.setCookieHeaders.get(0).startsWith(OAuth2StateCookie.PLAIN_COOKIE_NAME + "=;"));
    assertFalse(cbResp.setCookieHeaders.get(0).contains("; Secure"));
  }

  @Test
  public void testCallbackRejectsMissingStateBeforeTokenExchange() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    TestCallbackServlet callbackServlet = new TestCallbackServlet(newStubFlow(tokenExchanges));
    FakeResponse cbResp = new FakeResponse();

    callbackServlet.doGet(
        newRequest(CALLBACK_BASE_URL, "code=attacker-code", true, null),
        cbResp.asHttpServletResponse());

    assertEquals(HttpServletResponse.SC_FORBIDDEN, cbResp.errorCode);
    assertEquals(0, tokenExchanges.get());
    assertEquals(0, callbackServlet.successCount);
    assertTrue(cbResp.setCookieHeaders.isEmpty());
  }

  @Test
  public void testCallbackRejectsMismatchedStateWithoutWipingValidCookie() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    TestCallbackServlet callbackServlet = new TestCallbackServlet(newStubFlow(tokenExchanges));
    Cookie validCookie =
        new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, OAuth2StateCookie.hashState("real-state"));
    FakeResponse cbResp = new FakeResponse();

    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=attacker-code&state=wrong-state",
            true,
            new Cookie[] {validCookie}),
        cbResp.asHttpServletResponse());

    assertEquals(HttpServletResponse.SC_FORBIDDEN, cbResp.errorCode);
    assertEquals(0, tokenExchanges.get());
    assertTrue(cbResp.setCookieHeaders.isEmpty());
  }

  @Test
  public void testCallbackRejectsMissingCookieWithoutEmittingClearHeader() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    TestCallbackServlet callbackServlet = new TestCallbackServlet(newStubFlow(tokenExchanges));
    FakeResponse cbResp = new FakeResponse();

    callbackServlet.doGet(
        newRequest(CALLBACK_BASE_URL, "code=attacker-code&state=some-state", true, null),
        cbResp.asHttpServletResponse());

    assertEquals(HttpServletResponse.SC_FORBIDDEN, cbResp.errorCode);
    assertEquals(0, tokenExchanges.get());
    assertTrue(cbResp.setCookieHeaders.isEmpty());
  }

  @Test
  public void testCallbackRejectsDuplicateStateQueryParameters() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    TestCallbackServlet callbackServlet = new TestCallbackServlet(newStubFlow(tokenExchanges));
    Cookie validCookie =
        new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, OAuth2StateCookie.hashState("valid-state"));

    // Duplicate literal state parameter in query string.
    FakeResponse cbResp1 = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c&state=evil&state=valid-state",
            true,
            new Cookie[] {validCookie}),
        cbResp1.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, cbResp1.errorCode);

    // Duplicate parameter whose name is percent-encoded (containers decode it to "state").
    FakeResponse cbResp2 = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c&st%61te=evil&state=valid-state",
            true,
            new Cookie[] {validCookie}),
        cbResp2.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, cbResp2.errorCode);
    assertEquals(0, tokenExchanges.get());
  }

  @Test
  public void testCallbackRejectsDuplicateStateCookies() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    TestCallbackServlet callbackServlet = new TestCallbackServlet(newStubFlow(tokenExchanges));
    Cookie attackerCookie =
        new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, OAuth2StateCookie.hashState("forged"));
    Cookie legitimateCookie =
        new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, OAuth2StateCookie.hashState("valid"));
    FakeResponse cbResp = new FakeResponse();

    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c&state=valid",
            true,
            new Cookie[] {attackerCookie, legitimateCookie}),
        cbResp.asHttpServletResponse());

    assertEquals(HttpServletResponse.SC_FORBIDDEN, cbResp.errorCode);
    assertEquals(0, tokenExchanges.get());
  }

  @Test
  public void testErrorCallbackRequiresValidState() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    TestCallbackServlet callbackServlet = new TestCallbackServlet(newStubFlow(tokenExchanges));

    // Unauthenticated error callback without state is rejected before onError.
    FakeResponse rejectedResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(CALLBACK_BASE_URL, "error=access_denied", true, null),
        rejectedResp.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, rejectedResp.errorCode);
    assertEquals(0, callbackServlet.errorCount);

    // Legitimate error callback with matching state invokes onError and clears cookie.
    Cookie validCookie =
        new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, OAuth2StateCookie.hashState("real-state"));
    FakeResponse validResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "error=access_denied&state=real-state",
            true,
            new Cookie[] {validCookie}),
        validResp.asHttpServletResponse());
    assertEquals(0, validResp.errorCode);
    assertEquals(1, callbackServlet.errorCount);
    assertTrue(validResp.setCookieHeaders.get(0).contains("Max-Age=0"));
  }

  @Test
  public void testNewLoginReplacesPendingStateAndStateIsSingleUse() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    AuthorizationCodeFlow flow = newStubFlow(tokenExchanges);
    TestAuthServlet authServlet = new TestAuthServlet(flow);
    TestCallbackServlet callbackServlet = new TestCallbackServlet(flow);

    // Start two logins in the same browser. The second replaces the first.
    FakeResponse firstResp = new FakeResponse();
    authServlet.service(
        newRequest(AUTH_BASE_URL, null, true, null), firstResp.asHttpServletResponse());
    String firstState = (String) new GenericUrl(firstResp.redirectLocation).getFirst("state");
    Cookie firstCookie = parseCookie(firstResp.setCookieHeaders.get(0));

    FakeResponse secondResp = new FakeResponse();
    authServlet.service(
        newRequest(AUTH_BASE_URL, null, true, new Cookie[] {firstCookie}),
        secondResp.asHttpServletResponse());
    String secondState = (String) new GenericUrl(secondResp.redirectLocation).getFirst("state");
    Cookie secondCookie = parseCookie(secondResp.setCookieHeaders.get(0));
    assertEquals(OAuth2StateCookie.hashState(secondState), secondCookie.getValue());

    // The older login tab is rejected and leaves the pending cookie untouched.
    FakeResponse staleResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL, "code=c1&state=" + firstState, true, new Cookie[] {secondCookie}),
        staleResp.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, staleResp.errorCode);
    assertTrue(staleResp.setCookieHeaders.isEmpty());

    // The most recent login completes and clears the cookie.
    FakeResponse latestResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL, "code=c2&state=" + secondState, true, new Cookie[] {secondCookie}),
        latestResp.asHttpServletResponse());
    assertEquals(0, latestResp.errorCode);
    assertTrue(latestResp.setCookieHeaders.get(0).contains("Max-Age=0"));

    // Replaying the same callback after the browser dropped the cookie is rejected.
    FakeResponse replayResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(CALLBACK_BASE_URL, "code=c2&state=" + secondState, true, null),
        replayResp.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, replayResp.errorCode);
    assertEquals(1, tokenExchanges.get());
  }

  @Test
  public void testCustomStateSetInOnAuthorizationIsBoundAndValidated() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    AuthorizationCodeFlow flow = newStubFlow(tokenExchanges);
    TestAuthServlet authServlet =
        new TestAuthServlet(flow) {
          @Override
          protected void onAuthorization(
              HttpServletRequest req,
              HttpServletResponse resp,
              AuthorizationCodeRequestUrl authorizationUrl)
              throws ServletException, IOException {
            authorizationUrl.setState("custom-random-state-1234567890abcdef");
            super.onAuthorization(req, resp, authorizationUrl);
          }
        };
    TestCallbackServlet callbackServlet = new TestCallbackServlet(flow);

    FakeResponse authResp = new FakeResponse();
    authServlet.service(
        newRequest(AUTH_BASE_URL, null, true, null), authResp.asHttpServletResponse());
    assertEquals(
        "custom-random-state-1234567890abcdef",
        new GenericUrl(authResp.redirectLocation).getFirst("state"));

    Cookie cookie = parseCookie(authResp.setCookieHeaders.get(0));
    FakeResponse cbResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c&state=custom-random-state-1234567890abcdef",
            true,
            new Cookie[] {cookie}),
        cbResp.asHttpServletResponse());
    assertEquals(1, tokenExchanges.get());
  }

  @Test
  public void testCustomIsValidStateOverrideAndCommittedResponseGuard() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    AuthorizationCodeFlow flow = newStubFlow(tokenExchanges);

    // Subclass validating a custom token without cookies succeeds.
    TestCallbackServlet allowingCallback =
        new TestCallbackServlet(flow) {
          @Override
          protected boolean isValidState(
              HttpServletRequest req,
              HttpServletResponse resp,
              AuthorizationCodeResponseUrl responseUrl) {
            return "app-token".equals(responseUrl.getState());
          }
        };
    FakeResponse okResp = new FakeResponse();
    allowingCallback.doGet(
        newRequest(CALLBACK_BASE_URL, "code=c&state=app-token", true, null),
        okResp.asHttpServletResponse());
    assertEquals(1, tokenExchanges.get());

    // Subclass committing a custom redirect inside isValidState does not trigger sendError(403).
    TestCallbackServlet redirectingCallback =
        new TestCallbackServlet(flow) {
          @Override
          protected boolean isValidState(
              HttpServletRequest req,
              HttpServletResponse resp,
              AuthorizationCodeResponseUrl responseUrl)
              throws IOException {
            resp.sendRedirect("/custom-error");
            return false;
          }
        };
    FakeResponse redirResp = new FakeResponse();
    redirectingCallback.doGet(
        newRequest(CALLBACK_BASE_URL, "code=c&state=bad", true, null),
        redirResp.asHttpServletResponse());
    assertEquals("/custom-error", redirResp.redirectLocation);
    assertEquals(0, redirResp.errorCode);
    assertEquals(1, tokenExchanges.get());
  }

  @Test
  public void testOnAuthorizationWarnsOnShortCustomStateAndHttpsRedirectBehindInsecureRequest()
      throws Exception {
    Logger logger = Logger.getLogger(AbstractAuthorizationCodeServlet.class.getName());
    final List<String> warnings = new ArrayList<String>();
    Handler handler =
        new Handler() {
          @Override
          public void publish(LogRecord record) {
            if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
              warnings.add(record.getMessage());
            }
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    logger.addHandler(handler);
    try {
      AuthorizationCodeFlow flow = newStubFlow(new AtomicInteger());

      // Short custom state logs warning without leaking the state value itself.
      TestAuthServlet shortStateServlet =
          new TestAuthServlet(flow) {
            @Override
            protected void onAuthorization(
                HttpServletRequest req,
                HttpServletResponse resp,
                AuthorizationCodeRequestUrl authorizationUrl)
                throws ServletException, IOException {
              authorizationUrl.setState("xyz");
              super.onAuthorization(req, resp, authorizationUrl);
            }
          };
      shortStateServlet.service(
          newRequest(AUTH_BASE_URL, null, true, null), new FakeResponse().asHttpServletResponse());
      assertEquals(1, warnings.size());
      assertTrue(warnings.get(0).contains("length 3"));
      assertFalse(warnings.get(0).contains("xyz"));

      // Strong custom state over HTTPS emits no warning.
      warnings.clear();
      TestAuthServlet strongStateServlet =
          new TestAuthServlet(flow) {
            @Override
            protected void onAuthorization(
                HttpServletRequest req,
                HttpServletResponse resp,
                AuthorizationCodeRequestUrl authorizationUrl)
                throws ServletException, IOException {
              authorizationUrl.setState("custom-random-state-1234567890abcdef");
              super.onAuthorization(req, resp, authorizationUrl);
            }
          };
      strongStateServlet.service(
          newRequest(AUTH_BASE_URL, null, true, null), new FakeResponse().asHttpServletResponse());
      assertTrue(warnings.isEmpty());

      // HTTPS redirect URI with req.isSecure() == false logs proxy warning.
      warnings.clear();
      TestAuthServlet proxyServlet = new TestAuthServlet(flow);
      FakeResponse proxyResp = new FakeResponse();
      proxyServlet.service(
          newRequest("http://app.example.com/auth", null, false, null),
          proxyResp.asHttpServletResponse());
      assertEquals(1, warnings.size());
      assertTrue(warnings.get(0).contains("isSecure()"));
      assertTrue(
          proxyResp.setCookieHeaders.get(0).startsWith(OAuth2StateCookie.PLAIN_COOKIE_NAME + "="));

      // Plain HTTP redirect URI (e.g. localhost) with req.isSecure() == false emits no warning.
      warnings.clear();
      TestAuthServlet localHttpServlet =
          new TestAuthServlet(flow) {
            @Override
            protected String getRedirectUri(HttpServletRequest req) {
              return "http://localhost:8080/oauth2callback";
            }
          };
      localHttpServlet.service(
          newRequest("http://localhost:8080/auth", null, false, null),
          new FakeResponse().asHttpServletResponse());
      assertTrue(warnings.isEmpty());
    } finally {
      logger.removeHandler(handler);
    }
  }

  private static AuthorizationCodeFlow newStubFlow(final AtomicInteger tokenExchanges) {
    return new AuthorizationCodeFlow(
        new AuthorizationCodeFlow.Builder(
            BearerToken.authorizationHeaderAccessMethod(),
            new MockHttpTransport(),
            new MockJsonFactory(),
            new GenericUrl("https://idp.example.com/token"),
            new BasicAuthentication("client-id", "client-secret"),
            "client-id",
            "https://idp.example.com/authorize")) {
      @Override
      public AuthorizationCodeTokenRequest newTokenRequest(String authorizationCode) {
        return new AuthorizationCodeTokenRequest(
            getTransport(),
            getJsonFactory(),
            new GenericUrl(getTokenServerEncodedUrl()),
            authorizationCode) {
          @Override
          public TokenResponse execute() {
            tokenExchanges.incrementAndGet();
            return new TokenResponse().setAccessToken("access-token");
          }
        };
      }
    };
  }

  private static Cookie parseCookie(String setCookieHeader) {
    String nameValue = setCookieHeader.split(";", 2)[0];
    int eq = nameValue.indexOf('=');
    return new Cookie(nameValue.substring(0, eq), nameValue.substring(eq + 1));
  }

  /**
   * Builds a GET request. {@code getParameterValues} is derived from {@code queryString} the same
   * way a servlet container decodes it.
   */
  private static HttpServletRequest newRequest(
      final String requestUrl,
      final String queryString,
      final boolean secure,
      final Cookie[] cookies)
      throws UnsupportedEncodingException {
    final Map<String, List<String>> params = parseQuery(queryString);
    return (HttpServletRequest)
        Proxy.newProxyInstance(
            HttpServletRequest.class.getClassLoader(),
            new Class<?>[] {HttpServletRequest.class},
            new InvocationHandler() {
              @Override
              public Object invoke(Object proxy, Method method, Object[] args) {
                String name = method.getName();
                if ("getRequestURL".equals(name)) {
                  return new StringBuffer(requestUrl);
                }
                if ("getQueryString".equals(name)) {
                  return queryString;
                }
                if ("isSecure".equals(name)) {
                  return Boolean.valueOf(secure);
                }
                if ("getCookies".equals(name)) {
                  return cookies;
                }
                if ("getParameterValues".equals(name)) {
                  List<String> values = params.get(args[0]);
                  return values == null ? null : values.toArray(new String[0]);
                }
                if ("getMethod".equals(name)) {
                  return "GET";
                }
                return defaultValue(method.getReturnType());
              }
            });
  }

  private static Map<String, List<String>> parseQuery(String queryString)
      throws UnsupportedEncodingException {
    Map<String, List<String>> params = new HashMap<String, List<String>>();
    if (queryString == null) {
      return params;
    }
    for (String pair : queryString.split("&")) {
      int eq = pair.indexOf('=');
      String key = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, "UTF-8");
      String value = eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), "UTF-8") : "";
      List<String> values = params.get(key);
      if (values == null) {
        values = new ArrayList<String>();
        params.put(key, values);
      }
      values.add(value);
    }
    return params;
  }

  private static Object defaultValue(Class<?> returnType) {
    if (returnType == boolean.class) {
      return Boolean.FALSE;
    }
    if (returnType == int.class) {
      return Integer.valueOf(0);
    }
    return null;
  }

  private static final class FakeResponse {
    final List<String> setCookieHeaders = new ArrayList<String>();
    String redirectLocation;
    int errorCode;
    final AtomicBoolean committed = new AtomicBoolean(false);

    HttpServletResponse asHttpServletResponse() {
      return (HttpServletResponse)
          Proxy.newProxyInstance(
              HttpServletResponse.class.getClassLoader(),
              new Class<?>[] {HttpServletResponse.class},
              new InvocationHandler() {
                @Override
                public Object invoke(Object proxy, Method method, Object[] args) {
                  String name = method.getName();
                  if ("addHeader".equals(name) && "Set-Cookie".equals(args[0])) {
                    setCookieHeaders.add((String) args[1]);
                  } else if ("sendRedirect".equals(name)) {
                    redirectLocation = (String) args[0];
                    committed.set(true);
                  } else if ("sendError".equals(name)) {
                    errorCode = ((Integer) args[0]).intValue();
                    committed.set(true);
                  } else if ("isCommitted".equals(name)) {
                    return Boolean.valueOf(committed.get());
                  }
                  return defaultValue(method.getReturnType());
                }
              });
    }
  }

  private static class TestAuthServlet extends AbstractAuthorizationCodeServlet {
    private final AuthorizationCodeFlow flow;

    TestAuthServlet(AuthorizationCodeFlow flow) {
      this.flow = flow;
    }

    @Override
    protected AuthorizationCodeFlow initializeFlow() {
      return flow;
    }

    @Override
    protected String getRedirectUri(HttpServletRequest req) {
      return CALLBACK_BASE_URL;
    }

    @Override
    protected String getUserId(HttpServletRequest req) {
      return "user-1";
    }
  }

  private static class TestCallbackServlet extends AbstractAuthorizationCodeCallbackServlet {
    private final AuthorizationCodeFlow flow;
    int successCount;
    int errorCount;

    TestCallbackServlet(AuthorizationCodeFlow flow) {
      this.flow = flow;
    }

    @Override
    protected AuthorizationCodeFlow initializeFlow() {
      return flow;
    }

    @Override
    protected String getRedirectUri(HttpServletRequest req) {
      return CALLBACK_BASE_URL;
    }

    @Override
    protected String getUserId(HttpServletRequest req) {
      return "user-1";
    }

    @Override
    protected void onSuccess(
        HttpServletRequest req, HttpServletResponse resp, Credential credential) {
      successCount++;
    }

    @Override
    protected void onError(
        HttpServletRequest req,
        HttpServletResponse resp,
        AuthorizationCodeResponseUrl errorResponse) {
      errorCount++;
    }
  }
}
