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

package com.google.api.client.extensions.servlet.auth.oauth2;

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
import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.servlet.ServletConfig;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.junit.Test;

/**
 * Tests OAuth 2.0 {@code state} generation and validation across {@link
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
        newRequest(AUTH_BASE_URL, null, true, null, null), authResp.asHttpServletResponse());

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
            new Cookie[] {browserCookie},
            Collections.singletonMap("state", new String[] {state})),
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
        newRequest("http://localhost:8080/auth", null, false, null, null),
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
            new Cookie[] {browserCookie},
            Collections.singletonMap("state", new String[] {state})),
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
        newRequest(CALLBACK_BASE_URL, "code=attacker-code", true, null, null),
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
            new Cookie[] {validCookie},
            Collections.singletonMap("state", new String[] {"wrong-state"})),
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
        newRequest(
            CALLBACK_BASE_URL,
            "code=attacker-code&state=some-state",
            true,
            null,
            Collections.singletonMap("state", new String[] {"some-state"})),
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
            new Cookie[] {validCookie},
            Collections.singletonMap("state", new String[] {"evil", "valid-state"})),
        cbResp1.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, cbResp1.errorCode);

    // Duplicate URL-encoded parameter name even when getParameterValues is null.
    FakeResponse cbResp2 = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c&st%61te=evil&state=valid-state",
            true,
            new Cookie[] {validCookie},
            null),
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
            new Cookie[] {attackerCookie, legitimateCookie},
            Collections.singletonMap("state", new String[] {"valid"})),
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
        newRequest(CALLBACK_BASE_URL, "error=access_denied", true, null, null),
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
            new Cookie[] {validCookie},
            Collections.singletonMap("state", new String[] {"real-state"})),
        validResp.asHttpServletResponse());
    assertEquals(0, validResp.errorCode);
    assertEquals(1, callbackServlet.errorCount);
    assertTrue(validResp.setCookieHeaders.get(0).contains("Max-Age=0"));
  }

  @Test
  public void testMultiTabBoundedRingAndSingleConsumption() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    AuthorizationCodeFlow flow = newStubFlow(tokenExchanges);
    TestAuthServlet authServlet = new TestAuthServlet(flow);
    TestCallbackServlet callbackServlet = new TestCallbackServlet(flow);

    // Open 6 concurrent authorization attempts, exceeding MAX_PENDING_STATES (5).
    List<String> states = new ArrayList<String>();
    Cookie currentCookie = null;
    for (int i = 0; i < 6; i++) {
      FakeResponse resp = new FakeResponse();
      Cookie[] incoming = currentCookie == null ? null : new Cookie[] {currentCookie};
      authServlet.service(
          newRequest(AUTH_BASE_URL, null, true, incoming, null), resp.asHttpServletResponse());
      String state = (String) new GenericUrl(resp.redirectLocation).getFirst("state");
      states.add(state);
      currentCookie = parseCookie(resp.setCookieHeaders.get(0));
    }

    // Oldest state (index 0) was evicted from the 5-slot ring.
    FakeResponse evictedResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c0&state=" + states.get(0),
            true,
            new Cookie[] {currentCookie},
            Collections.singletonMap("state", new String[] {states.get(0)})),
        evictedResp.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, evictedResp.errorCode);

    // Complete Tab 2 (index 1); cookie is rewritten with the remaining 4 hashes.
    FakeResponse tab2Resp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c1&state=" + states.get(1),
            true,
            new Cookie[] {currentCookie},
            Collections.singletonMap("state", new String[] {states.get(1)})),
        tab2Resp.asHttpServletResponse());
    assertEquals(0, tab2Resp.errorCode);
    assertEquals(1, tokenExchanges.get());
    assertFalse(tab2Resp.setCookieHeaders.get(0).contains("Max-Age=0"));
    Cookie updatedCookie = parseCookie(tab2Resp.setCookieHeaders.get(0));

    // Replaying Tab 2 with the updated cookie is rejected.
    FakeResponse replayResp = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c1&state=" + states.get(1),
            true,
            new Cookie[] {updatedCookie},
            Collections.singletonMap("state", new String[] {states.get(1)})),
        replayResp.asHttpServletResponse());
    assertEquals(HttpServletResponse.SC_FORBIDDEN, replayResp.errorCode);

    // Remaining 4 tabs (indices 2..5) all succeed; the last one expires the cookie.
    Cookie rollingCookie = updatedCookie;
    for (int i = 2; i < 6; i++) {
      FakeResponse resp = new FakeResponse();
      callbackServlet.doGet(
          newRequest(
              CALLBACK_BASE_URL,
              "code=c" + i + "&state=" + states.get(i),
              true,
              new Cookie[] {rollingCookie},
              Collections.singletonMap("state", new String[] {states.get(i)})),
          resp.asHttpServletResponse());
      assertEquals(0, resp.errorCode);
      if (i < 5) {
        assertFalse(resp.setCookieHeaders.get(0).contains("Max-Age=0"));
        rollingCookie = parseCookie(resp.setCookieHeaders.get(0));
      } else {
        assertTrue(resp.setCookieHeaders.get(0).contains("Max-Age=0"));
      }
    }
    assertEquals(5, tokenExchanges.get());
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
        newRequest(AUTH_BASE_URL, null, true, null, null), authResp.asHttpServletResponse());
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
            new Cookie[] {cookie},
            Collections.singletonMap(
                "state", new String[] {"custom-random-state-1234567890abcdef"})),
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
        newRequest(CALLBACK_BASE_URL, "code=c&state=app-token", true, null, null),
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
        newRequest(CALLBACK_BASE_URL, "code=c&state=bad", true, null, null),
        redirResp.asHttpServletResponse());
    assertEquals("/custom-error", redirResp.redirectLocation);
    assertEquals(0, redirResp.errorCode);
    assertEquals(1, tokenExchanges.get());
  }

  @Test
  public void testInitWarnsOnlyWhenDirectlyRegisteredWithoutPairedAuthServlet() throws Exception {
    Logger logger = Logger.getLogger(AbstractAuthorizationCodeCallbackServlet.class.getName());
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

      // Case 1: Callback registered directly without any AbstractAuthorizationCodeServlet -> warns.
      TestCallbackServlet unpaired = new TestCallbackServlet(flow);
      unpaired.init(
          newServletConfig(Collections.singletonMap("cb", unpaired.getClass().getName())));
      assertEquals(1, warnings.size());
      assertTrue(warnings.get(0).contains("isValidState()"));

      // Case 2: Both callback and auth servlet registered -> no warning.
      warnings.clear();
      Map<String, String> pairedRegs = new HashMap<String, String>();
      pairedRegs.put("auth", TestAuthServlet.class.getName());
      pairedRegs.put("cb", unpaired.getClass().getName());
      unpaired.init(newServletConfig(pairedRegs));
      assertTrue(warnings.isEmpty());

      // Case 3: Callback overrides isValidState -> no warning even without paired auth servlet.
      warnings.clear();
      TestCallbackServlet customValidator =
          new TestCallbackServlet(flow) {
            @Override
            protected boolean isValidState(
                HttpServletRequest req,
                HttpServletResponse resp,
                AuthorizationCodeResponseUrl responseUrl) {
              return true;
            }
          };
      customValidator.init(
          newServletConfig(Collections.singletonMap("cb", customValidator.getClass().getName())));
      assertTrue(warnings.isEmpty());

      // Case 4: Servlets managed via a front-controller filter (callback not in ServletContext
      // registrations) -> no false-positive warning.
      warnings.clear();
      unpaired.init(newServletConfig(Collections.singletonMap("default", "java.lang.Object")));
      assertTrue(warnings.isEmpty());

      // Case 5: Subclass overrides init() without calling super.init() -> still warns.
      warnings.clear();
      TestCallbackServlet overridesNoArgInit =
          new TestCallbackServlet(flow) {
            @Override
            public void init() {
              // Intentionally omits super.init().
            }
          };
      overridesNoArgInit.init(
          newServletConfig(
              Collections.singletonMap("cb", overridesNoArgInit.getClass().getName())));
      assertEquals(1, warnings.size());
      assertTrue(warnings.get(0).contains("isValidState()"));
    } finally {
      logger.removeHandler(handler);
    }
  }

  @Test
  public void testVerifyDropsMalformedEntriesDuplicatesAndCapsRemainingRing() throws Exception {
    AtomicInteger tokenExchanges = new AtomicInteger();
    TestCallbackServlet callbackServlet = new TestCallbackServlet(newStubFlow(tokenExchanges));
    String matchedHash = OAuth2StateCookie.hashState("valid-state");
    String otherHash = OAuth2StateCookie.hashState("other-tab-state");

    // Malformed trailing entry is dropped and never reflected into Set-Cookie.
    Cookie malformedCookie =
        new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, matchedHash + ".bad; Domain=.evil.com");
    FakeResponse resp1 = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c1&state=valid-state",
            true,
            new Cookie[] {malformedCookie},
            Collections.singletonMap("state", new String[] {"valid-state"})),
        resp1.asHttpServletResponse());
    assertEquals(0, resp1.errorCode);
    assertEquals(1, resp1.setCookieHeaders.size());
    assertTrue(resp1.setCookieHeaders.get(0).contains("Max-Age=0"));
    assertFalse(resp1.setCookieHeaders.get(0).contains("evil.com"));

    // Valid sibling hash survives while malformed segment is stripped.
    Cookie mixedCookie =
        new Cookie(
            OAuth2StateCookie.HOST_COOKIE_NAME,
            matchedHash + "." + otherHash + ".injected; Path=/evil");
    FakeResponse resp2 = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c2&state=valid-state",
            true,
            new Cookie[] {mixedCookie},
            Collections.singletonMap("state", new String[] {"valid-state"})),
        resp2.asHttpServletResponse());
    assertEquals(0, resp2.errorCode);
    assertEquals(otherHash, parseCookie(resp2.setCookieHeaders.get(0)).getValue());
    assertFalse(resp2.setCookieHeaders.get(0).contains("injected"));

    // Duplicate copies of the matched hash are all removed so replay cannot succeed.
    Cookie duplicateHashCookie =
        new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, matchedHash + "." + matchedHash);
    FakeResponse resp3 = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c3&state=valid-state",
            true,
            new Cookie[] {duplicateHashCookie},
            Collections.singletonMap("state", new String[] {"valid-state"})),
        resp3.asHttpServletResponse());
    assertEquals(0, resp3.errorCode);
    assertTrue(resp3.setCookieHeaders.get(0).contains("Max-Age=0"));

    // Oversized cookie with 7 valid hashes is capped to MAX_PENDING_STATES (5) on rewrite.
    StringBuilder oversized = new StringBuilder(matchedHash);
    List<String> extraHashes = new ArrayList<String>();
    for (int i = 0; i < 6; i++) {
      String hash = OAuth2StateCookie.hashState("extra-tab-" + i);
      extraHashes.add(hash);
      oversized.append('.').append(hash);
    }
    Cookie oversizedCookie = new Cookie(OAuth2StateCookie.HOST_COOKIE_NAME, oversized.toString());
    FakeResponse resp4 = new FakeResponse();
    callbackServlet.doGet(
        newRequest(
            CALLBACK_BASE_URL,
            "code=c4&state=valid-state",
            true,
            new Cookie[] {oversizedCookie},
            Collections.singletonMap("state", new String[] {"valid-state"})),
        resp4.asHttpServletResponse());
    assertEquals(0, resp4.errorCode);
    String[] rewrittenEntries = parseCookie(resp4.setCookieHeaders.get(0)).getValue().split("\\.");
    assertEquals(OAuth2StateCookie.MAX_PENDING_STATES, rewrittenEntries.length);
    assertEquals(extraHashes.get(1), rewrittenEntries[0]);
    assertEquals(extraHashes.get(5), rewrittenEntries[4]);
    assertEquals(4, tokenExchanges.get());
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
          newRequest(AUTH_BASE_URL, null, true, null, null),
          new FakeResponse().asHttpServletResponse());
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
          newRequest(AUTH_BASE_URL, null, true, null, null),
          new FakeResponse().asHttpServletResponse());
      assertTrue(warnings.isEmpty());

      // HTTPS redirect URI with req.isSecure() == false logs proxy warning.
      warnings.clear();
      TestAuthServlet proxyServlet = new TestAuthServlet(flow);
      FakeResponse proxyResp = new FakeResponse();
      proxyServlet.service(
          newRequest("http://app.example.com/auth", null, false, null, null),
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
          newRequest("http://localhost:8080/auth", null, false, null, null),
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

  private static HttpServletRequest newRequest(
      final String requestUrl,
      final String queryString,
      final boolean secure,
      final Cookie[] cookies,
      final Map<String, String[]> paramValues) {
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
                  return paramValues == null ? null : paramValues.get(args[0]);
                }
                if ("getMethod".equals(name)) {
                  return "GET";
                }
                return defaultValue(method.getReturnType());
              }
            });
  }

  private static ServletConfig newServletConfig(final Map<String, String> servletClassNames) {
    final Map<String, Object> registrations = new HashMap<String, Object>();
    for (Map.Entry<String, String> entry : servletClassNames.entrySet()) {
      registrations.put(entry.getKey(), new PrivateServletRegistration(entry.getValue()));
    }
    final ServletContext context =
        (ServletContext)
            Proxy.newProxyInstance(
                ServletContext.class.getClassLoader(),
                new Class<?>[] {ServletContext.class, Servlet30Context.class},
                new InvocationHandler() {
                  @Override
                  public Object invoke(Object proxy, Method method, Object[] args) {
                    if ("getServletRegistrations".equals(method.getName())) {
                      return registrations;
                    }
                    return defaultValue(method.getReturnType());
                  }
                });
    return (ServletConfig)
        Proxy.newProxyInstance(
            ServletConfig.class.getClassLoader(),
            new Class<?>[] {ServletConfig.class},
            new InvocationHandler() {
              @Override
              public Object invoke(Object proxy, Method method, Object[] args) {
                if ("getServletContext".equals(method.getName())) {
                  return context;
                }
                return defaultValue(method.getReturnType());
              }
            });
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

  /** Simulates the Servlet 3.0+ {@code getServletRegistrations()} method on a Servlet 2.5 proxy. */
  public interface Servlet30Context {
    Map<String, ?> getServletRegistrations();
  }

  /** Simulates the Servlet 3.0+ {@code Registration#getClassName()} public interface. */
  public interface Servlet30Registration {
    String getClassName();
  }

  /**
   * Non-public registration implementation (analogous to Jetty's protected {@code
   * ServletHolder.Registration}) verifying reflective lookup resolves the public interface method.
   */
  private static final class PrivateServletRegistration implements Servlet30Registration {
    private final String className;

    PrivateServletRegistration(String className) {
      this.className = className;
    }

    @Override
    public String getClassName() {
      return className;
    }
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
