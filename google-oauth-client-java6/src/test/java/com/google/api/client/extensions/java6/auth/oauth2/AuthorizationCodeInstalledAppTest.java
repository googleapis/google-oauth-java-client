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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.auth.oauth2.AuthorizationCodeRequestUrl;
import com.google.api.client.auth.oauth2.BearerToken;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.http.BasicAuthentication;
import com.google.api.client.http.GenericUrl;
import com.google.api.client.http.LowLevelHttpRequest;
import com.google.api.client.http.LowLevelHttpResponse;
import com.google.api.client.json.gson.GsonFactory;
import com.google.api.client.testing.http.MockHttpTransport;
import com.google.api.client.testing.http.MockLowLevelHttpRequest;
import com.google.api.client.testing.http.MockLowLevelHttpResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.Test;

/** Tests {@link AuthorizationCodeInstalledApp}. */
public class AuthorizationCodeInstalledAppTest {

  private static final String REDIRECT_URI = "http://localhost:8080/Callback";
  private static final String AUTH_URL = "https://example.com/auth";
  private static final GenericUrl TOKEN_URL = new GenericUrl("https://example.com/token");

  @Test
  public void testAuthorize_stateAwareReceiverGeneratesAndValidatesState() throws IOException {
    final AtomicInteger tokenRequests = new AtomicInteger();
    AuthorizationCodeFlow flow = newFlow(tokenRequests);
    final AtomicReference<String> browsedUrl = new AtomicReference<String>();
    final RecordingStateAwareReceiver receiver =
        new RecordingStateAwareReceiver("auth-code-1", null);

    AuthorizationCodeInstalledApp app =
        new AuthorizationCodeInstalledApp(
            flow,
            receiver,
            new AuthorizationCodeInstalledApp.Browser() {
              @Override
              public void browse(String url) {
                browsedUrl.set(url);
              }
            });

    Credential credential = app.authorize("user-1");

    assertNotNull(credential);
    assertEquals("access-token-1", credential.getAccessToken());
    assertEquals(1, tokenRequests.get());
    assertTrue(receiver.stopped);
    assertFalse(receiver.legacyWaitCalled);
    assertNotNull(receiver.receivedExpectedState);
    // 32 random bytes encoded as unpadded URL-safe Base64 is 43 characters.
    assertEquals(43, receiver.receivedExpectedState.length());

    GenericUrl parsedUrl = new GenericUrl(browsedUrl.get());
    assertEquals(receiver.receivedExpectedState, parsedUrl.getFirst("state"));
  }

  @Test
  public void testAuthorize_stateAwareReceiverGeneratesDistinctStates() throws IOException {
    AuthorizationCodeFlow flow = newFlow(new AtomicInteger());
    RecordingStateAwareReceiver firstReceiver = new RecordingStateAwareReceiver("code-1", null);
    RecordingStateAwareReceiver secondReceiver = new RecordingStateAwareReceiver("code-2", null);

    AuthorizationCodeInstalledApp.Browser noopBrowser =
        new AuthorizationCodeInstalledApp.Browser() {
          @Override
          public void browse(String url) {}
        };

    new AuthorizationCodeInstalledApp(flow, firstReceiver, noopBrowser).authorize("user-1");
    new AuthorizationCodeInstalledApp(flow, secondReceiver, noopBrowser).authorize("user-2");

    assertNotNull(firstReceiver.receivedExpectedState);
    assertNotNull(secondReceiver.receivedExpectedState);
    assertNotEquals(firstReceiver.receivedExpectedState, secondReceiver.receivedExpectedState);
  }

  @Test
  public void testAuthorize_stateMismatchAbortsBeforeTokenExchange() throws IOException {
    final AtomicInteger tokenRequests = new AtomicInteger();
    AuthorizationCodeFlow flow = newFlow(tokenRequests);
    RecordingStateAwareReceiver receiver =
        new RecordingStateAwareReceiver("auth-code-1", new IOException("Invalid state"));

    AuthorizationCodeInstalledApp app =
        new AuthorizationCodeInstalledApp(
            flow,
            receiver,
            new AuthorizationCodeInstalledApp.Browser() {
              @Override
              public void browse(String url) {}
            });

    try {
      app.authorize("user-1");
      fail("Expected IOException when receiver rejects state");
    } catch (IOException expected) {
      assertEquals("Invalid state", expected.getMessage());
    }

    assertEquals(0, tokenRequests.get());
    assertTrue(receiver.stopped);
  }

  @Test
  public void testAuthorize_subclassCustomStateIsValidated() throws IOException {
    final AtomicInteger tokenRequests = new AtomicInteger();
    AuthorizationCodeFlow flow = newFlow(tokenRequests);
    final RecordingStateAwareReceiver receiver = new RecordingStateAwareReceiver("code-1", null);
    final AtomicReference<String> browsedUrl = new AtomicReference<String>();

    AuthorizationCodeInstalledApp app =
        new AuthorizationCodeInstalledApp(
            flow,
            receiver,
            new AuthorizationCodeInstalledApp.Browser() {
              @Override
              public void browse(String url) {
                browsedUrl.set(url);
              }
            }) {
          @Override
          protected void onAuthorization(AuthorizationCodeRequestUrl authorizationUrl)
              throws IOException {
            assertNotNull(authorizationUrl.getState());
            authorizationUrl.setState("custom-random-state-value");
            super.onAuthorization(authorizationUrl);
          }
        };

    app.authorize("user-1");

    assertEquals("custom-random-state-value", receiver.receivedExpectedState);
    assertEquals("custom-random-state-value", new GenericUrl(browsedUrl.get()).getFirst("state"));
    assertEquals(1, tokenRequests.get());
  }

  @Test
  public void testAuthorize_subclassClearingStateAbortsWithoutCallingWaitForCode()
      throws IOException {
    assertSubclassClearedStateRejected(null);
    assertSubclassClearedStateRejected("");
  }

  private static void assertSubclassClearedStateRejected(final String clearedState)
      throws IOException {
    final AtomicInteger tokenRequests = new AtomicInteger();
    AuthorizationCodeFlow flow = newFlow(tokenRequests);
    final RecordingStateAwareReceiver receiver = new RecordingStateAwareReceiver("code-1", null);

    AuthorizationCodeInstalledApp app =
        new AuthorizationCodeInstalledApp(
            flow,
            receiver,
            new AuthorizationCodeInstalledApp.Browser() {
              @Override
              public void browse(String url) {}
            }) {
          @Override
          protected void onAuthorization(AuthorizationCodeRequestUrl authorizationUrl)
              throws IOException {
            authorizationUrl.setState(clearedState);
            super.onAuthorization(authorizationUrl);
          }
        };

    try {
      app.authorize("user-1");
      fail("Expected IOException when subclass clears state");
    } catch (IOException expected) {
      assertTrue(expected.getMessage().contains("Invalid OAuth 2.0 state parameter"));
    }

    assertFalse(receiver.stateAwareWaitCalled);
    assertFalse(receiver.legacyWaitCalled);
    assertEquals(0, tokenRequests.get());
    assertTrue(receiver.stopped);
  }

  @Test
  public void testAuthorize_nonStateAwareReceiverUsesLegacyWaitForCodeAndLogsWarning()
      throws IOException {
    final AtomicInteger tokenRequests = new AtomicInteger();
    AuthorizationCodeFlow flow = newFlow(tokenRequests);
    final AtomicReference<String> browsedUrl = new AtomicReference<String>();
    final LegacyReceiver receiver = new LegacyReceiver("legacy-code");
    final List<LogRecord> warnings = new ArrayList<LogRecord>();
    Logger logger = Logger.getLogger(AuthorizationCodeInstalledApp.class.getName());
    Handler captureHandler = new WarningCaptureHandler(warnings);
    logger.addHandler(captureHandler);
    try {
      AuthorizationCodeInstalledApp app =
          new AuthorizationCodeInstalledApp(
              flow,
              receiver,
              new AuthorizationCodeInstalledApp.Browser() {
                @Override
                public void browse(String url) {
                  browsedUrl.set(url);
                }
              });

      Credential credential = app.authorize("user-1");

      assertNotNull(credential);
      assertEquals("access-token-1", credential.getAccessToken());
      assertTrue(receiver.waitCalled);
      assertTrue(receiver.stopped);
      assertNull(new GenericUrl(browsedUrl.get()).getFirst("state"));
      assertEquals(1, tokenRequests.get());
      assertEquals(1, warnings.size());
      assertTrue(warnings.get(0).getMessage().contains("StateAwareVerificationCodeReceiver"));
    } finally {
      logger.removeHandler(captureHandler);
    }
  }

  @Test
  public void testAuthorize_promptReceiverDoesNotLogStateWarning() throws IOException {
    final AtomicInteger tokenRequests = new AtomicInteger();
    AuthorizationCodeFlow flow = newFlow(tokenRequests);
    final List<LogRecord> warnings = new ArrayList<LogRecord>();
    Logger logger = Logger.getLogger(AuthorizationCodeInstalledApp.class.getName());
    Handler captureHandler = new WarningCaptureHandler(warnings);
    logger.addHandler(captureHandler);
    try {
      AbstractPromptReceiver promptReceiver =
          new AbstractPromptReceiver() {
            @Override
            public String getRedirectUri() {
              return "urn:ietf:wg:oauth:2.0:oob";
            }

            @Override
            public String waitForCode() {
              return "prompt-code";
            }
          };
      AuthorizationCodeInstalledApp app =
          new AuthorizationCodeInstalledApp(
              flow,
              promptReceiver,
              new AuthorizationCodeInstalledApp.Browser() {
                @Override
                public void browse(String url) {}
              });

      Credential credential = app.authorize("user-1");

      assertNotNull(credential);
      assertEquals(1, tokenRequests.get());
      assertTrue(warnings.isEmpty());
    } finally {
      logger.removeHandler(captureHandler);
    }
  }

  private static AuthorizationCodeFlow newFlow(final AtomicInteger tokenRequests) {
    MockHttpTransport transport =
        new MockHttpTransport() {
          @Override
          public LowLevelHttpRequest buildRequest(String method, String url) {
            tokenRequests.incrementAndGet();
            return new MockLowLevelHttpRequest(url) {
              @Override
              public LowLevelHttpResponse execute() {
                MockLowLevelHttpResponse response = new MockLowLevelHttpResponse();
                response.setContentType("application/json");
                response.setContent(
                    "{\"access_token\":\"access-token-1\",\"token_type\":\"Bearer\"}");
                return response;
              }
            };
          }
        };
    return new AuthorizationCodeFlow.Builder(
            BearerToken.authorizationHeaderAccessMethod(),
            transport,
            GsonFactory.getDefaultInstance(),
            TOKEN_URL,
            new BasicAuthentication("client-id", "client-secret"),
            "client-id",
            AUTH_URL)
        .build();
  }

  private static final class RecordingStateAwareReceiver
      implements StateAwareVerificationCodeReceiver {
    private final String codeToReturn;
    private final IOException failureToThrow;
    String receivedExpectedState;
    boolean stateAwareWaitCalled;
    boolean legacyWaitCalled;
    boolean stopped;

    RecordingStateAwareReceiver(String codeToReturn, IOException failureToThrow) {
      this.codeToReturn = codeToReturn;
      this.failureToThrow = failureToThrow;
    }

    @Override
    public String getRedirectUri() {
      return REDIRECT_URI;
    }

    @Override
    public String waitForCode() {
      legacyWaitCalled = true;
      return codeToReturn;
    }

    @Override
    public String waitForCode(String expectedState) throws IOException {
      stateAwareWaitCalled = true;
      receivedExpectedState = expectedState;
      if (failureToThrow != null) {
        throw failureToThrow;
      }
      return codeToReturn;
    }

    @Override
    public void stop() {
      stopped = true;
    }
  }

  private static final class LegacyReceiver implements VerificationCodeReceiver {
    private final String codeToReturn;
    boolean waitCalled;
    boolean stopped;

    LegacyReceiver(String codeToReturn) {
      this.codeToReturn = codeToReturn;
    }

    @Override
    public String getRedirectUri() {
      return REDIRECT_URI;
    }

    @Override
    public String waitForCode() {
      waitCalled = true;
      return codeToReturn;
    }

    @Override
    public void stop() {
      stopped = true;
    }
  }

  private static final class WarningCaptureHandler extends Handler {
    private final List<LogRecord> warnings;

    WarningCaptureHandler(List<LogRecord> warnings) {
      this.warnings = warnings;
    }

    @Override
    public void publish(LogRecord record) {
      if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
        warnings.add(record);
      }
    }

    @Override
    public void flush() {}

    @Override
    public void close() {}
  }
}
