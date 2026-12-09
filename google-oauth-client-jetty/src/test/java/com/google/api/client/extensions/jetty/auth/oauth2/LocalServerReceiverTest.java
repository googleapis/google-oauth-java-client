/*
 * Copyright (c) 2016 Google Inc.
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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.google.common.io.CharStreams;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class LocalServerReceiverTest {

  @Test
  public void testActualPort() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      receiver.getRedirectUri();
      assertNotEquals(0, receiver.getPort());
      assertNotEquals(-1, receiver.getPort());
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testDefaultBindsToLoopback() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      assertEquals("localhost", receiver.getBindAddress());
      receiver.getRedirectUri();
      InetSocketAddress bound = receiver.getBoundAddress();
      assertFalse(
          "callback server must not bind to all interfaces by default",
          bound.getAddress().isAnyLocalAddress());
      assertTrue(bound.getAddress().isLoopbackAddress());
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testSetHostBindsToConfiguredHost() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver.Builder().setHost("127.0.0.1").build();

    try {
      assertEquals("127.0.0.1", receiver.getBindAddress());
      String redirectUri = receiver.getRedirectUri();
      assertEquals("http://127.0.0.1:" + receiver.getPort() + "/Callback", redirectUri);
      InetSocketAddress bound = receiver.getBoundAddress();
      assertEquals("127.0.0.1", bound.getAddress().getHostAddress());
      assertNotEquals(0, receiver.getPort());
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testSetBindAddressOverridesListenInterface() throws IOException {
    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder().setHost("localhost").setBindAddress("127.0.0.1").build();

    try {
      assertEquals("127.0.0.1", receiver.getBindAddress());
      String redirectUri = receiver.getRedirectUri();
      assertEquals("http://localhost:" + receiver.getPort() + "/Callback", redirectUri);
      InetSocketAddress bound = receiver.getBoundAddress();
      assertEquals("127.0.0.1", bound.getAddress().getHostAddress());
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testEmptyBindAddressDefaultsToHost() {
    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder().setHost("127.0.0.1").setBindAddress("").build();
    assertEquals("127.0.0.1", receiver.getBindAddress());
  }

  @Test
  public void testRedirectUri() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver("localhost", -1, null, null);

    try {
      String localEndpoint = receiver.getRedirectUri();
      assertEquals("http://localhost:" + receiver.getPort() + "/Callback", localEndpoint);
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testCallbackPath() throws IOException {
    final String CALLBACK_PATH = "/Some/other/path";
    LocalServerReceiver receiver =
        new LocalServerReceiver("localhost", null, -1, CALLBACK_PATH, null, null);

    HttpURLConnection connection = null;
    try {
      String localEndpoint = receiver.getRedirectUri();
      assertEquals("http://localhost:" + receiver.getPort() + CALLBACK_PATH, localEndpoint);

      // Check that callback handler is accessible
      URL url = new URL(localEndpoint);
      connection = (HttpURLConnection) url.openConnection();
      connection.setConnectTimeout(2000 /* ms */);
      connection.setReadTimeout(2000 /* ms */);
      int responseCode = connection.getResponseCode();
      assertEquals(200, responseCode);
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
      receiver.stop();
    }
  }

  boolean forkTermianted;
  String authCode;
  String error;

  @Test
  public void testPrematureStopCancelsWaitForCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      receiver.getRedirectUri();

      receiver.stop();
      Thread fork = runWaitForCodeThread(receiver);

      verifyForkTermination(fork);
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testStopCancelsWaitForCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      receiver.getRedirectUri();

      Thread fork = runWaitForCodeThread(receiver);
      Thread.sleep(100 /* ms */); // Sleep for a while to make fork run into waitForCode().
      receiver.stop();

      verifyForkTermination(fork);
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testPrematureLoginCancelsWaitForCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      String localEndpoint = receiver.getRedirectUri();

      sendSuccessLoginResult(localEndpoint);
      Thread fork = runWaitForCodeThread(receiver);

      verifyForkTermination(fork);
      verifyLoginSuccess();
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testLoginCancelsWaitForCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      String localEndpoint = receiver.getRedirectUri(); // Start the server.

      Thread fork = runWaitForCodeThread(receiver);
      Thread.sleep(100 /* ms */); // Sleep for a while to make fork run into waitForCode().
      sendSuccessLoginResult(localEndpoint);

      verifyForkTermination(fork);
      verifyLoginSuccess();
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testPrematureLoginErrorCancelsWaitForCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      String localEndpoint = receiver.getRedirectUri();

      sendFailureLoginResult(localEndpoint);
      Thread fork = runWaitForCodeThread(receiver);

      verifyForkTermination(fork);
      verifyLoginFailure();
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testLoginErrorCancelsWaitForCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      String localEndpoint = receiver.getRedirectUri(); // Start the server.

      Thread fork = runWaitForCodeThread(receiver);
      Thread.sleep(100 /* ms */); // Sleep for a while to make fork run into waitForCode().
      sendFailureLoginResult(localEndpoint);

      verifyForkTermination(fork);
      verifyLoginFailure();
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeIsBlocked() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      receiver.getRedirectUri();

      runWaitForCodeThread(receiver);
      Thread.sleep(200);
      assertFalse(forkTermianted);
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testStopDoesNotChangeAuthCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      String localEndpoint = receiver.getRedirectUri(); // Start the server.

      Thread fork = runWaitForCodeThread(receiver);
      Thread.sleep(100 /* ms */); // Sleep for a while to make fork run into waitForCode().
      sendSuccessLoginResult(localEndpoint);
      receiver.stop();

      verifyForkTermination(fork);
      verifyLoginSuccess();
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testStopDoesNotChangeErrorCode() throws IOException, InterruptedException {
    final LocalServerReceiver receiver = new LocalServerReceiver();

    try {
      String localEndpoint = receiver.getRedirectUri();

      Thread fork = runWaitForCodeThread(receiver);
      Thread.sleep(100 /* ms */); // Sleep for a while to make fork run into waitForCode().
      sendFailureLoginResult(localEndpoint);
      receiver.stop();

      verifyForkTermination(fork);
      verifyLoginFailure();
    } finally {
      receiver.stop();
    }
  }

  private Thread runWaitForCodeThread(final LocalServerReceiver receiver) {
    Thread fork =
        new Thread(
            new Runnable() {
              @Override
              public void run() {
                try {
                  authCode = receiver.waitForCode();
                } catch (IOException ioe) {
                  error = ioe.getMessage();
                } finally {
                  forkTermianted = true;
                }
              }
            });
    fork.start();
    return fork;
  }

  private void verifyForkTermination(Thread fork) throws InterruptedException {
    fork.join(3000 /* ms */); // Test should pass right away. Don't wait too long.
    assertTrue(forkTermianted);
  }

  private void verifyLoginSuccess() {
    assertEquals(authCode, "some-authorization-code");
    assertNull(error);
  }

  private void verifyLoginFailure() {
    assertNull(authCode);
    assertTrue(error.contains("some-error"));
  }

  private int responseCode;
  private String responseOutput;
  private String redirectedLandingPageUrl;

  @Test
  public void testSuccessLandingPage() throws IOException, InterruptedException {
    String successLandingPageUrl = "https://www.example.com/my-success-landing-page";
    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder().setLandingPages(successLandingPageUrl, null).build();

    try {
      sendSuccessLoginResult(receiver.getRedirectUri());
      verifyRedirectedLandingPageUrl(successLandingPageUrl);
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testFailureLandingPage() throws IOException {
    String failureLandingPageUrl = "https://www.example.com/my-failure-landing-page";
    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder().setLandingPages(null, failureLandingPageUrl).build();

    try {
      sendFailureLoginResult(receiver.getRedirectUri());
      verifyRedirectedLandingPageUrl(failureLandingPageUrl);
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testDefaultSuccessLandingPage() throws IOException {
    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder().setLandingPages(null, null).build();

    try {
      sendSuccessLoginResult(receiver.getRedirectUri());
      verifyDefaultLandingPage();
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testDefaultFailureLandingPage() throws IOException {
    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder().setLandingPages(null, null).build();

    try {
      sendFailureLoginResult(receiver.getRedirectUri());
      verifyDefaultLandingPage();
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeWithValidState() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?code=some-authorization-code&state=expected-state");
      assertEquals("some-authorization-code", receiver.waitForCode("expected-state"));
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeWithUrlEncodedParameters() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?code=abc%3D%3D&state=part1%26part2%3Dval%2B1");
      assertEquals("abc==", receiver.waitForCode("part1&part2=val+1"));
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeRejectsMissingState() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?code=some-authorization-code");
      try {
        receiver.waitForCode("expected-state");
        fail("Expected IOException for missing state");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Invalid OAuth 2.0 state parameter"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeRejectsMismatchedState() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?code=some-authorization-code&state=wrong-state");
      try {
        receiver.waitForCode("expected-state");
        fail("Expected IOException for mismatched state");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Invalid OAuth 2.0 state parameter"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeRejectsNullOrEmptyExpectedStateWithoutBlocking() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      receiver.getRedirectUri();
      try {
        receiver.waitForCode(null);
        fail("Expected IOException for null expectedState");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Invalid OAuth 2.0 state parameter"));
      }
      try {
        receiver.waitForCode("");
        fail("Expected IOException for empty expectedState");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Invalid OAuth 2.0 state parameter"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeRejectsSpoofedErrorWithInvalidState() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?error=spoofed-error-message&state=wrong-state");
      try {
        receiver.waitForCode("expected-state");
        fail("Expected IOException for invalid state on error callback");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Invalid OAuth 2.0 state parameter"));
        assertFalse(expected.getMessage().contains("spoofed-error-message"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodePropagatesErrorWhenStateMatches() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?error=access_denied&state=expected-state");
      try {
        receiver.waitForCode("expected-state");
        fail("Expected IOException for OAuth error");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("access_denied"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeRejectsEmptyCodeWithValidState() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?code=&state=expected-state");
      try {
        receiver.waitForCode("expected-state");
        fail("Expected IOException for empty authorization code");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Missing authorization code"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testWaitForCodeWithStateReportsStopCleanly() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      receiver.getRedirectUri();
      receiver.stop();
      try {
        receiver.waitForCode("expected-state");
        fail("Expected IOException when stopped before callback");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Verification code receiver stopped"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testSecondRequestCannotOverwriteLatchedCallback() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();
      sendLoginResult(localEndpoint, "?code=first-code&state=wrong-state");
      sendLoginResult(localEndpoint, "?code=second-code&state=expected-state");
      try {
        receiver.waitForCode("expected-state");
        fail("Expected first latched callback with invalid state to be rejected");
      } catch (IOException expected) {
        assertTrue(expected.getMessage().contains("Invalid OAuth 2.0 state parameter"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testNonCallbackAndMalformedRequestsAreIgnoredBeforeRealCallback() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String localEndpoint = receiver.getRedirectUri();

      assertEquals(405, sendRawRequest("POST", localEndpoint + "?code=bad&state=bad"));
      assertEquals(400, sendRawRequest("GET", localEndpoint + "?code=bad&state=%ZZ"));
      assertEquals(400, sendRawRequest("GET", localEndpoint + "?code=bad&state=one&state=two"));
      assertEquals(
          400, sendRawRequest("GET", localEndpoint + "?code=one&code=two&state=expected-state"));
      assertEquals(200, sendRawRequest("GET", localEndpoint));
      assertEquals(404, sendRawRequest("GET", localEndpoint + "/favicon.ico"));

      sendLoginResult(localEndpoint, "?code=real-code&state=expected-state");
      assertEquals("real-code", receiver.waitForCode("expected-state"));
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testReceiverCanBeReusedAcrossMultipleAuthorizations() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      // First authorization flow succeeds with state-1.
      String firstEndpoint = receiver.getRedirectUri();
      sendLoginResult(firstEndpoint, "?code=code-1&state=state-1");
      assertEquals("code-1", receiver.waitForCode("state-1"));
      receiver.stop();

      // Second authorization flow is stopped before any callback arrives (leaving an unconsumed
      // stop permit if not drained on reuse).
      receiver.getRedirectUri();
      receiver.stop();

      // Third authorization flow resets state and permits cleanly and succeeds with state-3.
      String thirdEndpoint = receiver.getRedirectUri();
      sendLoginResult(thirdEndpoint, "?code=code-3&state=state-3");
      assertEquals("code-3", receiver.waitForCode("state-3"));
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testEphemeralPortReuseAllocatesFreshPortWhenPreviousPortIsOccupied()
      throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      receiver.getRedirectUri();
      InetSocketAddress firstBound = receiver.getBoundAddress();
      receiver.stop();

      // Occupy the previous ephemeral port so reuse must ask the OS for a fresh ephemeral port.
      try (ServerSocket blocker =
          new ServerSocket(firstBound.getPort(), 1, firstBound.getAddress())) {
        String secondEndpoint = receiver.getRedirectUri();
        assertNotEquals(firstBound.getPort(), receiver.getPort());
        sendLoginResult(secondEndpoint, "?code=code-2&state=state-2");
        assertEquals("code-2", receiver.waitForCode("state-2"));
      }
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testDoubleGetRedirectUriStopsPreviousServer() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    try {
      String firstEndpoint = receiver.getRedirectUri();
      sendLoginResult(firstEndpoint, "?code=stale-code&state=stale-state");

      String secondEndpoint = receiver.getRedirectUri();
      if (!firstEndpoint.equals(secondEndpoint)) {
        try {
          sendRawRequest("GET", firstEndpoint);
          fail("Expected previous server to be stopped");
        } catch (IOException expected) {
          // Expected because the first server was stopped before starting the second one.
        }
      }

      sendLoginResult(secondEndpoint, "?code=code-2&state=state-2");
      assertEquals("code-2", receiver.waitForCode("state-2"));
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testDoubleGetRedirectUriOnFixedPortRebindsCleanly() throws IOException {
    int fixedPort;
    try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      fixedPort = probe.getLocalPort();
    }

    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder().setHost("127.0.0.1").setPort(fixedPort).build();
    try {
      String firstEndpoint = receiver.getRedirectUri();
      String secondEndpoint = receiver.getRedirectUri();
      assertEquals(firstEndpoint, secondEndpoint);

      sendLoginResult(secondEndpoint, "?code=code-fixed&state=state-fixed");
      assertEquals("code-fixed", receiver.waitForCode("state-fixed"));
    } finally {
      receiver.stop();
    }
  }

  @Test
  public void testStartupFailureReleasesBoundSocket() throws IOException {
    int freePort;
    try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      freePort = probe.getLocalPort();
    }

    LocalServerReceiver receiver =
        new LocalServerReceiver.Builder()
            .setHost("127.0.0.1")
            .setPort(freePort)
            .setCallbackPath("missing-leading-slash")
            .build();
    try {
      receiver.getRedirectUri();
      fail("Expected IllegalArgumentException for invalid callback path");
    } catch (IllegalArgumentException expected) {
      // Expected from HttpServer.createContext when path does not start with '/'.
    } finally {
      receiver.stop();
    }

    // Rebinding the same port succeeds immediately if the failed startup released the socket.
    try (ServerSocket verifyFree =
        new ServerSocket(freePort, 1, InetAddress.getByName("127.0.0.1"))) {
      assertEquals(freePort, verifyFree.getLocalPort());
    }
  }

  @Test
  public void testDefaultLandingPageSetsContentTypeAndCacheControlHeaders() throws IOException {
    LocalServerReceiver receiver = new LocalServerReceiver();
    HttpURLConnection connection = null;
    try {
      String localEndpoint = receiver.getRedirectUri();
      connection = (HttpURLConnection) new URL(localEndpoint).openConnection();
      connection.setConnectTimeout(2000 /* ms */);
      connection.setReadTimeout(2000 /* ms */);
      assertEquals(200, connection.getResponseCode());
      assertEquals("text/html; charset=UTF-8", connection.getHeaderField("Content-Type"));
      assertEquals("no-store", connection.getHeaderField("Cache-Control"));
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
      receiver.stop();
    }
  }

  private int sendRawRequest(String method, String urlString) throws IOException {
    HttpURLConnection connection = null;
    try {
      URL url = new URL(urlString);
      connection = (HttpURLConnection) url.openConnection();
      connection.setRequestMethod(method);
      connection.setConnectTimeout(2000 /* ms */);
      connection.setReadTimeout(2000 /* ms */);
      return connection.getResponseCode();
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
  }

  private void verifyRedirectedLandingPageUrl(String landingPageUrlMatch) {
    assertEquals(302, responseCode);
    assertEquals(landingPageUrlMatch, redirectedLandingPageUrl);
    assertTrue(responseOutput.toString().isEmpty());
  }

  private void verifyDefaultLandingPage() {
    assertEquals(200, responseCode);
    assertNull(redirectedLandingPageUrl);
    assertTrue(responseOutput.contains("<html>"));
    assertTrue(responseOutput.contains("</html>"));
  }

  private void sendSuccessLoginResult(String serverEndpoint) throws IOException {
    sendLoginResult(serverEndpoint, "?code=some-authorization-code");
  }

  private void sendFailureLoginResult(String serverEndpoint) throws IOException {
    sendLoginResult(serverEndpoint, "?error=some-error");
  }

  private void sendLoginResult(final String serverEndpoint, final String parameters)
      throws IOException {
    HttpURLConnection connection = null;

    try {
      URL url = new URL(serverEndpoint + parameters);
      connection = (HttpURLConnection) url.openConnection();
      connection.setConnectTimeout(2000 /* ms */);
      connection.setReadTimeout(2000 /* ms */);
      responseCode = connection.getResponseCode();
      redirectedLandingPageUrl = connection.getHeaderField("Location");
      Reader reader = new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8);
      responseOutput = CharStreams.toString(reader);
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
  }
}
