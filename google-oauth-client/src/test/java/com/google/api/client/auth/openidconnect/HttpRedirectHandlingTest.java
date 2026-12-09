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

package com.google.api.client.auth.openidconnect;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

import com.google.api.client.auth.oauth.AbstractOAuthGetToken;
import com.google.api.client.auth.oauth.OAuthHmacSigner;
import com.google.api.client.auth.oauth2.TokenRequest;
import com.google.api.client.auth.oauth2.TokenResponseException;
import com.google.api.client.http.GenericUrl;
import com.google.api.client.http.HttpRequest;
import com.google.api.client.http.HttpRequestInitializer;
import com.google.api.client.http.HttpResponseException;
import com.google.api.client.http.HttpTransport;
import com.google.api.client.http.LowLevelHttpRequest;
import com.google.api.client.http.LowLevelHttpResponse;
import com.google.api.client.json.gson.GsonFactory;
import com.google.api.client.testing.http.MockHttpTransport;
import com.google.api.client.testing.http.MockLowLevelHttpRequest;
import com.google.api.client.testing.http.MockLowLevelHttpResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.Test;

public class HttpRedirectHandlingTest {

  private static final String REDIRECT_TARGET = "https://target.example/redirected";

  private static final class RedirectingTransport extends MockHttpTransport {
    final List<String> requestedUrls = new ArrayList<String>();
    private final int redirectStatus;

    RedirectingTransport(int redirectStatus) {
      this.redirectStatus = redirectStatus;
    }

    @Override
    public LowLevelHttpRequest buildRequest(String method, final String url) {
      requestedUrls.add(url);
      return new MockLowLevelHttpRequest(url) {
        @Override
        public LowLevelHttpResponse execute() {
          MockLowLevelHttpResponse response = new MockLowLevelHttpResponse();
          if (REDIRECT_TARGET.equals(url)) {
            response.setStatusCode(200);
            response.setContentType("application/json");
            response.setContent("{\"access_token\":\"tok\"}");
          } else {
            response.setStatusCode(redirectStatus);
            response.addHeader("Location", REDIRECT_TARGET);
          }
          return response;
        }
      };
    }
  }

  @Test
  public void tokenRequest_doesNotFollowRedirectsByDefault() throws IOException {
    RedirectingTransport transport = new RedirectingTransport(307);
    String tokenUrl = "https://origin.example/token";
    TokenRequest request =
        new TokenRequest(
            transport,
            GsonFactory.getDefaultInstance(),
            new GenericUrl(tokenUrl),
            "client_credentials");

    try {
      request.execute();
      fail("Expected TokenResponseException");
    } catch (TokenResponseException expected) {
      assertEquals(307, expected.getStatusCode());
    }
    assertEquals(Collections.singletonList(tokenUrl), transport.requestedUrls);
  }

  @Test
  public void tokenRequest_allowsExplicitRedirectOptInViaRequestInitializer() throws IOException {
    RedirectingTransport transport = new RedirectingTransport(302);
    String tokenUrl = "https://origin.example/token";
    TokenRequest request =
        new TokenRequest(
                transport,
                GsonFactory.getDefaultInstance(),
                new GenericUrl(tokenUrl),
                "client_credentials")
            .setRequestInitializer(
                new HttpRequestInitializer() {
                  @Override
                  public void initialize(HttpRequest httpRequest) {
                    httpRequest.setFollowRedirects(true);
                  }
                });

    assertEquals("tok", request.execute().getAccessToken());
    assertEquals(2, transport.requestedUrls.size());
    assertEquals(REDIRECT_TARGET, transport.requestedUrls.get(1));
  }

  @Test
  public void abstractOAuthGetToken_doesNotFollowRedirects() throws IOException {
    RedirectingTransport transport = new RedirectingTransport(302);
    String oauthUrl = "https://origin.example/oauth1";
    OAuthHmacSigner signer = new OAuthHmacSigner();
    signer.clientSharedSecret = "secret";
    AbstractOAuthGetToken tokenRequest = new AbstractOAuthGetToken(oauthUrl) {};
    tokenRequest.transport = transport;
    tokenRequest.consumerKey = "consumer";
    tokenRequest.signer = signer;

    try {
      tokenRequest.execute();
      fail("Expected HttpResponseException");
    } catch (HttpResponseException expected) {
      assertEquals(302, expected.getStatusCode());
    }
    assertEquals(Collections.singletonList(oauthUrl), transport.requestedUrls);
  }

  @Test
  public void idTokenVerifierPublicKeyLoader_doesNotFollowOrRetryRedirects() throws Exception {
    final RedirectingTransport transport = new RedirectingTransport(302);
    String certsUrl = "https://origin.example/certs";
    IdTokenVerifier.PublicKeyLoader loader =
        new IdTokenVerifier.PublicKeyLoader(
            new HttpTransportFactory() {
              @Override
              public HttpTransport create() {
                return transport;
              }
            });

    try {
      loader.load(certsUrl);
      fail("Expected HttpResponseException");
    } catch (HttpResponseException expected) {
      assertEquals(302, expected.getStatusCode());
    }
    assertEquals(Collections.singletonList(certsUrl), transport.requestedUrls);
  }
}
