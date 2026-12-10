/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.dev;

import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import net.sf.json.JSON;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/**
 * Unit test for {@link JsonTokenLoginPage}, {@link TokenVerificationPage}, {@link
 * TokenProtectedPage}, and {@link TokenAccessCountsPage}.
 */
class TokenPagesUnitTest {

    private TestProxyServer server;
    private TestAuthDirectory dir;
    private JsonTokenLoginPage loginPage;
    private TokenVerificationPage verificationPage;
    private TokenProtectedPage protectedPage;
    private TokenAccessCountsPage countsPage;

    @BeforeEach
    void setUp() {
        server = mock(TestProxyServer.class);
        dir = new TestAuthDirectory(server, "dir") {};
        loginPage = new JsonTokenLoginPage(server, "login");
        verificationPage = new TokenVerificationPage(server, "user");
        protectedPage = new TokenProtectedPage(server, "api");
        countsPage = new TokenAccessCountsPage(server, "counts", protectedPage);
        dir.addPage(loginPage);
        dir.addPage(verificationPage);
        dir.addPage(protectedPage);
        dir.addPage(countsPage);
    }

    @Test
    void shouldReturnTokenForValidCredentials() throws Exception {
        // Given
        HttpMessage msg = jsonLogin("{\"user\":\"test@test.com\",\"password\":\"password123\"}");

        // When
        loginPage.handleMessage(null, msg);

        // Then
        JSONObject response = captureJson(msg);
        assertThat(response.getString("result"), is(equalTo("OK")));
        assertThat(dir.getUser(response.getString("accesstoken")), is(equalTo("test@test.com")));
    }

    @Test
    void shouldFailLoginForInvalidCredentials() throws Exception {
        // Given
        HttpMessage msg = jsonLogin("{\"user\":\"test@test.com\",\"password\":\"wrong\"}");

        // When
        loginPage.handleMessage(null, msg);

        // Then
        JSONObject response = captureJson(msg);
        assertThat(response.getString("result"), is(equalTo("FAIL")));
    }

    @Test
    void shouldVerifyValidToken() throws Exception {
        // Given
        HttpMessage msg = request(dir.getToken("test@test.com"));

        // When
        verificationPage.handleMessage(null, msg);

        // Then
        JSONObject response = captureJson(msg);
        assertThat(response.getString("result"), is(equalTo("OK")));
        assertThat(response.getString("user"), is(equalTo("test@test.com")));
    }

    @Test
    void shouldNotVerifyMissingToken() throws Exception {
        // Given
        HttpMessage msg = request(null);

        // When
        verificationPage.handleMessage(null, msg);

        // Then
        JSONObject response = captureJson(msg);
        assertThat(response.getString("result"), is(equalTo("FAIL")));
    }

    @Test
    void shouldAllowAccessWithValidToken() throws Exception {
        // Given
        HttpMessage msg = request(dir.getToken("test@test.com"));

        // When
        protectedPage.handleMessage(null, msg);

        // Then
        JSONObject response = captureJson(TestProxyServer.STATUS_OK, msg);
        assertThat(response.getString("result"), is(equalTo("Success")));
    }

    @Test
    void shouldForbidAccessWithoutValidToken() throws Exception {
        // Given
        HttpMessage msg = request("invalid");

        // When
        protectedPage.handleMessage(null, msg);

        // Then
        JSONObject response = captureJson(TestProxyServer.STATUS_FORBIDDEN, msg);
        assertThat(response.getString("result"), is(equalTo("FAIL")));
    }

    @Test
    void shouldCountAuthorisedAndUnauthorisedAccesses() throws Exception {
        // Given
        protectedPage.handleMessage(null, request(dir.getToken("test@test.com")));
        protectedPage.handleMessage(null, request(null));
        protectedPage.handleMessage(null, request("invalid"));
        HttpMessage msg = request(null);

        // When
        countsPage.handleMessage(null, msg);

        // Then
        JSONObject response = captureJson(msg);
        assertThat(response.toString(), is(equalTo("{\"authorised\":1,\"unauthorised\":2}")));
    }

    @Test
    void shouldResetCounts() throws Exception {
        // Given
        protectedPage.handleMessage(null, request(dir.getToken("test@test.com")));
        protectedPage.handleMessage(null, request(null));

        // When
        protectedPage.reset();

        // Then
        assertThat(protectedPage.getAuthorisedCount(), is(equalTo(0)));
        assertThat(protectedPage.getUnauthorisedCount(), is(equalTo(0)));
    }

    private static HttpMessage jsonLogin(String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                new HttpRequestHeader("POST /dir/login HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        msg.getRequestHeader().setHeader(HttpHeader.CONTENT_TYPE, "application/json");
        msg.getRequestBody().setBody(body);
        return msg;
    }

    private static HttpMessage request(String token) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                new HttpRequestHeader("GET /dir/api HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        if (token != null) {
            msg.getRequestHeader().setHeader(HttpHeader.AUTHORIZATION, token);
        }
        return msg;
    }

    private JSONObject captureJson(HttpMessage msg) {
        ArgumentCaptor<JSON> captor = ArgumentCaptor.forClass(JSON.class);
        verify(server).setJsonResponse(captor.capture(), eq(msg));
        return (JSONObject) captor.getValue();
    }

    private JSONObject captureJson(String status, HttpMessage msg) {
        ArgumentCaptor<JSON> captor = ArgumentCaptor.forClass(JSON.class);
        verify(server).setJsonResponse(eq(status), captor.capture(), eq(msg));
        return (JSONObject) captor.getValue();
    }
}
