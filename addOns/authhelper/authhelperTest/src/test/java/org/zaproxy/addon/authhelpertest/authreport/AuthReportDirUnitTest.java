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
package org.zaproxy.addon.authhelpertest.authreport;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.nullValue;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.Mockito.mock;

import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.addon.dev.ExtensionDev;
import org.zaproxy.addon.dev.TestProxyServer;
import org.zaproxy.addon.network.ExtensionNetwork;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/** Unit test for {@link AuthReportDir}. */
class AuthReportDirUnitTest {

    private static final String BASE_URL = "http://localhost:9091/auth/auth-report/";

    private final AuthReportDir dir =
            new AuthReportDir(
                    new TestProxyServer(mock(ExtensionDev.class), mock(ExtensionNetwork.class)),
                    "auth-report");

    @Test
    void shouldLoginWithValidCredentials() throws Exception {
        // Given / When
        JSONObject response = login("password123");
        // Then
        assertThat(response.getString("result"), is("OK"));
        assertThat(dir.getUser(response.getString("accesstoken")), is("test@test.com"));
    }

    @Test
    void shouldLoginOnLoginDomainWithValidCredentials() throws Exception {
        // Given
        HttpMessage msg = createLoginMessage(AuthReportDir.LOGIN_DOMAIN + "/login", "password123");
        // When
        dir.handleLoginDomainRequest(msg);
        // Then
        assertThat(msg.getResponseHeader().getStatusCode(), is(200));
        JSONObject response = JSONObject.fromObject(msg.getResponseBody().toString());
        assertThat(response.getString("result"), is("OK"));
        assertThat(dir.getUser(response.getString("accesstoken")), is("test@test.com"));
    }

    @Test
    void shouldNotRespondOnLoginDomainToOtherPages() throws Exception {
        // Given
        HttpMessage msg = createLoginMessage(AuthReportDir.LOGIN_DOMAIN + "/data", "password123");
        // When
        dir.handleLoginDomainRequest(msg);
        // Then
        assertThat(msg.getResponseHeader().isEmpty(), is(true));
    }

    @Test
    void shouldNotRespondOnLoginDomainToGet() throws Exception {
        // Given
        HttpMessage msg =
                createMessage(HttpRequestHeader.GET, AuthReportDir.LOGIN_DOMAIN + "/login");
        // When
        dir.handleLoginDomainRequest(msg);
        // Then
        assertThat(msg.getResponseHeader().isEmpty(), is(true));
    }

    @Test
    void shouldFailLoginWithInvalidCredentials() throws Exception {
        // Given / When
        JSONObject response = login("not-the-right-password");
        // Then
        assertThat(response.getString("result"), is("FAIL"));
        assertThat(response.has("accesstoken"), is(false));
    }

    @Test
    void shouldAllowAccessWithLoginToken() throws Exception {
        // Given
        String token = login("password123").getString("accesstoken");
        // When
        HttpMessage user = get("user", "Bearer " + token);
        HttpMessage data = get("data", "Bearer " + token);
        // Then
        assertOk(user);
        assertOk(data);
    }

    @Test
    void shouldAllowAccessWithStaticToken() throws Exception {
        // Given / When
        HttpMessage msg = get("data", "Bearer " + AuthReportDir.STATIC_TOKEN);
        // Then
        assertOk(msg);
    }

    @Test
    void shouldDenyAccessWithInvalidToken() throws Exception {
        // Given / When
        HttpMessage user = get("user", "Bearer invalid-token");
        HttpMessage data = get("data", "Bearer invalid-token");
        // Then
        assertUnauthorized(user);
        assertUnauthorized(data);
    }

    @Test
    void shouldDenyAccessWithoutToken() throws Exception {
        // Given / When
        HttpMessage msg = get("user", null);
        // Then
        assertUnauthorized(msg);
    }

    @Test
    void shouldDenyAccessWithNonBearerToken() throws Exception {
        // Given / When
        HttpMessage msg = get("user", AuthReportDir.STATIC_TOKEN);
        // Then
        assertUnauthorized(msg);
    }

    @Test
    void shouldRespondFromSlowPageAfterDelay() throws Exception {
        // Given
        HttpMessage allowed = createMessage(HttpRequestHeader.GET, BASE_URL + "slow?delay=50");
        allowed.getRequestHeader()
                .setHeader(HttpHeader.AUTHORIZATION, "Bearer " + AuthReportDir.STATIC_TOKEN);
        HttpMessage denied = createMessage(HttpRequestHeader.GET, BASE_URL + "slow?delay=0");
        long start = System.currentTimeMillis();
        // When
        handle("slow", allowed);
        handle("slow", denied);
        // Then
        assertThat(System.currentTimeMillis() - start >= 50, is(true));
        assertOk(allowed);
        assertUnauthorized(denied);
    }

    @Test
    void shouldNotHaveUserForNullToken() {
        assertThat(dir.getUser(null), is(nullValue()));
    }

    private JSONObject login(String password) throws HttpMalformedHeaderException {
        HttpMessage msg = createLoginMessage(BASE_URL + "login", password);
        handle("login", msg);
        assertThat(msg.getResponseHeader().getStatusCode(), is(200));
        return JSONObject.fromObject(msg.getResponseBody().toString());
    }

    private static HttpMessage createLoginMessage(String url, String password)
            throws HttpMalformedHeaderException {
        HttpMessage msg = createMessage(HttpRequestHeader.POST, url);
        msg.getRequestHeader().setHeader(HttpHeader.CONTENT_TYPE, "application/json");
        msg.setRequestBody(
                new JSONObject()
                        .element("user", "test@test.com")
                        .element("password", password)
                        .toString());
        return msg;
    }

    private HttpMessage get(String page, String authorization) throws Exception {
        HttpMessage msg = createMessage(HttpRequestHeader.GET, BASE_URL + page);
        if (authorization != null) {
            msg.getRequestHeader().setHeader(HttpHeader.AUTHORIZATION, authorization);
        }
        handle(page, msg);
        return msg;
    }

    private void handle(String page, HttpMessage msg) {
        dir.getPage(page).handleMessage(mock(HttpMessageHandlerContext.class), msg);
    }

    private static HttpMessage createMessage(String method, String url)
            throws HttpMalformedHeaderException {
        return new HttpMessage(new HttpRequestHeader(method + " " + url + " HTTP/1.1\r\n\r\n"));
    }

    private static void assertOk(HttpMessage msg) {
        assertThat(msg.getResponseHeader().getStatusCode(), is(200));
        JSONObject json = JSONObject.fromObject(msg.getResponseBody().toString());
        assertThat(json.getString("result"), is("OK"));
        assertThat(json.getString("user"), is("test@test.com"));
    }

    private static void assertUnauthorized(HttpMessage msg) {
        assertThat(msg.getResponseHeader().getStatusCode(), is(401));
        JSONObject json = JSONObject.fromObject(msg.getResponseBody().toString());
        assertThat(json.getString("result"), is("FAIL"));
    }
}
