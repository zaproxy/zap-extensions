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
import static org.hamcrest.CoreMatchers.instanceOf;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.nullValue;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import net.sf.json.JSON;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Unit test for {@link TokenAuthDirectory} and {@link TokenAuthConfigPage}. */
class TokenAuthDirectoryUnitTest {

    private static final String USER = "test@test.com";

    private TestProxyServer server;
    private TokenAuthDirectory dir;

    @BeforeEach
    void setUp() {
        server = mock(TestProxyServer.class);
        dir = new TokenAuthDirectory(server, "simple-auth", "a", "b");
    }

    @Test
    void shouldHaveTheAuthProtectedAndConfigPages() {
        // Given / When
        // Then
        assertThat(
                dir.getPage(TokenAuthDirectory.LOGIN_PAGE),
                is(instanceOf(JsonTokenLoginPage.class)));
        assertThat(
                dir.getPage(TokenAuthDirectory.USER_PAGE),
                is(instanceOf(TokenVerificationPage.class)));
        assertThat(dir.getPage("a"), is(instanceOf(TokenProtectedPage.class)));
        assertThat(dir.getPage("b"), is(instanceOf(TokenProtectedPage.class)));
        assertThat(
                dir.getPage(TokenAuthDirectory.COUNTS_PAGE),
                is(instanceOf(TokenAccessCountsPage.class)));
        assertThat(
                dir.getPage(TokenAuthDirectory.CONFIG_PAGE),
                is(instanceOf(TokenAuthConfigPage.class)));
    }

    @Test
    void shouldAcceptValidTokensByDefault() {
        // Given
        String token = dir.getToken(USER);
        // When
        for (int i = 0; i < 10; i++) {
            dir.getAcceptedUser(token, true);
        }
        // Then
        assertThat(dir.getAcceptedUser(token, true), is(equalTo(USER)));
        assertThat(dir.getAcceptedUser(token, false), is(equalTo(USER)));
    }

    @Test
    void shouldNotAcceptInvalidTokens() {
        // Given / When / Then
        assertThat(dir.getAcceptedUser(null, true), is(nullValue()));
        assertThat(dir.getAcceptedUser("invalid", false), is(nullValue()));
    }

    @Test
    void shouldRejectAllTokensAfterTheAcceptedAccesses() {
        // Given
        dir.setFailAfter(2);
        String token = dir.getToken(USER);
        // When / Then
        assertThat(dir.getAcceptedUser(token, false), is(equalTo(USER)));
        assertThat(dir.getAcceptedUser(token, true), is(equalTo(USER)));
        assertThat(dir.getAcceptedUser(token, false), is(equalTo(USER)));
        assertThat(dir.getAcceptedUser(token, true), is(equalTo(USER)));
        assertThat(dir.getAcceptedUser(token, false), is(nullValue()));
        assertThat(dir.getAcceptedUser(token, true), is(nullValue()));
        assertThat(dir.getAcceptedUser(dir.getToken(USER), true), is(nullValue()));
        assertThat(dir.getAcceptedUser(dir.getToken(USER), false), is(nullValue()));
        assertThat(dir.getAcceptedCount(), is(equalTo(2)));
    }

    @Test
    void shouldNotCountRejectedOrInvalidAccesses() {
        // Given
        dir.setFailAfter(1);
        // When
        dir.getAcceptedUser("invalid", true);
        dir.getAcceptedUser(null, true);
        // Then
        assertThat(dir.getAcceptedCount(), is(equalTo(0)));
        assertThat(dir.getAcceptedUser(dir.getToken(USER), true), is(equalTo(USER)));
    }

    @Test
    void shouldRestartCountWhenSettingFailAfter() {
        // Given
        dir.setFailAfter(1);
        String token = dir.getToken(USER);
        dir.getAcceptedUser(token, true);
        // When
        dir.setFailAfter(1);
        // Then
        assertThat(dir.getAcceptedCount(), is(equalTo(0)));
        assertThat(dir.getAcceptedUser(token, true), is(equalTo(USER)));
    }

    @Test
    void shouldResetFailAfterWithTheState() {
        // Given
        dir.setFailAfter(1);
        dir.getAcceptedUser(dir.getToken(USER), true);
        // When
        dir.reset();
        // Then
        assertThat(dir.getFailAfter(), is(equalTo(0)));
        assertThat(dir.getAcceptedCount(), is(equalTo(0)));
    }

    @Test
    void shouldIgnoreNegativeFailAfter() {
        // Given / When
        dir.setFailAfter(-1);
        // Then
        assertThat(dir.getFailAfter(), is(equalTo(0)));
    }

    @Test
    void shouldRejectInProtectedAndVerificationPagesAfterTheAcceptedAccesses() throws Exception {
        // Given
        dir.setFailAfter(1);
        String token = dir.getToken(USER);
        TestPage protectedPage = dir.getPage("a");
        TestPage verificationPage = dir.getPage(TokenAuthDirectory.USER_PAGE);
        HttpMessage accepted = request(token);
        HttpMessage rejected = request(token);
        HttpMessage verification = request(token);
        // When
        protectedPage.handleMessage(null, accepted);
        protectedPage.handleMessage(null, rejected);
        verificationPage.handleMessage(null, verification);
        // Then
        assertThat(
                captureJson(TestProxyServer.STATUS_OK, accepted),
                is(equalTo("{\"result\":\"Success\"}")));
        assertThat(
                captureJson(TestProxyServer.STATUS_FORBIDDEN, rejected),
                is(equalTo("{\"result\":\"FAIL\"}")));
        assertThat(captureJson(verification), is(equalTo("{\"result\":\"FAIL\"}")));
    }

    @Test
    void shouldSetFailAfterWithConfigPage() throws Exception {
        // Given
        HttpMessage msg = post("failAfter=3");
        // When
        dir.getPage(TokenAuthDirectory.CONFIG_PAGE).handleMessage(null, msg);
        // Then
        assertThat(dir.getFailAfter(), is(equalTo(3)));
        assertThat(captureJson(msg), is(equalTo("{\"failAfter\":3,\"accepted\":0}")));
    }

    @Test
    void shouldResetFailAfterWithConfigPage() throws Exception {
        // Given
        dir.setFailAfter(3);
        HttpMessage msg = post("action=reset");
        // When
        dir.getPage(TokenAuthDirectory.CONFIG_PAGE).handleMessage(null, msg);
        // Then
        assertThat(dir.getFailAfter(), is(equalTo(0)));
    }

    @Test
    void shouldKeepFailAfterWithInvalidValueInConfigPage() throws Exception {
        // Given
        dir.setFailAfter(3);
        HttpMessage msg = post("failAfter=x");
        // When
        dir.getPage(TokenAuthDirectory.CONFIG_PAGE).handleMessage(null, msg);
        // Then
        assertThat(dir.getFailAfter(), is(equalTo(3)));
    }

    @Test
    void shouldShowValuesWithConfigPageGet() throws Exception {
        // Given
        dir.setFailAfter(2);
        dir.getAcceptedUser(dir.getToken(USER), true);
        HttpMessage msg = request(null);
        // When
        dir.getPage(TokenAuthDirectory.CONFIG_PAGE).handleMessage(null, msg);
        // Then
        assertThat(captureJson(msg), is(equalTo("{\"failAfter\":2,\"accepted\":1}")));
    }

    private static HttpMessage request(String token) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                new HttpRequestHeader("GET /simple-auth/a HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        if (token != null) {
            msg.getRequestHeader().setHeader(HttpHeader.AUTHORIZATION, token);
        }
        return msg;
    }

    private static HttpMessage post(String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                new HttpRequestHeader(
                        "POST /simple-auth/config HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        msg.getRequestHeader()
                .setHeader(HttpHeader.CONTENT_TYPE, HttpHeader.FORM_URLENCODED_CONTENT_TYPE);
        msg.getRequestBody().setBody(body);
        return msg;
    }

    private String captureJson(HttpMessage msg) {
        ArgumentCaptor<JSON> captor = ArgumentCaptor.forClass(JSON.class);
        verify(server).setJsonResponse(captor.capture(), eq(msg));
        return captor.getValue().toString();
    }

    private String captureJson(String status, HttpMessage msg) {
        ArgumentCaptor<JSON> captor = ArgumentCaptor.forClass(JSON.class);
        verify(server).setJsonResponse(eq(status), captor.capture(), eq(msg));
        return captor.getValue().toString();
    }
}
