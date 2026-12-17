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
package org.zaproxy.addon.authhelper.report;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;

import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.authhelper.report.AuthReportData.MessageIndicators;
import org.zaproxy.zap.authentication.AuthenticationMethod;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.model.Context;

/** Unit test for {@link AuthReportData#getMessageIndicators(HttpMessage)}. */
class AuthReportDataUnitTest {

    private MockedStatic<Model> modelStatic;
    private Session session;
    private AuthReportData data;

    @BeforeEach
    void setUp() {
        session = mock(Session.class);
        Model model = mock(Model.class);
        given(model.getSession()).willReturn(session);
        modelStatic = mockStatic(Model.class);
        modelStatic.when(Model::getSingleton).thenReturn(model);
        data = new AuthReportData();
    }

    @AfterEach
    void tearDown() {
        modelStatic.close();
    }

    private static HttpMessage message(String body) throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new org.apache.commons.httpclient.URI("https://example.com/a", true));
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html");
        msg.setResponseBody(body);
        return msg;
    }

    private static Context context(String name, String loggedIn, String loggedOut) {
        return context(name, AuthCheckingStrategy.EACH_RESP, loggedIn, loggedOut);
    }

    private static Context context(
            String name, AuthCheckingStrategy strategy, String loggedIn, String loggedOut) {
        AuthenticationMethod authMethod = mock(AuthenticationMethod.class);
        given(authMethod.getAuthCheckingStrategy()).willReturn(strategy);
        given(authMethod.getLoggedInIndicatorPattern())
                .willReturn(loggedIn == null ? null : Pattern.compile(loggedIn));
        given(authMethod.getLoggedOutIndicatorPattern())
                .willReturn(loggedOut == null ? null : Pattern.compile(loggedOut));
        Context context = mock(Context.class);
        given(context.getName()).willReturn(name);
        given(context.getAuthenticationMethod()).willReturn(authMethod);
        return context;
    }

    private void contexts(Context... contexts) {
        List<Context> list = List.of(contexts);
        given(session.getContextsForUrl(anyString())).willReturn(list);
    }

    @Test
    void shouldReturnNullsIfNoContextMatches() throws Exception {
        // Given
        contexts();
        // When
        MessageIndicators result = data.getMessageIndicators(message("x"));
        // Then
        assertThat(result.context(), is(nullValue()));
        assertThat(result.loggedInMatch(), is(nullValue()));
        assertThat(result.loggedOutMatch(), is(nullValue()));
    }

    @Test
    void shouldMatchLoggedInOnly() throws Exception {
        // Given
        contexts(context("ctx", "Welcome", "Login"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Welcome back"));
        // Then
        assertThat(result.context(), is("ctx"));
        assertThat(result.loggedInMatch(), is(true));
        assertThat(result.loggedOutMatch(), is(false));
    }

    @Test
    void shouldMatchLoggedOutOnly() throws Exception {
        // Given
        contexts(context("ctx", "Welcome", "Login"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Please Login"));
        // Then
        assertThat(result.loggedInMatch(), is(false));
        assertThat(result.loggedOutMatch(), is(true));
    }

    @Test
    void shouldMatchNeither() throws Exception {
        // Given
        contexts(context("ctx", "Welcome", "Login"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Other"));
        // Then
        assertThat(result.loggedInMatch(), is(false));
        assertThat(result.loggedOutMatch(), is(false));
    }

    @Test
    void shouldMatchAgainstResponseHeader() throws Exception {
        // Given
        contexts(context("ctx", "text/html", null));
        // When
        MessageIndicators result = data.getMessageIndicators(message(""));
        // Then
        assertThat(result.loggedInMatch(), is(true));
    }

    @Test
    void shouldReturnNullForUnsetIndicators() throws Exception {
        // Given
        contexts(context("ctx", null, "Login"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Login"));
        // Then
        assertThat(result.context(), is("ctx"));
        assertThat(result.loggedInMatch(), is(nullValue()));
        assertThat(result.loggedOutMatch(), is(true));
    }

    @Test
    void shouldNotEvaluateMatchesIfPollVerification() throws Exception {
        // Given
        contexts(context("ctx", AuthCheckingStrategy.POLL_URL, "Welcome", "Login"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Welcome"));
        // Then
        assertThat(result.context(), is("ctx"));
        assertThat(result.loggedInMatch(), is(nullValue()));
        assertThat(result.loggedOutMatch(), is(nullValue()));
    }

    @Test
    void shouldReturnNullsIfNoResponse() throws Exception {
        // Given
        contexts(context("ctx", "Welcome", "Login"));
        HttpMessage msg =
                new HttpMessage(
                        new org.apache.commons.httpclient.URI("https://example.com/a", true));
        // When
        MessageIndicators result = data.getMessageIndicators(msg);
        // Then
        assertThat(result.context(), is("ctx"));
        assertThat(result.loggedInMatch(), is(nullValue()));
        assertThat(result.loggedOutMatch(), is(nullValue()));
    }

    @Test
    void shouldMatchRequestOnlyForEachRequest() throws Exception {
        // Given
        contexts(context("ctx", AuthCheckingStrategy.EACH_REQ, "example\\.com", "Welcome"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Welcome"));
        // Then
        assertThat(result.loggedInMatch(), is(true));
        assertThat(result.loggedOutMatch(), is(false));
    }

    @Test
    void shouldMatchRequestAndResponseForEachRequestResponse() throws Exception {
        // Given
        contexts(context("ctx", AuthCheckingStrategy.EACH_REQ_RESP, "example\\.com", "Welcome"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Welcome"));
        // Then
        assertThat(result.loggedInMatch(), is(true));
        assertThat(result.loggedOutMatch(), is(true));
    }

    @Test
    void shouldNotEvaluateMatchesIfAutoDetect() throws Exception {
        // Given
        contexts(context("ctx", AuthCheckingStrategy.AUTO_DETECT, "Welcome", "Login"));
        // When
        MessageIndicators result = data.getMessageIndicators(message("Welcome"));
        // Then
        assertThat(result.loggedInMatch(), is(nullValue()));
        assertThat(result.loggedOutMatch(), is(nullValue()));
    }

    @Test
    void shouldUseFirstMatchingContext() throws Exception {
        // Given
        contexts(context("first", "A", null), context("second", "B", null));
        // When
        MessageIndicators result = data.getMessageIndicators(message("B"));
        // Then
        assertThat(result.context(), is("first"));
        assertThat(result.loggedInMatch(), is(false));
    }
}
