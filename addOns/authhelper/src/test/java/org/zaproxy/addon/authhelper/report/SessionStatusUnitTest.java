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
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.authhelper.internal.db.Diagnostic;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticMessage;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticStep;
import org.zaproxy.addon.authhelper.report.SessionStatus.Counts;
import org.zaproxy.addon.authhelper.report.SessionStatus.State;
import org.zaproxy.zap.authentication.AuthenticationMethod;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.model.Context;

/** Unit test for {@link SessionStatus}. */
class SessionStatusUnitTest {

    private static final String CONTEXT_NAME = "context";
    private static final String AUTH_METHOD = "Diagnostics";
    private static final String APP = "https://example.com/";
    private static final String POLL_URL = "https://auth.example.org/user";

    private AuthenticationMethod method;
    private Context context;
    private Map<Integer, HttpMessage> history;
    private Diagnostic diagnostic;
    private DiagnosticStep step;

    @BeforeEach
    void setUp() {
        method = mock(AuthenticationMethod.class);
        context = mock(Context.class);
        given(context.getName()).willReturn(CONTEXT_NAME);
        given(context.getAuthenticationMethod()).willReturn(method);
        lenient().when(context.isInContext(anyString())).thenAnswer(a -> isApp(a.getArgument(0)));
        history = new HashMap<>();
        diagnostic = new Diagnostic(AUTH_METHOD, CONTEXT_NAME, "");
        step = new DiagnosticStep();
        diagnostic.getSteps().add(step);
    }

    @Test
    void shouldBeLoggedInIfLoggedInIndicatorMatchesResponse() throws Exception {
        // Given
        responseVerification();
        // When / Then
        assertThat(SessionStatus.getState(method, message(APP, 200)), is(equalTo(State.LOGGED_IN)));
    }

    @Test
    void shouldBeLoggedOutIfLoggedOutIndicatorMatchesResponse() throws Exception {
        // Given
        responseVerification();
        // When / Then
        assertThat(
                SessionStatus.getState(method, message(APP, 403)), is(equalTo(State.LOGGED_OUT)));
    }

    @Test
    void shouldBeUnknownIfNoIndicatorMatchesResponse() throws Exception {
        // Given
        responseVerification();
        // When / Then
        assertThat(SessionStatus.getState(method, message(APP, 500)), is(equalTo(State.UNKNOWN)));
    }

    @Test
    void shouldUseIndicatorsOnPollResponse() throws Exception {
        // Given
        pollVerification();
        // When / Then
        assertThat(
                SessionStatus.getState(method, message(POLL_URL, 200, "{\"result\":\"OK\"}")),
                is(equalTo(State.LOGGED_IN)));
        assertThat(
                SessionStatus.getState(method, message(POLL_URL, 200, "{\"result\":\"FAIL\"}")),
                is(equalTo(State.LOGGED_OUT)));
        assertThat(
                SessionStatus.getState(method, message(POLL_URL, 200, "{}")),
                is(equalTo(State.UNKNOWN)));
    }

    @Test
    void shouldBeUnknownWithoutIndicators() throws Exception {
        // Given
        given(method.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.EACH_RESP);
        // When / Then
        assertThat(SessionStatus.getState(method, message(APP, 200)), is(equalTo(State.UNKNOWN)));
    }

    @Test
    void shouldBeUnknownWithAutoDetect() throws Exception {
        // Given
        given(method.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.AUTO_DETECT);
        given(method.getLoggedInIndicatorPattern()).willReturn(Pattern.compile("200 OK"));
        // When / Then
        assertThat(SessionStatus.getState(method, message(APP, 200)), is(equalTo(State.UNKNOWN)));
    }

    @Test
    void shouldEvaluateNonAuthenticationMessagesWithResponseVerification() throws Exception {
        // Given
        responseVerification();
        record(1, message(APP, 200), HttpSender.AUTHENTICATION_INITIATOR);
        record(2, message(APP + "a", 200), HttpSender.MANUAL_REQUEST_INITIATOR);
        record(3, message(APP + "b", 200), HttpSender.SPIDER_INITIATOR);
        record(4, message(APP + "c", 403), HttpSender.MANUAL_REQUEST_INITIATOR);
        record(5, message(APP + "d", 500), HttpSender.MANUAL_REQUEST_INITIATOR);
        record(6, message(APP + "user", 403), HttpSender.AUTHENTICATION_POLL_INITIATOR);
        record(7, message(APP + "e", 403), HttpSender.AUTHENTICATION_HELPER_INITIATOR);
        // When
        Counts counts = evaluate();
        // Then
        assertThat(counts, is(equalTo(new Counts(2, 1, 1))));
        assertThat(counts.passed(), is(equalTo(false)));
    }

    @Test
    void shouldEvaluatePollMessagesWithPollVerification() throws Exception {
        // Given
        pollVerification();
        record(1, message(APP + "login", 200), HttpSender.AUTHENTICATION_INITIATOR);
        record(2, message(POLL_URL, 200, "{\"result\":\"OK\"}"), poll());
        record(3, message(APP + "a", 403), HttpSender.MANUAL_REQUEST_INITIATOR);
        record(4, message(POLL_URL, 200, "{\"result\":\"OK\"}"), poll());
        record(5, message(POLL_URL, 200, "{}"), poll());
        // When
        Counts counts = evaluate();
        // Then
        assertThat(counts, is(equalTo(new Counts(2, 0, 1))));
        assertThat(counts.passed(), is(equalTo(true)));
    }

    @Test
    void shouldFailWithLoggedOutPollWithPollVerification() throws Exception {
        // Given
        pollVerification();
        record(1, message(POLL_URL, 200, "{\"result\":\"OK\"}"), poll());
        record(2, message(POLL_URL, 200, "{\"result\":\"FAIL\"}"), poll());
        // When
        Counts counts = evaluate();
        // Then
        assertThat(counts, is(equalTo(new Counts(1, 1, 0))));
        assertThat(counts.passed(), is(equalTo(false)));
    }

    @Test
    void shouldSkipMessagesOutOfContext() throws Exception {
        // Given
        responseVerification();
        record(1, message(APP, 200), HttpSender.MANUAL_REQUEST_INITIATOR);
        record(2, message("https://other.example.com/", 403), HttpSender.MANUAL_REQUEST_INITIATOR);
        // When
        Counts counts = evaluate();
        // Then
        assertThat(counts, is(equalTo(new Counts(1, 0, 0))));
        assertThat(counts.passed(), is(equalTo(true)));
    }

    @Test
    void shouldSkipOtherContextsAndAuthMethodsAndRepeatedMessages() throws Exception {
        // Given
        responseVerification();
        record(1, message(APP, 200), HttpSender.MANUAL_REQUEST_INITIATOR);
        Diagnostic otherContext = diagnosticWith("other", AUTH_METHOD, 2, message(APP, 403));
        Diagnostic otherMethod = diagnosticWith(CONTEXT_NAME, "Browser", 3, message(APP, 403));
        Diagnostic repeated = diagnosticWith(CONTEXT_NAME, AUTH_METHOD, 1, message(APP, 200));
        // When
        Counts counts =
                SessionStatus.evaluate(
                        context,
                        List.of(diagnostic, otherContext, otherMethod, repeated),
                        AUTH_METHOD,
                        null,
                        history::get);
        // Then
        assertThat(counts, is(equalTo(new Counts(1, 0, 0))));
    }

    @Test
    void shouldSkipDiagnosticsCreatedBeforeTheRecordingStarted() throws Exception {
        // Given
        responseVerification();
        Instant start = Instant.now();
        record(1, message(APP, 200), HttpSender.MANUAL_REQUEST_INITIATOR);
        diagnostic.setCreateTimestamp(start);
        Diagnostic previous = diagnosticWith(CONTEXT_NAME, AUTH_METHOD, 2, message(APP, 403));
        previous.setCreateTimestamp(start.minusSeconds(60));
        // When
        Counts counts =
                SessionStatus.evaluate(
                        context, List.of(previous, diagnostic), AUTH_METHOD, start, history::get);
        // Then
        assertThat(counts, is(equalTo(new Counts(1, 0, 0))));
    }

    @Test
    void shouldSkipPollsToOtherUrlsWithPollVerification() throws Exception {
        // Given
        pollVerification();
        record(1, message(POLL_URL, 200, "{\"result\":\"OK\"}"), poll());
        record(2, message(APP + "other-user", 200, "{\"result\":\"FAIL\"}"), poll());
        // When
        Counts counts = evaluate();
        // Then
        assertThat(counts, is(equalTo(new Counts(1, 0, 0))));
    }

    @Test
    void shouldSkipAllPollsWithoutPollUrl() throws Exception {
        // Given
        pollVerification();
        given(method.getPollUrl()).willReturn("");
        record(1, message(POLL_URL, 200, "{\"result\":\"OK\"}"), poll());
        // When
        Counts counts = evaluate();
        // Then
        assertThat(counts, is(equalTo(new Counts(0, 0, 0))));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "https://auth.example.org/user",
                "HTTPS://Auth.Example.org/user",
                "https://auth.example.org:443/user"
            })
    void shouldMatchPollUrlIgnoringCaseAndDefaultPort(String pollUrl) throws Exception {
        assertThat(
                SessionStatus.isSameUrl(
                        pollUrl, message(POLL_URL, 200).getRequestHeader().getURI()),
                is(equalTo(true)));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "https://auth.example.org/other",
                "http://auth.example.org/user",
                "https://auth.example.org:8443/user",
                "https://auth.example.org/user?a=b",
                "not a url"
            })
    void shouldNotMatchOtherPollUrls(String pollUrl) throws Exception {
        assertThat(
                SessionStatus.isSameUrl(
                        pollUrl, message(POLL_URL, 200).getRequestHeader().getURI()),
                is(equalTo(false)));
    }

    @Test
    void shouldNotSkipDiagnosticCreatedInTheSameMillisecondAsTheStart() {
        // Given
        Instant start = Instant.parse("2026-12-11T10:00:00.123456789Z");
        diagnostic.setCreateTimestamp(Instant.parse("2026-12-11T10:00:00.123456Z"));
        // When / Then
        assertThat(SessionStatus.isBefore(diagnostic, start), is(equalTo(false)));
        assertThat(SessionStatus.isBefore(diagnostic, start.plusMillis(1)), is(equalTo(true)));
        assertThat(SessionStatus.isBefore(diagnostic, null), is(equalTo(false)));
    }

    @Test
    void shouldBeUnknownWithoutResponse() throws Exception {
        // Given
        responseVerification();
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET " + APP + " HTTP/1.1\r\nHost: example.com\r\n\r\n");
        // When / Then
        assertThat(SessionStatus.getState(method, msg), is(equalTo(State.UNKNOWN)));
    }

    @Test
    void shouldSkipMessagesNotRead() throws Exception {
        // Given
        responseVerification();
        record(1, message(APP, 200), HttpSender.MANUAL_REQUEST_INITIATOR);
        DiagnosticMessage missing = new DiagnosticMessage();
        missing.setMessageId(2);
        missing.setInitiator(HttpSender.MANUAL_REQUEST_INITIATOR);
        step.getMessages().add(missing);
        // When
        Counts counts =
                SessionStatus.evaluate(
                        context,
                        List.of(diagnostic),
                        AUTH_METHOD,
                        null,
                        id -> {
                            if (id == 2) {
                                throw new Exception("Not found");
                            }
                            return history.get(id);
                        });
        // Then
        assertThat(counts, is(equalTo(new Counts(1, 0, 0))));
    }

    @Test
    void shouldNotPassWithoutLoggedInMessages() {
        assertThat(new Counts(0, 0, 3).passed(), is(equalTo(false)));
        assertThat(new Counts(1, 0, 3).passed(), is(equalTo(true)));
    }

    @Test
    void shouldConsiderUnknownAuthenticatedWithoutLoggedInIndicator() {
        assertThat(new Counts(0, 0, 3, false).hasAuthenticated(), is(equalTo(true)));
        assertThat(new Counts(0, 0, 3, false).passed(), is(equalTo(true)));
        assertThat(new Counts(0, 1, 3, false).passed(), is(equalTo(false)));
        assertThat(new Counts(0, 0, 0, false).passed(), is(equalTo(false)));
        assertThat(new Counts(0, 0, 3, true).hasAuthenticated(), is(equalTo(false)));
    }

    @Test
    void shouldPassWithOnlyLoggedOutIndicatorWhenNoneLoggedOut() throws Exception {
        // Given
        given(method.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.EACH_RESP);
        given(method.getLoggedOutIndicatorPattern())
                .willReturn(Pattern.compile("\\Q 403 Forbidden\\E"));
        record(1, message(APP + "a", 200), HttpSender.MANUAL_REQUEST_INITIATOR);
        record(2, message(APP + "b", 200), HttpSender.MANUAL_REQUEST_INITIATOR);
        // When
        Counts counts = evaluate();
        // Then
        assertThat(counts, is(equalTo(new Counts(0, 0, 2, false))));
        assertThat(counts.passed(), is(equalTo(true)));
    }

    private static boolean isApp(String url) {
        return url.startsWith(APP);
    }

    private static int poll() {
        return HttpSender.AUTHENTICATION_POLL_INITIATOR;
    }

    private Counts evaluate() {
        return SessionStatus.evaluate(
                context, List.of(diagnostic), AUTH_METHOD, null, history::get);
    }

    private void responseVerification() {
        given(method.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.EACH_RESP);
        given(method.getLoggedInIndicatorPattern()).willReturn(Pattern.compile("\\Q 200 OK\\E"));
        given(method.getLoggedOutIndicatorPattern())
                .willReturn(Pattern.compile("\\Q 403 Forbidden\\E"));
    }

    private void pollVerification() {
        given(method.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.POLL_URL);
        lenient().when(method.getPollUrl()).thenReturn(POLL_URL);
        given(method.getLoggedInIndicatorPattern())
                .willReturn(Pattern.compile("\\Q\"result\":\"OK\"\\E"));
        given(method.getLoggedOutIndicatorPattern())
                .willReturn(Pattern.compile("\\Q\"result\":\"FAIL\"\\E"));
    }

    private void record(int id, HttpMessage msg, int initiator) {
        history.put(id, msg);
        step.getMessages().add(diagnosticMessage(id, initiator));
    }

    private Diagnostic diagnosticWith(String ctx, String authMethod, int id, HttpMessage msg) {
        history.putIfAbsent(id, msg);
        Diagnostic other = new Diagnostic(authMethod, ctx, "");
        DiagnosticStep otherStep = new DiagnosticStep();
        otherStep.getMessages().add(diagnosticMessage(id, HttpSender.MANUAL_REQUEST_INITIATOR));
        other.getSteps().add(otherStep);
        return other;
    }

    private static DiagnosticMessage diagnosticMessage(int id, int initiator) {
        DiagnosticMessage diagMessage = new DiagnosticMessage();
        diagMessage.setMessageId(id);
        diagMessage.setInitiator(initiator);
        return diagMessage;
    }

    private static HttpMessage message(String url, int status) throws Exception {
        return message(url, status, "");
    }

    private static HttpMessage message(String url, int status, String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET " + url + " HTTP/1.1\r\nHost: example.com\r\n\r\n");
        String reason =
                switch (status) {
                    case 200 -> "OK";
                    case 403 -> "Forbidden";
                    default -> "Internal Server Error";
                };
        msg.setResponseHeader("HTTP/1.1 " + status + " " + reason + "\r\n\r\n");
        msg.setResponseBody(body);
        return msg;
    }
}
