/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2020 The ZAP Development Team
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
package org.zaproxy.zap.extension.ascanrules;

import static fi.iki.elonen.NanoHTTPD.newFixedLengthResponse;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

import fi.iki.elonen.NanoHTTPD.IHTTPSession;
import fi.iki.elonen.NanoHTTPD.Response;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.addon.commonlib.http.HttpFieldsNames;
import org.zaproxy.zap.testutils.NanoServerHandler;

/** Unit test for {@link UserAgentScanRule}. */
class UserAgentScanRuleUnitTest extends ActiveScannerTest<UserAgentScanRule> {

    @Override
    protected UserAgentScanRule createScanner() {
        return new UserAgentScanRule();
    }

    @Override
    protected boolean isIgnoreAlertsRaisedInSendReasonableNumberOfMessages() {
        return true;
    }

    @Test
    void shouldHaveInfoRisk() {
        // Given / When
        int risk = rule.getRisk();
        // Then
        assertThat(risk, is(equalTo(Alert.RISK_INFO)));
    }

    @Test
    void shouldReturnExpectedMappings() {
        // Given / When
        Map<String, String> tags = rule.getAlertTags();
        // Then
        assertThat(tags.size(), is(equalTo(3)));
        assertThat(tags, hasKey(CommonAlertTag.CUSTOM_PAYLOADS.getTag()));
        assertThat(tags, hasKey(CommonAlertTag.SYSTEMIC.getTag()));
        assertThat(tags, hasKey(PolicyTag.PENTEST.getTag()));
    }

    private static final String TEST_USER_AGENT = "TestBot/1.0";

    @AfterEach
    void resetPayloadProvider() {
        UserAgentScanRule.setPayloadProvider(null);
    }

    @Test
    void shouldReturnExpectedExampleAlert() {
        // Given / When
        List<Alert> alerts = rule.getExampleAlerts();
        Alert alert = alerts.get(0);
        // Then
        assertThat(alerts.size(), is(equalTo(1)));
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_INFO)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert.getParam(), is(equalTo("Header User-Agent")));
        assertThat(alert.getAttack(), is(equalTo("ExampleBot 1.1")));
    }

    @Test
    void shouldRaiseAlertWhenResponseBodyDiffersFromStableBaselines()
            throws HttpMalformedHeaderException {
        // Given
        String path = "/static-body";
        UserAgentScanRule.setPayloadProvider(() -> List.of(TEST_USER_AGENT));
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String ua =
                                session.getHeaders().get(HttpFieldsNames.USER_AGENT.toLowerCase());
                        String body = TEST_USER_AGENT.equals(ua) ? "bot content" : "normal content";
                        return newFixedLengthResponse(Response.Status.OK, "text/html", body);
                    }
                });
        HttpMessage msg = getHttpMessage(path);
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        msg.setResponseBody("normal content");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getAttack(), is(equalTo(TEST_USER_AGENT)));
    }

    @Test
    void shouldNotRaiseAlertWhenBaselineResponseBodiesDiffer() throws HttpMalformedHeaderException {
        // Given
        String path = "/dynamic-body";
        UserAgentScanRule.setPayloadProvider(() -> List.of(TEST_USER_AGENT));
        AtomicInteger counter = new AtomicInteger(1);
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        return newFixedLengthResponse(
                                Response.Status.OK,
                                "text/html",
                                "dynamic content " + counter.incrementAndGet());
                    }
                });
        HttpMessage msg = getHttpMessage(path);
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        msg.setResponseBody("dynamic content 1");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldRaiseAlertWhenStatusCodeDiffersOnDynamicBodyPage()
            throws HttpMalformedHeaderException {
        // Given
        String path = "/dynamic-body-status-diff";
        UserAgentScanRule.setPayloadProvider(() -> List.of(TEST_USER_AGENT));
        AtomicInteger counter = new AtomicInteger(1);
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String ua =
                                session.getHeaders().get(HttpFieldsNames.USER_AGENT.toLowerCase());
                        Response.Status status =
                                TEST_USER_AGENT.equals(ua)
                                        ? Response.Status.FORBIDDEN
                                        : Response.Status.OK;
                        return newFixedLengthResponse(
                                status,
                                "text/html",
                                "dynamic content " + counter.incrementAndGet());
                    }
                });
        HttpMessage msg = getHttpMessage(path);
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        msg.setResponseBody("dynamic content 1");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getAttack(), is(equalTo(TEST_USER_AGENT)));
    }

    @Test
    void shouldSkipAttacksWhenBothStatusCodeAndBodyDifferAcrossBaselines()
            throws HttpMalformedHeaderException {
        // Given
        String path = "/unstable-page";
        UserAgentScanRule.setPayloadProvider(() -> List.of(TEST_USER_AGENT));
        AtomicInteger requests = new AtomicInteger();
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        int count = requests.incrementAndGet();
                        return newFixedLengthResponse(
                                Response.Status.SERVICE_UNAVAILABLE,
                                "text/html",
                                "unstable content " + count);
                    }
                });
        HttpMessage msg = getHttpMessage(path);
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        msg.setResponseBody("original content");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, is(empty()));
        assertThat(requests.get(), is(equalTo(1)));
    }
}
