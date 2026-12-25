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
package org.zaproxy.addon.mcp;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.zap.testutils.PassiveScannerTestUtils;

/** Unit test for {@link McpSessionIdScanRule}. */
class McpSessionIdScanRuleUnitTest extends PassiveScannerTestUtils<McpSessionIdScanRule> {

    private static final String SESSION_HEADER = "Mcp-Session-Id";

    @Override
    protected McpSessionIdScanRule createScanner() {
        return new McpSessionIdScanRule();
    }

    @Override
    protected void setUpMessages() {
        mockMessages(new ExtensionMcp());
    }

    @Test
    void shouldNotAlertIfNoSessionId() throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage(null);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldNotAlertIfSessionIdIsBlank() throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage("");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                // Version 4 UUID, with and without dashes
                "1868a90c-3f1b-4e63-9d2a-7c5b0e4f8a11",
                "1868a90c3f1b4e639d2a7c5b0e4f8a11",
                // 16 hex characters, 64 bits
                "9f86d081884c7d65",
                // 11 mixed case alphanumeric characters, 65 bits
                "Zm9vYmFyLXo",
                // 20 digits, 66 bits
                "48291730465019283746",
                // JWT like
                "eyJhbGciOiJIUzI1NiJ9.eyJzaWQiOiIxIn0.c2lnbmF0dXJl"
            })
    void shouldNotAlertIfSessionIdCanHoldEnoughEntropy(String sessionId) throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage(sessionId);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @ParameterizedTest
    @CsvSource({
        // A counter
        "1, 1, 3",
        // Milliseconds since the epoch
        "1766338800123, 13, 43",
        // 19 digits, the largest that fit in a signed 64 bit integer
        "9223372036854775807, 19, 63",
        // 8 hex characters
        "deadbeef, 8, 32",
        // 15 hex characters
        "9F86D081884C7D6, 15, 60",
        // Math.random().toString(36).slice(2)
        "k3j9x2m7q1p, 11, 56",
        // 10 mixed case alphanumeric characters
        "aZ3kQ9xB7m, 10, 59",
        // 10 base64 characters
        "Zm9v+mFy/w, 10, 60",
        // 9 other visible ASCII characters
        "a!b#c$d%e, 9, 58"
    })
    void shouldAlertIfSessionIdIsTooShort(String sessionId, int length, int maxEntropy)
            throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage(sessionId);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertThat(alert.getAlertRef(), is(equalTo("10118-1")));
        assertThat(alert.getName(), is(equalTo("MCP Weak Session ID: Too Short")));
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_MEDIUM)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_HIGH)));
        assertThat(alert.getEvidence(), is(equalTo(sessionId)));
        assertThat(alert.getCweId(), is(equalTo(331)));
        assertThat(alert.getWascId(), is(equalTo(18)));
        assertThat(
                alert.getOtherInfo(),
                is(
                        equalTo(
                                "The session ID, with a length of "
                                        + length
                                        + ", can hold at most "
                                        + maxEntropy
                                        + " bits of entropy. At least 64 bits are recommended.")));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "d9428888-122b-11e1-b85c-61cd3cbb3210",
                "D9428888-122B-11E1-B85C-61CD3CBB3210"
            })
    void shouldAlertIfSessionIdIsTimeBasedUuid(String sessionId) throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage(sessionId);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertThat(alert.getAlertRef(), is(equalTo("10118-2")));
        assertThat(alert.getName(), is(equalTo("MCP Weak Session ID: Time-Based UUID")));
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_LOW)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_HIGH)));
        assertThat(alert.getEvidence(), is(equalTo(sessionId)));
        assertThat(alert.getCweId(), is(equalTo(340)));
        assertThat(alert.getWascId(), is(equalTo(18)));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                // Version 4, random
                "1868a90c-3f1b-4e63-9d2a-7c5b0e4f8a11",
                // Version 7, time ordered but with 74 random bits
                "0193a5b2-7c41-7d3e-8f21-4b6a9c0d1e2f"
            })
    void shouldNotAlertIfSessionIdIsOtherUuidVersion(String sessionId) throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage(sessionId);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldNotAlertIfServerEchoesSessionIdSentByClient() throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage("deadbeef");
        msg.getRequestHeader().setHeader(SESSION_HEADER, "deadbeef");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, is(empty()));
    }

    @Test
    void shouldAlertIfServerReplacesSessionIdSentByClient() throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage("deadbeef");
        msg.getRequestHeader().setHeader(SESSION_HEADER, "1868a90c-3f1b-4e63-9d2a-7c5b0e4f8a11");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("10118-1")));
    }

    @Test
    void shouldIgnoreHeaderNameCaseAndSurroundingSpaces() throws Exception {
        // Given
        HttpMessage msg = createInitializeMessage(null);
        msg.getResponseHeader().setHeader("MCP-SESSION-ID", "  deadbeef ");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getEvidence(), is(equalTo("deadbeef")));
    }

    @Test
    void shouldReturnExpectedMappings() {
        // Given / When
        Map<String, String> tags = rule.getAlertTags();
        // Then
        assertThat(tags.size(), is(equalTo(7)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2025_A07_AUTH_FAIL.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2021_A07_AUTH_FAIL.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2017_A02_BROKEN_AUTH.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.WSTG_V42_SESS_01_SESS_MANAGEMENT.getTag()),
                is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.PENTEST.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.QA_STD.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.API.getTag()), is(equalTo(true)));
    }

    private static HttpMessage createInitializeMessage(String sessionId)
            throws HttpMalformedHeaderException {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                "POST http://example.com/mcp HTTP/1.1\r\nContent-Type: application/json\r\n\r\n");
        msg.setRequestBody(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}");
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
        msg.setResponseBody(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-11-25\"}}");
        if (sessionId != null) {
            msg.getResponseHeader().setHeader(SESSION_HEADER, sessionId);
        }
        return msg;
    }
}
