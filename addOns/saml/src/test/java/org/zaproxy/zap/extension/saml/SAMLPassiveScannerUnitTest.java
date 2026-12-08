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
package org.zaproxy.zap.extension.saml;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.testutils.PassiveScannerTestUtils;

class SAMLPassiveScannerUnitTest extends PassiveScannerTestUtils<SAMLPassiveScanner> {

    @Override
    protected void setUpMessages() {
        mockMessages("org.zaproxy.zap.extension.saml.resources.Messages", "saml");
    }

    @Override
    protected SAMLPassiveScanner createScanner() {
        return new SAMLPassiveScanner();
    }

    @Test
    void shouldNotRaiseAlertIfNoSamlParameter() throws Exception {
        // Given
        HttpMessage msg = createGetMessage("https://www.example.com/login?user=alice");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldNotRaiseAlertIfSamlParameterIsEmpty() throws Exception {
        // Given
        HttpMessage msg = createGetMessage("https://www.example.com/sso?SAMLRequest=");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldRaiseAlertIfSamlRequestInUrl() throws Exception {
        // Given
        HttpMessage msg = createGetMessage("https://www.example.com/sso?SAMLRequest=abc123");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_INFO)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert.getParam(), is(equalTo("SAMLRequest")));
        assertThat(alert.getEvidence(), is(equalTo("abc123")));
    }

    @Test
    void shouldRaiseAlertIfSamlResponseInFormBody() throws Exception {
        // Given
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                """
                POST https://www.example.com/acs HTTP/1.1\r
                Host: www.example.com\r
                Content-Type: application/x-www-form-urlencoded\r
                """);
        msg.setRequestBody("SAMLResponse=abc123&RelayState=xyz");
        msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
        msg.setResponseHeader("HTTP/1.1 200 OK\r\n");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised, hasSize(1));
        assertThat(alertsRaised.get(0).getParam(), is(equalTo("SAMLResponse")));
    }

    @Test
    void shouldHaveExpectedExampleAlert() {
        // Given / When
        List<Alert> alerts = rule.getExampleAlerts();
        // Then
        assertThat(alerts, hasSize(1));
        Alert alert = alerts.get(0);
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_INFO)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert.getParam(), is(equalTo("SAMLRequest")));
    }

    private static HttpMessage createGetMessage(String url) throws HttpMalformedHeaderException {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET " + url + " HTTP/1.1\r\nHost: www.example.com\r\n");
        msg.setResponseHeader("HTTP/1.1 200 OK\r\n");
        return msg;
    }
}
