/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2018 The ZAP Development Team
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
package org.zaproxy.zap.extension.pscanrules;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;

class ServerHeaderInfoLeakScanRuleUnitTest
        extends PassiveScannerTest<ServerHeaderInfoLeakScanRule> {

    private static final String SERVER = "Server";

    private static HttpMessage createMessage() throws URIException {
        HttpRequestHeader requestHeader = new HttpRequestHeader();
        requestHeader.setURI(new URI("http://example.com", false));

        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(requestHeader);
        return msg;
    }

    @Override
    protected ServerHeaderInfoLeakScanRule createScanner() {
        return new ServerHeaderInfoLeakScanRule();
    }

    @Test
    void scannerNameShouldMatch() {
        // Quick test to verify scan rule name which is used in the policy dialog but not
        // alerts

        // Given
        ServerHeaderInfoLeakScanRule thisScanner = createScanner();
        // Then
        assertThat(thisScanner.getName(), equalTo("HTTP Server Response Header"));
    }

    @Test
    void shouldNotRaiseAlertIfResponseHasNoRelevantHeader() throws URIException {
        // Given
        HttpMessage msg = createMessage();
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised.size(), equalTo(0));
    }

    @Test
    void shouldRaiseAlertIfResponseHasRelevantHeader() throws URIException {
        // Given
        String apacheHeader = "Apache/2.4.1 (Unix)";
        HttpMessage msg = createMessage();
        msg.getResponseHeader().addHeader(SERVER, apacheHeader);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised.size(), equalTo(1));
        assertEquals(apacheHeader, alertsRaised.get(0).getEvidence());
    }

    @Test
    void shouldNotRaiseAlertIfResponseHasRelevantContentButNoVersion() throws URIException {
        // Given - Default threshold (MEDIUM)
        HttpMessage msg = createMessage();
        msg.getResponseHeader().addHeader(SERVER, "Apache");
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised.size(), equalTo(0));
    }

    @Test
    void shouldRaiseAlertIfThresholdLowResponseHasRelevantContentButNoVersion()
            throws URIException {
        // Given
        String bareApacheHeader = "Apache";
        HttpMessage msg = createMessage();
        msg.getResponseHeader().addHeader(SERVER, bareApacheHeader);
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised.size(), equalTo(1));
        assertEquals(bareApacheHeader, alertsRaised.get(0).getEvidence());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "nginx/1.21.6",
                "Microsoft-IIS/10.0",
                "openresty/1.21.4.1",
                "Jetty(9.4.z-SNAPSHOT)"
            })
    void shouldRaiseVersionAlertIfResponseHasVersionInHeader(String header) throws URIException {
        // Given
        HttpMessage msg = createMessage();
        msg.getResponseHeader().addHeader(SERVER, header);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised.size(), equalTo(1));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("10036-2")));
        assertEquals(header, alertsRaised.get(0).getEvidence());
    }

    @ParameterizedTest
    @ValueSource(strings = {"AmazonS3", "CDN77-Turbo", "ECS (dcb/7F5B)"})
    void shouldNotRaiseAlertIfResponseHasDigitsButNoVersionInHeader(String header)
            throws URIException {
        // Given - Default threshold (MEDIUM)
        HttpMessage msg = createMessage();
        msg.getResponseHeader().addHeader(SERVER, header);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised.size(), equalTo(0));
    }

    @ParameterizedTest
    @ValueSource(strings = {"AmazonS3", "CDN77-Turbo", "ECS (dcb/7F5B)"})
    void shouldRaiseHeaderAlertIfThresholdLowResponseHasDigitsButNoVersionInHeader(String header)
            throws URIException {
        // Given
        HttpMessage msg = createMessage();
        msg.getResponseHeader().addHeader(SERVER, header);
        rule.setAlertThreshold(AlertThreshold.LOW);
        // When
        scanHttpResponseReceive(msg);
        // Then
        assertThat(alertsRaised.size(), equalTo(1));
        assertThat(alertsRaised.get(0).getAlertRef(), is(equalTo("10036-1")));
        assertEquals(header, alertsRaised.get(0).getEvidence());
    }

    @Test
    void shouldReturnExpectedMappings() {
        // Given / When
        Map<String, String> tags = rule.getAlertTags();
        // Then
        assertThat(tags.size(), is(equalTo(7)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2025_A02_SEC_MISCONFIG.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2021_A05_SEC_MISCONFIG.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2017_A06_SEC_MISCONFIG.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.WSTG_V42_INFO_02_FINGERPRINT_WEB_SERVER.getTag()),
                is(equalTo(true)));
        assertThat(tags.containsKey(CommonAlertTag.SYSTEMIC.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.PENTEST.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.QA_STD.getTag()), is(equalTo(true)));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2025_A02_SEC_MISCONFIG.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2025_A02_SEC_MISCONFIG.getValue())));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2021_A05_SEC_MISCONFIG.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2021_A05_SEC_MISCONFIG.getValue())));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2017_A06_SEC_MISCONFIG.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2017_A06_SEC_MISCONFIG.getValue())));
        assertThat(
                tags.get(CommonAlertTag.WSTG_V42_INFO_02_FINGERPRINT_WEB_SERVER.getTag()),
                is(equalTo(CommonAlertTag.WSTG_V42_INFO_02_FINGERPRINT_WEB_SERVER.getValue())));
        assertThat(
                tags.get(CommonAlertTag.SYSTEMIC.getTag()),
                is(equalTo(CommonAlertTag.SYSTEMIC.getValue())));
    }

    @Test
    void shouldReturnExampleAlerts() {
        // Given / When
        List<Alert> alerts = rule.getExampleAlerts();
        long countLows =
                rule.getExampleAlerts().stream()
                        .filter(alert -> Alert.RISK_LOW == alert.getRisk())
                        .count();
        long countInfos =
                rule.getExampleAlerts().stream()
                        .filter(alert -> Alert.RISK_INFO == alert.getRisk())
                        .count();
        // Then
        assertThat(alerts.size(), is(equalTo(2)));
        assertThat(countLows, is(equalTo(1L)));
        assertThat(countInfos, is(equalTo(1L)));
        assertThat(alerts.get(0).getCweId(), is(equalTo(497)));
        assertThat(alerts.get(1).getCweId(), is(equalTo(497)));
    }
}
