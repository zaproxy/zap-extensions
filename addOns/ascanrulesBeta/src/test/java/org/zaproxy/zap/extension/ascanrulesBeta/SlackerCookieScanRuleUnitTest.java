/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2021 The ZAP Development Team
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
package org.zaproxy.zap.extension.ascanrulesBeta;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

import fi.iki.elonen.NanoHTTPD;
import fi.iki.elonen.NanoHTTPD.IHTTPSession;
import fi.iki.elonen.NanoHTTPD.Response;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HtmlParameter;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.zap.testutils.NanoServerHandler;

class SlackerCookieScanRuleUnitTest extends ActiveScannerTest<SlackerCookieScanRule> {

    @Override
    protected SlackerCookieScanRule createScanner() {
        return new SlackerCookieScanRule();
    }

    @Test
    void shouldReturnExpectedMappings() {
        // Given / When
        int cwe = rule.getCweId();
        int wasc = rule.getWascId();
        Map<String, String> tags = rule.getAlertTags();
        // Then
        assertThat(cwe, is(equalTo(205)));
        assertThat(wasc, is(equalTo(45)));
        assertThat(tags.size(), is(equalTo(6)));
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
                tags.containsKey(CommonAlertTag.WSTG_V42_SESS_02_COOKIE_ATTRS.getTag()),
                is(equalTo(true)));
        assertThat(tags.containsKey(CommonAlertTag.SYSTEMIC.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.PENTEST.getTag()), is(equalTo(true)));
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
                tags.get(CommonAlertTag.WSTG_V42_SESS_02_COOKIE_ATTRS.getTag()),
                is(equalTo(CommonAlertTag.WSTG_V42_SESS_02_COOKIE_ATTRS.getValue())));
        assertThat(
                tags.get(CommonAlertTag.SYSTEMIC.getTag()),
                is(equalTo(CommonAlertTag.SYSTEMIC.getValue())));
    }

    @Test
    void shouldHaveExpectedExampleAlert() {
        // Given /  When
        List<Alert> alerts = rule.getExampleAlerts();
        // Then
        assertThat(alerts, hasSize(1));
        Alert alert = alerts.get(0);
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_INFO)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_LOW)));
        assertThat(
                alert.getOtherInfo(),
                is(
                        equalTo(
                                "Cookies that don't have "
                                        + "expected effects can reveal flaws in application logic. In "
                                        + "the worst case, this can reveal where authentication via cookie "
                                        + "token(s) is not actually enforced.\n"
                                        + "These cookies affected the response: oops\n"
                                        + "These cookies did NOT affect the response: bar,foo\n")));
    }

    @Test
    void shouldIgnoreResponseSetCookieNotSentInBaseRequest() throws Exception {
        // Given
        String path = "/login";
        String bodyWithoutCookie = "logged out";
        String bodyWithCookie = "logged in with app_session";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String cookieHeader = session.getHeaders().get("cookie");
                        String body =
                                cookieHeader != null && cookieHeader.contains("app_session=")
                                        ? bodyWithCookie
                                        : bodyWithoutCookie;
                        return NanoHTTPD.newFixedLengthResponse(
                                Response.Status.OK, NanoHTTPD.MIME_HTML, body);
                    }
                });
        HttpMessage msg = getHttpMessage(HttpRequestHeader.GET, path, bodyWithoutCookie);
        msg.getResponseHeader().addHeader(HttpHeader.SET_COOKIE, "app_session=12345; Path=/");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, is(empty()));
        assertThat(httpMessagesSent, is(empty()));
    }

    @Test
    void shouldNotAlertWhenRequestCookieAffectsResponseAndResponseSetsAnotherCookie()
            throws Exception {
        // Given
        String path = "/login";
        String bodyWithoutCookie = "logged out";
        String bodyWithCookie = "logged in with app_session";
        nano.addHandler(
                new NanoServerHandler(path) {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        String cookieHeader = session.getHeaders().get("cookie");
                        String body =
                                cookieHeader != null && cookieHeader.contains("app_session=")
                                        ? bodyWithCookie
                                        : bodyWithoutCookie;
                        return NanoHTTPD.newFixedLengthResponse(
                                Response.Status.OK, NanoHTTPD.MIME_HTML, body);
                    }
                });
        HttpMessage msg = getHttpMessage(HttpRequestHeader.GET, path, bodyWithCookie);
        TreeSet<HtmlParameter> requestCookies = new TreeSet<>();
        requestCookies.add(new HtmlParameter(HtmlParameter.Type.cookie, "app_session", "12345"));
        msg.setCookieParams(requestCookies);
        msg.getResponseHeader().addHeader(HttpHeader.SET_COOKIE, "theme=dark; Path=/");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, is(empty()));
        assertThat(httpMessagesSent, hasSize(2));
    }
}
