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
package org.zaproxy.zap.extension.ascanrulesBeta;

import static fi.iki.elonen.NanoHTTPD.newFixedLengthResponse;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;

import fi.iki.elonen.NanoHTTPD.IHTTPSession;
import fi.iki.elonen.NanoHTTPD.Response;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.addon.commonlib.http.HttpFieldsNames;
import org.zaproxy.zap.testutils.NanoServerHandler;

/** Unit test for {@link ForbiddenBypassScanRule}. */
class ForbiddenBypassScanRuleUnitTest extends ActiveScannerTest<ForbiddenBypassScanRule> {

    private static final String PROTECTED_PATH = "/protected/endpoint";

    private static final String GENERIC_RESPONSE =
            "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
                    + "<html><head></head><body></body></html>";

    @Override
    protected ForbiddenBypassScanRule createScanner() {
        return new ForbiddenBypassScanRule();
    }

    private static Stream<Arguments> createTestPatterns() {
        return Stream.of(
                Arguments.of("dot", "/./", "/./"),
                Arguments.of("dot2", "..;/", "..;/"),
                Arguments.of("slash", "/", "/"),
                Arguments.of("testus", "/.testus", "/.testus"),
                Arguments.of("app.py", "../app.py", "../app.py"),
                Arguments.of("blank", " /", "%20/"),
                Arguments.of("tab", "\t/", "%09/"));
    }

    @Test
    void shouldNotAlertIfInitialRequestIsNotForbidden() throws Exception {
        // Given
        String path = "/allowed/";
        nano.addHandler(new OkResponse(path));
        HttpMessage msg = this.getHttpMessage(path);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
        assertEquals(1, httpMessagesSent.size());
    }

    @Test
    void shouldNotAlertIfAllRequestsAreForbidden() throws Exception {
        // Given
        String path = "/forbidden/";
        nano.addHandler(new ForbiddenResponse(path));
        HttpMessage msg = this.getHttpMessage(path);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
        assertThat(httpMessagesSent, hasSize(greaterThan(20)));
    }

    @ParameterizedTest
    @MethodSource("createTestPatterns")
    void shouldAlertIfOkObtained(String patternName, String patternValue, String patternAttack)
            throws Exception {
        // Given
        String basePath = "/" + patternName + PROTECTED_PATH;
        if ("slash".equals(patternName)) {
            nano.addHandler(new ForbiddenResponse(basePath + "/./"));
        }
        nano.addHandler(new OkResponse(basePath + patternValue));
        nano.addHandler(new ForbiddenResponse(basePath));
        HttpMessage msg = this.getHttpMessage(basePath);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertAlert(alert);
        assertEquals(basePath + patternAttack, alert.getAttack());
    }

    @Test
    void shouldAlertIfOkWithRewriteUrlHeader() throws Exception {
        // Given
        nano.addHandler(new ForbiddenResponse(PROTECTED_PATH));
        nano.addHandler(new ResponseWithHeaderPayload("/anything", HttpFieldsNames.X_REWRITE_URL));
        HttpMessage msg = this.getHttpMessage(PROTECTED_PATH);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertEquals(HttpFieldsNames.X_REWRITE_URL + ": " + PROTECTED_PATH, alert.getAttack());
        assertAlert(alert);
    }

    @Test
    void shouldAlertIfOkWithRefererHeader() throws Exception {
        // Given
        nano.addHandler(new ForbiddenResponse(PROTECTED_PATH));
        nano.addHandler(new ResponseWithHeaderPayload("/anything", HttpFieldsNames.REFERER));
        HttpMessage msg = this.getHttpMessage(PROTECTED_PATH);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertEquals(HttpFieldsNames.REFERER + ": " + PROTECTED_PATH, alert.getAttack());
        assertAlert(alert);
    }

    @Test
    void shouldAlertIfOkWithOriginalUrlHeader() throws Exception {
        // Given
        nano.addHandler(new ForbiddenResponse(PROTECTED_PATH));
        nano.addHandler(new ResponseWithHeaderPayload("/", HttpFieldsNames.X_ORIGINAL_URL));
        HttpMessage msg = this.getHttpMessage(PROTECTED_PATH);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertEquals(HttpFieldsNames.X_ORIGINAL_URL + ": " + PROTECTED_PATH, alert.getAttack());
        assertAlert(alert);
    }

    @Test
    void shouldAlertIfOkWithCustomIpAuthorizationHeader() throws Exception {
        // Given
        nano.addHandler(new ResponseWithHeaderPayload(PROTECTED_PATH, "x-custom-ip-authorization"));
        HttpMessage msg = this.getHttpMessage(PROTECTED_PATH);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertEquals("x-custom-ip-authorization: 127.0.0.1", alert.getAttack());
        assertAlert(alert);
    }

    @Test
    void shouldNotAlertIfServerAnswersOkToAnyUnknownPath() throws Exception {
        // Given - single page application style catch-all, only the protected path is forbidden
        nano.addHandler(new ForbiddenResponse(PROTECTED_PATH));
        nano.setHandler404(new OkResponse("/"));
        HttpMessage msg = this.getHttpMessage(PROTECTED_PATH);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldNotAlertIfHeaderPayloadUrlIsAlreadyOkWithoutTheHeader() throws Exception {
        // Given
        nano.addHandler(new ForbiddenResponse(PROTECTED_PATH));
        nano.addHandler(new OkResponse("/anything"));
        nano.addHandler(new OkResponse("/"));
        HttpMessage msg = this.getHttpMessage(PROTECTED_PATH);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldAlertIfBypassResponseDiffersFromCatchAllResponse() throws Exception {
        // Given - the catch-all response is the SPA index page, the bypass returns real content
        nano.addHandler(new OkResponse(PROTECTED_PATH + "/"));
        nano.addHandler(new ForbiddenResponse(PROTECTED_PATH));
        nano.setHandler404(new SpaIndexResponse());
        HttpMessage msg = this.getHttpMessage(PROTECTED_PATH);
        rule.init(msg, this.parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertAlert(alert);
        assertEquals(PROTECTED_PATH + "/./", alert.getAttack());
    }

    @Test
    void shouldReturnExpectedMappings() {
        // Given / When
        Map<String, String> tags = rule.getAlertTags();
        // Then
        assertThat(tags.size(), is(equalTo(6)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2025_A01_BROKEN_AC.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2021_A01_BROKEN_AC.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.OWASP_2017_A05_BROKEN_AC.getTag()),
                is(equalTo(true)));
        assertThat(
                tags.containsKey(CommonAlertTag.WSTG_V42_ATHN_04_AUTH_BYPASS.getTag()),
                is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.QA_FULL.getTag()), is(equalTo(true)));
        assertThat(tags.containsKey(PolicyTag.PENTEST.getTag()), is(equalTo(true)));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2025_A01_BROKEN_AC.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2025_A01_BROKEN_AC.getValue())));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2021_A01_BROKEN_AC.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2021_A01_BROKEN_AC.getValue())));
        assertThat(
                tags.get(CommonAlertTag.OWASP_2017_A05_BROKEN_AC.getTag()),
                is(equalTo(CommonAlertTag.OWASP_2017_A05_BROKEN_AC.getValue())));
        assertThat(
                tags.get(CommonAlertTag.WSTG_V42_ATHN_04_AUTH_BYPASS.getTag()),
                is(equalTo(CommonAlertTag.WSTG_V42_ATHN_04_AUTH_BYPASS.getValue())));
    }

    private static void assertAlert(Alert alert) {
        assertEquals("Bypassing 403", alert.getName());
        assertEquals(Alert.RISK_MEDIUM, alert.getRisk());
        assertEquals(Alert.CONFIDENCE_MEDIUM, alert.getConfidence());
    }

    private static class OkResponse extends NanoServerHandler {

        public OkResponse(String path) {
            super(path);
        }

        @Override
        protected Response serve(IHTTPSession session) {
            return newFixedLengthResponse(Response.Status.OK, "text/html", GENERIC_RESPONSE);
        }
    }

    private static class SpaIndexResponse extends NanoServerHandler {

        private static final String BODY =
                """
                <!DOCTYPE html>
                <html lang="en">
                  <head>
                    <meta charset="utf-8">
                    <title>Single Page App</title>
                    <link rel="stylesheet" href="/static/app.css">
                    <script src="/static/app.js"></script>
                  </head>
                  <body>
                    <header><nav><ul><li>Home</li><li>Pricing</li><li>Docs</li></ul></nav></header>
                    <main><div id="root"></div></main>
                    <noscript>You need to enable JavaScript to run this application.</noscript>
                    <footer><p>Copyright Example Corp. All rights reserved.</p></footer>
                  </body>
                </html>
                """;

        public SpaIndexResponse() {
            super("/");
        }

        @Override
        protected Response serve(IHTTPSession session) {
            return newFixedLengthResponse(Response.Status.OK, "text/html", BODY);
        }
    }

    private static class ForbiddenResponse extends NanoServerHandler {

        public ForbiddenResponse(String path) {
            super(path);
        }

        @Override
        protected Response serve(IHTTPSession session) {
            return newFixedLengthResponse(Response.Status.FORBIDDEN, "text/html", GENERIC_RESPONSE);
        }
    }

    private static class ResponseWithHeaderPayload extends NanoServerHandler {

        private final String header;

        public ResponseWithHeaderPayload(String path, String header) {
            super(path);
            this.header = header;
        }

        @Override
        protected Response serve(IHTTPSession session) {
            if (session.getHeaders().get(header) != null) {
                return newFixedLengthResponse(Response.Status.OK, "text/html", GENERIC_RESPONSE);
            }
            return newFixedLengthResponse(Response.Status.FORBIDDEN, "text/html", GENERIC_RESPONSE);
        }
    }
}
