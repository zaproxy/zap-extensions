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

import static fi.iki.elonen.NanoHTTPD.newFixedLengthResponse;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.withSettings;

import fi.iki.elonen.NanoHTTPD;
import fi.iki.elonen.NanoHTTPD.IHTTPSession;
import fi.iki.elonen.NanoHTTPD.Response;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.mockito.MockSettings;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Plugin.AttackStrength;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.zap.authentication.FormBasedAuthenticationMethodType.FormBasedAuthenticationMethod;
import org.zaproxy.zap.extension.authentication.ExtensionAuthentication;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.testutils.NanoServerHandler;

class UsernameEnumerationScanRuleUnitTest extends ActiveScannerTest<UsernameEnumerationScanRule> {

    private static final MockSettings LENIENT = withSettings().strictness(Strictness.LENIENT);

    private ExtensionAuthentication extAuth;
    private Session session;

    @Override
    protected UsernameEnumerationScanRule createScanner() {
        Model model = mock(Model.class, LENIENT);
        session = mock(Session.class, LENIENT);
        given(model.getSession()).willReturn(session);

        ExtensionLoader extensionLoader = mock(ExtensionLoader.class, LENIENT);
        extAuth = mock(ExtensionAuthentication.class, LENIENT);
        given(extAuth.getModel()).willReturn(model);
        given(extensionLoader.getExtension(ExtensionAuthentication.class)).willReturn(extAuth);

        Control.initSingletonForTesting(model, extensionLoader);

        return new UsernameEnumerationScanRule();
    }

    @Override
    protected void shouldSendReasonableNumberOfMessages(
            AttackStrength strength, int maxNumberMessages, String defaultPath)
            throws HttpMalformedHeaderException {
        contextWithLoginUrl(defaultPath);
        super.shouldSendReasonableNumberOfMessages(strength, maxNumberMessages, defaultPath);
    }

    @Test
    void shouldReturnExpectedMappings() {
        // Given / When
        int cwe = rule.getCweId();
        int wasc = rule.getWascId();
        Map<String, String> tags = rule.getAlertTags();
        // Then
        assertThat(cwe, is(equalTo(204)));
        assertThat(wasc, is(equalTo(13)));
        assertThat(tags.size(), is(equalTo(5)));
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
                tags.containsKey(CommonAlertTag.WSTG_V42_IDNT_04_ACCOUNT_ENUMERATION.getTag()),
                is(equalTo(true)));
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
                tags.get(CommonAlertTag.WSTG_V42_IDNT_04_ACCOUNT_ENUMERATION.getTag()),
                is(equalTo(CommonAlertTag.WSTG_V42_IDNT_04_ACCOUNT_ENUMERATION.getValue())));
    }

    @Test
    void shouldSkipIfNoContexts() throws Exception {
        // Given
        given(session.getContexts()).willReturn(List.of());
        rule.init(getHttpMessage(""), parent);
        // When
        rule.scan();
        // Then
        verify(parent).pluginSkipped(rule);
    }

    @Test
    void shouldSkipIfNoContextsWithFormBasedAuthenticationMethod() throws Exception {
        // Given
        Context context = mock(Context.class);
        given(session.getContexts()).willReturn(List.of(context));
        rule.init(getHttpMessage(""), parent);
        // When
        rule.scan();
        // Then
        verify(parent).pluginSkipped(rule);
    }

    @Test
    void shouldNotScanIfLoginUrlDoesNotMatchMessage() throws Exception {
        // Given
        contextWithLoginUrl("/login");
        HttpMessage msg = getHttpMessage("/not-login");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(0));
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldScanMessageWithoutPath() throws Exception {
        // Given
        contextWithLoginUrl("");
        HttpMessage msg = getHttpMessage("");
        rule.init(msg, parent);
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(0)));
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldRaiseAlertIfInvalidUsernameGetsDifferentMessage() throws Exception {
        // Given
        loginPage(
                user ->
                        "admin".equals(user)
                                ? "Wrong password."
                                : "No account exists with that username, please register.");
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
        Alert alert = alertsRaised.get(0);
        assertThat(alert.getParam(), is(equalTo("user")));
        assertThat(alert.getOtherInfo(), containsString("at least 100.0% similar to each other"));
    }

    @Test
    void shouldRaiseAlertIfInvalidUsernameIsRedirectedElsewhere() throws Exception {
        // Given
        contextWithLoginUrl("/login");
        nano.addHandler(
                new NanoServerHandler("/login") {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        Response response =
                                newFixedLengthResponse(
                                        Response.Status.REDIRECT, NanoHTTPD.MIME_HTML, "");
                        String target =
                                "admin".equals(getFirstParamValue(session, "user"))
                                        ? "/home?err=1"
                                        : "/home?err=2";
                        response.addHeader(
                                "Location", "http://" + session.getHeaders().get("host") + target);
                        return response;
                    }
                });
        nano.addHandler(
                new NanoServerHandler("/home") {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        return newFixedLengthResponse(page("Login failed."));
                    }
                });
        rule.init(getHttpMessage("/login?user=admin"), parent);
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(1));
    }

    @Test
    void shouldNotRaiseAlertIfResponseDoesNotDependOnUsername() throws Exception {
        // Given
        loginPage(user -> "Wrong username or password.");
        // When
        rule.scan();
        // Then
        assertThat(httpMessagesSent, hasSize(greaterThan(0)));
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldNotRaiseAlertIfDifferenceIsWithinNoiseOfOriginalResponses() throws Exception {
        // Given
        AtomicInteger requests = new AtomicInteger();
        loginPage(
                user ->
                        requests.getAndIncrement() % 2 == 0
                                ? "Wrong username or password."
                                : "Wrong username or password.<a href=/news>See what is new today</a>");
        // When
        rule.scan();
        // Then
        assertThat(alertsRaised, hasSize(0));
    }

    @Test
    void shouldHaveExpectedExampleAlerts() {
        // Given / When
        List<Alert> alerts = rule.getExampleAlerts();
        // Then
        assertThat(alerts, hasSize(1));
        Alert alert = alerts.get(0);
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_INFO)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_LOW)));
    }

    private void loginPage(Function<String, String> message) throws Exception {
        contextWithLoginUrl("/login");
        nano.addHandler(
                new NanoServerHandler("/login") {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        return newFixedLengthResponse(
                                page(message.apply(getFirstParamValue(session, "user"))));
                    }
                });
        rule.init(getHttpMessage("/login?user=admin"), parent);
    }

    private static String page(String message) {
        StringBuilder page = new StringBuilder("<html><head><title>Login</title></head><body>");
        page.append(
                "<form method=\"post\"><input name=\"user\"><input name=\"pass\" type=\"password\">");
        page.append("<button>Sign in</button></form>\n");
        for (int i = 0; i < 20; i++) {
            page.append("<p>Paragraph ").append(i).append(" with some more words in it.</p>\n");
        }
        return page.append("<div class=\"error\">")
                .append(message)
                .append("</div></body></html>")
                .toString();
    }

    private Context contextWithLoginUrl(String path) throws HttpMalformedHeaderException {
        Context context = mock(Context.class);
        FormBasedAuthenticationMethod authMethod = mock(FormBasedAuthenticationMethod.class);
        given(context.getAuthenticationMethod()).willReturn(authMethod);
        given(extAuth.getLoginRequestURIForContext(context))
                .willReturn(getHttpMessage(path).getRequestHeader().getURI());
        given(session.getContexts()).willReturn(List.of(context));
        given(session.getContextsForUrl(anyString())).willReturn(List.of(context));
        return context;
    }
}
