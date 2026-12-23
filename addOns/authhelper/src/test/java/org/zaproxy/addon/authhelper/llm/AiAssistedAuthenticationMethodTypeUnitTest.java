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
package org.zaproxy.addon.authhelper.llm;

import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.CoreMatchers.instanceOf;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.not;
import static org.hamcrest.CoreMatchers.nullValue;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.file.Files;
import java.nio.file.Path;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.RecordContext;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.zaproxy.addon.authhelper.AuthUtils;
import org.zaproxy.addon.authhelper.AuthUtils.Verification;
import org.zaproxy.addon.authhelper.ClientScriptBasedAuthenticationMethodType.ClientScriptBasedAuthenticationMethod;
import org.zaproxy.addon.authhelper.ClientScriptBasedAuthenticationMethodType.ClientScriptBasedAuthenticationMethod.LoginResult;
import org.zaproxy.addon.authhelper.llm.AiAssistedAuthenticationMethodType.AiAssistedAuthenticationMethod;
import org.zaproxy.addon.llm.ExtensionLlm;
import org.zaproxy.zap.authentication.AuthenticationHelper;
import org.zaproxy.zap.authentication.AuthenticationMethod;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.authentication.UsernamePasswordAuthenticationCredentials;
import org.zaproxy.zap.extension.api.ApiDynamicActionImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.script.ExtensionScript;
import org.zaproxy.zap.extension.script.ScriptWrapper;
import org.zaproxy.zap.extension.stats.InMemoryStats;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.session.SessionManagementMethod;
import org.zaproxy.zap.session.WebSession;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.Stats;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class AiAssistedAuthenticationMethodTypeUnitTest {

    @AfterAll
    static void cleanUp() {
        Model.setSingletonForTesting(mock(Model.class));
    }

    @Nested
    class MethodIdentification {

        @Test
        void shouldHaveCorrectMethodIdentifier() {
            assertThat(AiAssistedAuthenticationMethodType.METHOD_IDENTIFIER, is(equalTo(10)));
        }

        @Test
        void shouldIdentifyItsOwnMethodType() {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            AiAssistedAuthenticationMethod method = type.createAuthenticationMethod(0);
            assertThat(type.isTypeForMethod(method), is(true));
        }

        @Test
        void shouldNotIdentifyOtherMethodTypes() {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            assertThat(type.isTypeForMethod(mock(AuthenticationMethod.class)), is(false));
        }
    }

    @Nested
    class Configuration {

        @Test
        void shouldNotBeConfiguredByDefault() {
            AiAssistedAuthenticationMethod method =
                    new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
            assertThat(method.isConfigured(), is(false));
        }

        @Test
        void shouldBeConfiguredOnceUrlIsSet() {
            AiAssistedAuthenticationMethod method =
                    new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
            method.setLoginPageUrl("https://www.example.com/login");
            assertThat(method.isConfigured(), is(true));
        }

        @Test
        void shouldNotBeConfiguredWithBlankUrl() {
            AiAssistedAuthenticationMethod method =
                    new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
            method.setLoginPageUrl("   ");
            assertThat(method.isConfigured(), is(false));
        }
    }

    @Nested
    class CheckPrerequisites {

        private ExtensionLoader extensionLoader;
        private ExtensionLlm extLlm;
        private AiAssistedAuthenticationMethod method;

        @BeforeEach
        void setUp() {
            Constant.messages = mock(I18N.class);
            extensionLoader = mock(ExtensionLoader.class);
            Control.initSingletonForTesting(mock(Model.class), extensionLoader);
            extLlm = mock(ExtensionLlm.class);
            given(extensionLoader.getExtension(ExtensionLlm.class)).willReturn(extLlm);
            given(Constant.messages.getString("authhelper.auth.method.ai.error.llm.notconfigured"))
                    .willReturn(
                            "No LLM provider is configured. Configure this in the LLM Options.");
            method = new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
        }

        @Test
        void shouldReturnNullWhenLlmIsConfigured() {
            given(extLlm.isConfigured()).willReturn(true);

            String issue = method.checkPrerequisites();

            assertThat(issue, is(nullValue()));
        }

        @Test
        void shouldReportIssueWhenLlmNotConfigured() {
            given(extLlm.isConfigured()).willReturn(false);

            String issue = method.checkPrerequisites();

            assertThat(
                    issue,
                    is(
                            equalTo(
                                    "No LLM provider is configured. Configure this in the LLM"
                                            + " Options.")));
        }
    }

    @Nested
    class FieldDefaultsAndDuplication {

        @ParameterizedTest
        @NullAndEmptySource
        void shouldNotOverrideBrowserIdWithNullOrEmpty(String value) {
            AiAssistedAuthenticationMethod method =
                    new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
            String defaultId = method.getBrowserId();
            method.setBrowserId(value);
            assertThat(method.getBrowserId(), is(equalTo(defaultId)));
        }

        @Test
        void shouldTreatNullHintAsEmpty() {
            AiAssistedAuthenticationMethod method =
                    new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
            method.setHint(null);
            assertThat(method.getHint(), is(equalTo("")));
        }

        @Test
        void shouldDuplicateAllFields() {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            AiAssistedAuthenticationMethod original = type.createAuthenticationMethod(0);
            original.setLoginPageUrl("https://www.example.com/login");
            original.setBrowserId("firefox");
            original.setLoginPageWait(10);
            original.setHint("The domain dropdown must be set to Project1");
            original.setDiagnostics(true);

            AiAssistedAuthenticationMethod copy =
                    (AiAssistedAuthenticationMethod) original.duplicate();

            assertThat(copy, is(not(sameInstance(original))));
            assertThat(copy.getLoginPageUrl(), is(equalTo("https://www.example.com/login")));
            assertThat(copy.getBrowserId(), is(equalTo("firefox")));
            assertThat(copy.getLoginPageWait(), is(equalTo(10)));
            assertThat(copy.getHint(), is(equalTo("The domain dropdown must be set to Project1")));
            assertThat(copy.isDiagnostics(), is(equalTo(true)));
        }

        @Test
        void shouldNotRecordDiagnosticsByDefault() {
            AiAssistedAuthenticationMethod method =
                    new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);

            assertThat(method.isDiagnostics(), is(equalTo(false)));
        }
    }

    @Nested
    class Api {

        @Test
        void shouldBeConfiguredThroughTheApi() throws Exception {
            ApiDynamicActionImplementor api =
                    new AiAssistedAuthenticationMethodType().getSetMethodForContextApiAction();
            Model model = mock(Model.class);
            Model.setSingletonForTesting(model);
            Session session = mock(Session.class);
            given(model.getSession()).willReturn(session);
            int contextId = 1;
            Context context = new Context(session, contextId);
            given(session.getContext(contextId)).willReturn(context);

            JSONObject params = new JSONObject();
            params.put("contextId", contextId);
            params.put("loginPageUrl", "https://www.example.com/login");
            params.put("browserId", "firefox");
            params.put("loginPageWait", "8");
            params.put("hint", "Select Project1 in the domain dropdown");
            params.put("diagnostics", "true");

            api.handleAction(params);

            AuthenticationMethod method = context.getAuthenticationMethod();
            assertThat(method, is(instanceOf(AiAssistedAuthenticationMethod.class)));
            AiAssistedAuthenticationMethod ai = (AiAssistedAuthenticationMethod) method;
            assertThat(ai.getLoginPageUrl(), is(equalTo("https://www.example.com/login")));
            assertThat(ai.getBrowserId(), is(equalTo("firefox")));
            assertThat(ai.getLoginPageWait(), is(equalTo(8)));
            assertThat(ai.getHint(), is(equalTo("Select Project1 in the domain dropdown")));
            assertThat(ai.isDiagnostics(), is(equalTo(true)));
        }

        @Test
        void shouldBeConfiguredThroughTheApiWithOnlyMandatoryParams() throws Exception {
            ApiDynamicActionImplementor api =
                    new AiAssistedAuthenticationMethodType().getSetMethodForContextApiAction();
            Model model = mock(Model.class);
            Model.setSingletonForTesting(model);
            Session session = mock(Session.class);
            given(model.getSession()).willReturn(session);
            int contextId = 1;
            Context context = new Context(session, contextId);
            given(session.getContext(contextId)).willReturn(context);

            JSONObject params = new JSONObject();
            params.put("contextId", contextId);
            params.put("loginPageUrl", "https://www.example.com/login");

            api.handleAction(params);

            AuthenticationMethod method = context.getAuthenticationMethod();
            assertThat(method, is(instanceOf(AiAssistedAuthenticationMethod.class)));
            AiAssistedAuthenticationMethod ai = (AiAssistedAuthenticationMethod) method;
            assertThat(ai.getLoginPageUrl(), is(equalTo("https://www.example.com/login")));
            assertThat(
                    ai.getBrowserId(),
                    is(equalTo(AiAssistedAuthenticationMethodType.DEFAULT_BROWSER_ID)));
            assertThat(ai.getLoginPageWait(), is(equalTo(5)));
            assertThat(ai.getHint(), is(equalTo("")));
            assertThat(ai.isDiagnostics(), is(equalTo(false)));
        }

        @Test
        void shouldGetConfigurationThroughTheApi() {
            AiAssistedAuthenticationMethod method =
                    new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
            method.setLoginPageUrl("https://www.example.com/login");
            method.setBrowserId("firefox");
            method.setLoginPageWait(8);
            method.setHint("Select Project1 in the domain dropdown");
            method.setDiagnostics(true);

            ApiResponse response = method.getApiResponseRepresentation();

            String expectedResponse =
                    """
                    {"method":{"browserId":"firefox","diagnostics":true,"loginPageWait":8,"hint":"Select Project1 in the domain dropdown","loginPageUrl":"https://www.example.com/login"}}""";
            assertThat(response.toJSON().toString(), is(equalTo(expectedResponse)));
        }
    }

    @Nested
    class ConfigurationExportImport {

        @Test
        void shouldExportAndImportData() throws Exception {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            AiAssistedAuthenticationMethod method1 = type.createAuthenticationMethod(0);
            AiAssistedAuthenticationMethod method2 = type.createAuthenticationMethod(1);
            method1.setLoginPageUrl("https://www.example.com/login");
            method1.setBrowserId("firefox");
            method1.setLoginPageWait(8);
            method1.setHint("Select Project1 in the domain dropdown");
            method1.setDiagnostics(true);
            ZapXmlConfiguration config = new ZapXmlConfiguration();

            method1.getType().exportData(config, method1);
            method2.getType().importData(config, method2);

            assertThat(method2.getLoginPageUrl(), is(equalTo("https://www.example.com/login")));
            assertThat(method2.getBrowserId(), is(equalTo("firefox")));
            assertThat(method2.getLoginPageWait(), is(equalTo(8)));
            assertThat(method2.getHint(), is(equalTo("Select Project1 in the domain dropdown")));
            assertThat(method2.isDiagnostics(), is(equalTo(true)));
        }

        @Test
        void shouldImportDiagnosticsDisabledIfNotExported() throws Exception {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            AiAssistedAuthenticationMethod method = type.createAuthenticationMethod(0);
            method.setDiagnostics(true);
            ZapXmlConfiguration config = new ZapXmlConfiguration();
            config.setProperty("context.authentication.ai.loginpageurl", "https://example.com");
            config.setProperty("context.authentication.ai.browserid", "firefox");
            config.setProperty("context.authentication.ai.loginpagewait", 5);

            type.importData(config, method);

            assertThat(method.isDiagnostics(), is(equalTo(false)));
        }

        @Test
        void shouldExportAndImportEmptyHint() throws Exception {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            AiAssistedAuthenticationMethod method1 = type.createAuthenticationMethod(0);
            AiAssistedAuthenticationMethod method2 = type.createAuthenticationMethod(1);
            method1.setLoginPageUrl("https://www.example.com/login");
            ZapXmlConfiguration config = new ZapXmlConfiguration();

            method1.getType().exportData(config, method1);
            method2.getType().importData(config, method2);

            assertThat(method2.getHint(), is(equalTo("")));
        }
    }

    @Nested
    class SessionPersistence {

        @Test
        void shouldPersistAndLoadFromSession() throws Exception {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            AiAssistedAuthenticationMethod method1 = type.createAuthenticationMethod(0);
            method1.setLoginPageUrl("https://www.example.com/login");
            method1.setBrowserId("firefox");
            method1.setLoginPageWait(8);
            method1.setHint("Select Project1 in the domain dropdown");
            method1.setDiagnostics(true);

            Session session = mock(Session.class);
            ArgumentCaptor<String> field1 = ArgumentCaptor.forClass(String.class);
            ArgumentCaptor<String> field2 = ArgumentCaptor.forClass(String.class);
            ArgumentCaptor<String> field3 = ArgumentCaptor.forClass(String.class);
            ArgumentCaptor<String> field4 = ArgumentCaptor.forClass(String.class);
            ArgumentCaptor<String> field5 = ArgumentCaptor.forClass(String.class);

            doNothing()
                    .when(session)
                    .setContextData(
                            anyInt(), eq(RecordContext.TYPE_AUTH_METHOD_FIELD_1), field1.capture());
            doNothing()
                    .when(session)
                    .setContextData(
                            anyInt(), eq(RecordContext.TYPE_AUTH_METHOD_FIELD_2), field2.capture());
            doNothing()
                    .when(session)
                    .setContextData(
                            anyInt(), eq(RecordContext.TYPE_AUTH_METHOD_FIELD_3), field3.capture());
            doNothing()
                    .when(session)
                    .setContextData(
                            anyInt(), eq(RecordContext.TYPE_AUTH_METHOD_FIELD_4), field4.capture());
            doNothing()
                    .when(session)
                    .setContextData(
                            anyInt(), eq(RecordContext.TYPE_AUTH_METHOD_FIELD_5), field5.capture());

            method1.getType().persistMethodToSession(session, 1, method1);

            when(session.getContextDataString(1, RecordContext.TYPE_AUTH_METHOD_FIELD_1, ""))
                    .thenReturn(field1.getValue());
            when(session.getContextDataString(
                            1,
                            RecordContext.TYPE_AUTH_METHOD_FIELD_2,
                            AiAssistedAuthenticationMethodType.DEFAULT_BROWSER_ID))
                    .thenReturn(field2.getValue());
            when(session.getContextDataString(1, RecordContext.TYPE_AUTH_METHOD_FIELD_3, ""))
                    .thenReturn(field3.getValue());
            when(session.getContextDataString(1, RecordContext.TYPE_AUTH_METHOD_FIELD_4, ""))
                    .thenReturn(field4.getValue());
            when(session.getContextDataString(1, RecordContext.TYPE_AUTH_METHOD_FIELD_5, "false"))
                    .thenReturn(field5.getValue());

            AiAssistedAuthenticationMethod method2 =
                    (AiAssistedAuthenticationMethod) type.loadMethodFromSession(session, 1);

            assertThat(method2.getLoginPageUrl(), is(equalTo("https://www.example.com/login")));
            assertThat(method2.getBrowserId(), is(equalTo("firefox")));
            assertThat(method2.getLoginPageWait(), is(equalTo(8)));
            assertThat(method2.getHint(), is(equalTo("Select Project1 in the domain dropdown")));
            assertThat(method2.isDiagnostics(), is(equalTo(true)));
        }

        @Test
        void shouldLoadDefaultsFromSessionWhenFieldsAbsent() throws Exception {
            AiAssistedAuthenticationMethodType type = new AiAssistedAuthenticationMethodType();
            Session session = mock(Session.class);
            when(session.getContextDataString(1, RecordContext.TYPE_AUTH_METHOD_FIELD_1, ""))
                    .thenReturn("");
            when(session.getContextDataString(
                            1,
                            RecordContext.TYPE_AUTH_METHOD_FIELD_2,
                            AiAssistedAuthenticationMethodType.DEFAULT_BROWSER_ID))
                    .thenReturn(AiAssistedAuthenticationMethodType.DEFAULT_BROWSER_ID);
            when(session.getContextDataString(1, RecordContext.TYPE_AUTH_METHOD_FIELD_3, ""))
                    .thenReturn("");
            when(session.getContextDataString(1, RecordContext.TYPE_AUTH_METHOD_FIELD_4, ""))
                    .thenReturn("");

            AiAssistedAuthenticationMethod method =
                    (AiAssistedAuthenticationMethod) type.loadMethodFromSession(session, 1);

            assertThat(method.getLoginPageUrl(), is(equalTo("")));
            assertThat(
                    method.getBrowserId(),
                    is(equalTo(AiAssistedAuthenticationMethodType.DEFAULT_BROWSER_ID)));
            assertThat(method.getLoginPageWait(), is(equalTo(5)));
            assertThat(method.getHint(), is(equalTo("")));
            assertThat(method.isDiagnostics(), is(equalTo(false)));
        }
    }

    @Nested
    class AuthenticateWithScript {

        @TempDir Path tempDir;

        private static final String LOGIN_PAGE_URL = "https://www.example.com/login";

        private InMemoryStats stats;
        private AiAssistedAuthenticationMethod method;
        private ClientScriptBasedAuthenticationMethod clientMethod;
        private SessionManagementMethod sessionManagementMethod;
        private User user;
        private Context context;
        private UsernamePasswordAuthenticationCredentials upCreds;
        private WebSession emptySession;
        private ExtensionScript extScript;
        private ScriptWrapper script;
        private Path scriptFile;

        @BeforeEach
        void setUp() throws Exception {
            ExtensionLoader extensionLoader = mock(ExtensionLoader.class);
            Control.initSingletonForTesting(mock(Model.class), extensionLoader);
            extScript = mock(ExtensionScript.class);
            given(extensionLoader.getExtension(ExtensionScript.class)).willReturn(extScript);
            scriptFile = Files.createFile(tempDir.resolve("script.zst"));
            script = mock(ScriptWrapper.class);
            given(script.getFile()).willReturn(scriptFile.toFile());
            stats = new InMemoryStats();
            Stats.addListener(stats);
            method = new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
            method.setLoginPageUrl(LOGIN_PAGE_URL);
            clientMethod = mock(ClientScriptBasedAuthenticationMethod.class);
            given(clientMethod.getAuthCheckingStrategy())
                    .willReturn(AuthCheckingStrategy.EACH_RESP);
            given(clientMethod.getScript()).willReturn(script);
            sessionManagementMethod = mock(SessionManagementMethod.class);
            emptySession = mock(WebSession.class);
            given(sessionManagementMethod.createEmptyWebSession()).willReturn(emptySession);
            context = mock(Context.class);
            user = mock(User.class);
            given(user.getContext()).willReturn(context);
            upCreds = new UsernamePasswordAuthenticationCredentials("user", "pass");
        }

        @AfterEach
        void removeStats() {
            Stats.removeListener(stats);
        }

        @Test
        void shouldReturnSessionFromGeneratedScript() throws Exception {
            // Given
            WebSession session = mock(WebSession.class);
            givenLoginResult(new LoginResult(session, Verification.VERIFIED, true));
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(session)));
            assertAiSucceeded();
        }

        @Test
        void shouldFailIfGeneratedScriptDoesNotLogIn() throws Exception {
            // Given
            givenLoginResult(new LoginResult(null, null, true));
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(emptySession)));
            assertAiFailed();
            // Client Script already reported the failure.
            assertThat(authFailureStat(), is(nullValue()));
        }

        @Test
        void shouldFailAndNotifyIfAuthMsgNotFound() throws Exception {
            // Given
            givenLoginResult(new LoginResult(mock(WebSession.class), null, false));
            given(clientMethod.getAuthCheckingStrategy())
                    .willReturn(AuthCheckingStrategy.AUTO_DETECT);
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(emptySession)));
            assertAiFailed();
            assertThat(authFailureStat(), is(equalTo(1L)));
        }

        @Test
        void shouldAcceptUnverifiedLoginIfVerificationAutoDetected() throws Exception {
            // Given
            WebSession session = mock(WebSession.class);
            givenLoginResult(new LoginResult(session, Verification.NOT_VERIFIABLE, true));
            given(clientMethod.getAuthCheckingStrategy())
                    .willReturn(AuthCheckingStrategy.AUTO_DETECT);
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(session)));
            assertAiSucceeded();
            assertThat(authFailureStat(), is(nullValue()));
        }

        @Test
        void shouldAcceptLoginWithoutSessionIfAuthMsgFound() throws Exception {
            // Given
            givenLoginResult(new LoginResult(null, Verification.NOT_VERIFIABLE, true));
            given(clientMethod.getAuthCheckingStrategy())
                    .willReturn(AuthCheckingStrategy.AUTO_DETECT);
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(emptySession)));
            assertAiSucceeded();
            verify(context, never()).setAuthenticationMethod(any());
        }

        @Test
        void shouldAcceptVerifiedLoginWithoutSession() throws Exception {
            // Given
            givenLoginResult(new LoginResult(null, Verification.VERIFIED, true));
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(emptySession)));
            assertAiSucceeded();
        }

        @Test
        void shouldAcceptUnverifiableLoginEvenIfVerificationDetectedAfterwards() throws Exception {
            // Given
            WebSession session = mock(WebSession.class);
            givenLoginResult(new LoginResult(session, Verification.NOT_VERIFIABLE, true));
            // The verification detected while the script ran.
            given(clientMethod.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.POLL_URL);
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(session)));
            assertAiSucceeded();
            verify(extScript, never()).removeScript(any());
        }

        @Test
        void shouldFailIfLoginNotVerifiedWithVerificationConfigured() throws Exception {
            // Given
            givenLoginResult(new LoginResult(mock(WebSession.class), Verification.FAILED, true));
            given(clientMethod.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.POLL_URL);
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(emptySession)));
            assertAiFailed();
            // Client Script already reported the failed verification.
            assertThat(authFailureStat(), is(nullValue()));
        }

        @Test
        void shouldFailAndNotifyIfGeneratedScriptThrowsException() throws Exception {
            // Given
            given(clientMethod.login(eq(sessionManagementMethod), any(), eq(user)))
                    .willThrow(new RuntimeException("Script failure"));
            // When
            WebSession result = authenticateWithScript();
            // Then
            assertThat(result, is(sameInstance(emptySession)));
            assertAiFailed();
            assertThat(authFailureStat(), is(equalTo(1L)));
        }

        @Test
        void shouldSwitchBackToAiMethodIfGeneratedScriptFails() throws Exception {
            // Given
            givenLoginResult(new LoginResult(null, null, true));
            given(clientMethod.getAuthCheckingStrategy()).willReturn(AuthCheckingStrategy.POLL_URL);
            given(clientMethod.getPollUrl()).willReturn("https://www.example.com/poll");
            // When
            authenticateWithScript();
            // Then
            verify(context).setAuthenticationMethod(method);
            verify(user).setAuthenticationCredentials(upCreds);
            verify(extScript).removeScript(script);
            assertThat(Files.exists(scriptFile), is(false));
            assertThat(
                    method.getAuthCheckingStrategy(), is(equalTo(AuthCheckingStrategy.POLL_URL)));
            assertThat(method.getPollUrl(), is(equalTo("https://www.example.com/poll")));
        }

        @Test
        void shouldKeepGeneratedScriptIfItLogsIn() throws Exception {
            // Given
            givenLoginResult(new LoginResult(mock(WebSession.class), Verification.VERIFIED, true));
            // When
            authenticateWithScript();
            // Then
            verify(context, never()).setAuthenticationMethod(any());
            verify(user, never()).setAuthenticationCredentials(any());
            verify(extScript, never()).removeScript(any());
            assertThat(Files.exists(scriptFile), is(true));
        }

        private void givenLoginResult(LoginResult result) throws Exception {
            given(clientMethod.login(eq(sessionManagementMethod), any(), eq(user)))
                    .willReturn(result);
        }

        private WebSession authenticateWithScript() {
            return method.authenticateWithScript(
                    clientMethod, sessionManagementMethod, user, upCreds);
        }

        private void assertAiSucceeded() {
            assertThat(aiStat(AuthUtils.AUTH_AI_SUCCEEDED_STATS), is(equalTo(1L)));
            assertThat(aiStat(AuthUtils.AUTH_AI_FAILED_STATS), is(nullValue()));
        }

        private void assertAiFailed() {
            assertThat(aiStat(AuthUtils.AUTH_AI_SUCCEEDED_STATS), is(nullValue()));
            assertThat(aiStat(AuthUtils.AUTH_AI_FAILED_STATS), is(equalTo(1L)));
        }

        private Long authFailureStat() {
            return aiStat(AuthenticationHelper.AUTH_FAILURE_STATS);
        }

        private Long aiStat(String key) {
            return stats.getStat("https://www.example.com", key);
        }
    }
}
