/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2022 The ZAP Development Team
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
package org.zaproxy.addon.automation;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.automation.jobs.JobUtils;
import org.zaproxy.zap.authentication.AuthenticationCredentials;
import org.zaproxy.zap.authentication.AuthenticationMethod;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.authentication.AuthenticationMethodType;
import org.zaproxy.zap.authentication.FormBasedAuthenticationMethodType;
import org.zaproxy.zap.authentication.FormBasedAuthenticationMethodType.FormBasedAuthenticationMethod;
import org.zaproxy.zap.authentication.HttpAuthenticationMethodType.HttpAuthenticationMethod;
import org.zaproxy.zap.authentication.JsonBasedAuthenticationMethodType;
import org.zaproxy.zap.authentication.JsonBasedAuthenticationMethodType.JsonBasedAuthenticationMethod;
import org.zaproxy.zap.authentication.ManualAuthenticationMethodType;
import org.zaproxy.zap.authentication.ManualAuthenticationMethodType.ManualAuthenticationMethod;
import org.zaproxy.zap.authentication.ScriptBasedAuthenticationMethodType;
import org.zaproxy.zap.authentication.ScriptBasedAuthenticationMethodType.AuthenticationScriptV2;
import org.zaproxy.zap.authentication.ScriptBasedAuthenticationMethodType.ScriptBasedAuthenticationMethod;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.authentication.ExtensionAuthentication;
import org.zaproxy.zap.extension.script.ExtensionScript;
import org.zaproxy.zap.extension.script.ScriptEngineWrapper;
import org.zaproxy.zap.extension.script.ScriptNode;
import org.zaproxy.zap.extension.script.ScriptWrapper;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.session.SessionManagementMethod;
import org.zaproxy.zap.session.WebSession;
import org.zaproxy.zap.testutils.TestUtils;
import org.zaproxy.zap.users.User;

class AuthenticationDataUnitTest extends TestUtils {

    private static final String TEST_URL_1 = "https://www.example.com/login1";
    private static final String TEST_URL_2 = "https://www.example.com/login2";
    private static final String TEST_FORM_DATA = "username={%username%}&password={%password%}";
    private static final String TEST_JSON_DATA =
            "{\"email\":\"{%username%}\",\"password\":\"{%password%}\"}";

    private static ExtensionLoader extensionLoader;

    @BeforeEach
    void setupEach() throws Exception {
        setUpZap();

        Field extensionScriptField =
                ScriptBasedAuthenticationMethodType.class.getDeclaredField("extensionScript");
        extensionScriptField.setAccessible(true);
        extensionScriptField.set(null, null);

        extensionLoader = mock(ExtensionLoader.class);
        Control.initSingletonForTesting(Model.getSingleton(), extensionLoader);

        mockMessages(new ExtensionAutomation());
    }

    @Test
    void shouldCreateDataFromContextWithNoAuth() {
        // Given
        Context context = mock(Context.class);

        // When
        AuthenticationData data = new AuthenticationData(context);
        Map<String, Object> params = data.getParameters();

        // Then
        assertThat(data.getVerification(), is(nullValue()));
        assertThat(data.getMethod(), is(nullValue()));
        assertThat(params.size(), is(equalTo(0)));
    }

    @Test
    void shouldCreateDataFromContextWithManualAuth() {
        // Given
        ManualAuthenticationMethod manualAuthMethod =
                new ManualAuthenticationMethodType().createAuthenticationMethod(0);
        manualAuthMethod.setAuthCheckingStrategy(AuthCheckingStrategy.EACH_RESP);
        Context context = mock(Context.class);
        given(context.getAuthenticationMethod()).willReturn(manualAuthMethod);

        // When
        AuthenticationData data = new AuthenticationData(context);

        // Then
        assertThat(data.getMethod(), is(equalTo("manual")));
        assertThat(data.getParameters().size(), is(equalTo(0)));
        assertThat(data.getVerification(), is(notNullValue()));
        assertThat(data.getVerification().getMethod(), is(equalTo("response")));
    }

    @Test
    void shouldCreateDataFromContextWithHttpAuth() {
        // Given
        HttpAuthenticationMethod httpAuthMethod = new HttpAuthenticationMethod();
        httpAuthMethod.setHostname("https://www.example.com");
        httpAuthMethod.setRealm("realm");
        httpAuthMethod.setPort(123);
        Context context = mock(Context.class);
        given(context.getAuthenticationMethod()).willReturn(httpAuthMethod);

        // When
        AuthenticationData data = new AuthenticationData(context);
        Map<String, Object> params = data.getParameters();

        // Then
        assertThat(data.getVerification(), is(notNullValue()));
        assertThat(data.getMethod(), is(equalTo("http")));
        assertThat(params.size(), is(equalTo(3)));
        assertThat(
                params.get(AuthenticationData.PARAM_HOSTNAME),
                is(equalTo("https://www.example.com")));
        assertThat(params.get(AuthenticationData.PARAM_REALM), is(equalTo("realm")));
        assertThat(params.get(AuthenticationData.PARAM_PORT), is(equalTo(123)));
    }

    @Test
    void shouldCreateDataFromContextWithFormAuth() {
        // Given
        FormBasedAuthenticationMethodType formType = new FormBasedAuthenticationMethodType();
        FormBasedAuthenticationMethod formAuthMethod = formType.createAuthenticationMethod(-1);

        JobUtils.setPrivateField(
                formAuthMethod, AuthenticationData.PARAM_LOGIN_PAGE_URL, TEST_URL_1);
        JobUtils.setPrivateField(
                formAuthMethod, AuthenticationData.FIELD_LOGIN_REQUEST_URL, TEST_URL_2);
        JobUtils.setPrivateField(
                formAuthMethod, AuthenticationData.PARAM_LOGIN_REQUEST_BODY, TEST_FORM_DATA);

        Context context = mock(Context.class);
        given(context.getAuthenticationMethod()).willReturn(formAuthMethod);

        // When
        AuthenticationData data = new AuthenticationData(context);
        Map<String, Object> params = data.getParameters();

        // Then
        assertThat(data.getVerification(), is(notNullValue()));
        assertThat(data.getMethod(), is(equalTo("form")));
        assertThat(params.size(), is(equalTo(3)));
        assertThat(params.get(AuthenticationData.PARAM_LOGIN_PAGE_URL), is(equalTo(TEST_URL_1)));
        assertThat(params.get(AuthenticationData.PARAM_LOGIN_REQUEST_URL), is(equalTo(TEST_URL_2)));
        assertThat(
                params.get(AuthenticationData.PARAM_LOGIN_REQUEST_BODY),
                is(equalTo(TEST_FORM_DATA)));
    }

    @Test
    void shouldCreateDataFromContextWithJsonAuth() {
        // Given
        JsonBasedAuthenticationMethodType jsonType = new JsonBasedAuthenticationMethodType();
        JsonBasedAuthenticationMethod jsonAuthMethod = jsonType.createAuthenticationMethod(-1);

        JobUtils.setPrivateField(
                jsonAuthMethod, AuthenticationData.PARAM_LOGIN_PAGE_URL, TEST_URL_1);
        JobUtils.setPrivateField(
                jsonAuthMethod, AuthenticationData.FIELD_LOGIN_REQUEST_URL, TEST_URL_2);
        JobUtils.setPrivateField(
                jsonAuthMethod, AuthenticationData.PARAM_LOGIN_REQUEST_BODY, TEST_FORM_DATA);

        Context context = mock(Context.class);
        given(context.getAuthenticationMethod()).willReturn(jsonAuthMethod);

        // When
        AuthenticationData data = new AuthenticationData(context);
        Map<String, Object> params = data.getParameters();

        // Then
        assertThat(data.getVerification(), is(notNullValue()));
        assertThat(data.getMethod(), is(equalTo("json")));
        assertThat(params.size(), is(equalTo(3)));
        assertThat(params.get(AuthenticationData.PARAM_LOGIN_PAGE_URL), is(equalTo(TEST_URL_1)));
        assertThat(params.get(AuthenticationData.PARAM_LOGIN_REQUEST_URL), is(equalTo(TEST_URL_2)));
        assertThat(
                params.get(AuthenticationData.PARAM_LOGIN_REQUEST_BODY),
                is(equalTo(TEST_FORM_DATA)));
    }

    @Test
    void shouldCreateDataFromContextWithScriptAuth() throws IOException {
        // Given
        ScriptBasedAuthenticationMethodType scriptType = new ScriptBasedAuthenticationMethodType();
        ScriptBasedAuthenticationMethod scriptAuthMethod =
                scriptType.createAuthenticationMethod(-1);

        ScriptWrapper scriptWrapper = mock(ScriptWrapper.class);
        File scriptFile = File.createTempFile("scriptAuthTest", ".js");
        given(scriptWrapper.getFile()).willReturn(scriptFile);
        String engineName = "Engine Name";
        given(scriptWrapper.getEngineName()).willReturn(engineName);

        Map<String, String> paramValues = new HashMap<>();
        paramValues.put("field1", "value1");
        paramValues.put("field2", "value2");

        JobUtils.setPrivateField(scriptAuthMethod, "script", scriptWrapper);
        JobUtils.setPrivateField(scriptAuthMethod, "paramValues", paramValues);

        Context context = mock(Context.class);
        given(context.getAuthenticationMethod()).willReturn(scriptAuthMethod);

        // When
        AuthenticationData data = new AuthenticationData(context);

        // Then
        assertThat(data.getVerification(), is(notNullValue()));
        assertThat(data.getMethod(), is(equalTo("script")));
        Map<String, Object> params = data.getParameters();
        assertThat(
                params.get(AuthenticationData.PARAM_SCRIPT).toString(),
                allOf(containsString("scriptAuthTest"), endsWith(".js")));
        assertThat(params.get(AuthenticationData.PARAM_SCRIPT_INLINE), is(nullValue()));
        assertThat(params.get(AuthenticationData.PARAM_SCRIPT_ENGINE), is(equalTo(engineName)));
        assertThat(params.get("field1"), is(equalTo("value1")));
        assertThat(params.get("field2"), is(equalTo("value2")));
    }

    @Test
    void shouldCreateDataFromContextWithScriptAuthUnsavedFile() throws IOException {
        // Given
        ScriptBasedAuthenticationMethodType scriptType = new ScriptBasedAuthenticationMethodType();
        ScriptBasedAuthenticationMethod scriptAuthMethod =
                scriptType.createAuthenticationMethod(-1);

        ScriptWrapper scriptWrapper = mock(ScriptWrapper.class);
        String scriptContent = "Script Content";
        given(scriptWrapper.getContents()).willReturn(scriptContent);
        String engineName = "Engine Name";
        given(scriptWrapper.getEngineName()).willReturn(engineName);

        Map<String, String> paramValues = new HashMap<>();
        paramValues.put("field1", "value1");
        paramValues.put("field2", "value2");

        JobUtils.setPrivateField(scriptAuthMethod, "script", scriptWrapper);
        JobUtils.setPrivateField(scriptAuthMethod, "paramValues", paramValues);

        Context context = mock(Context.class);
        given(context.getAuthenticationMethod()).willReturn(scriptAuthMethod);

        // When
        AuthenticationData data = new AuthenticationData(context);

        // Then
        assertThat(data.getVerification(), is(notNullValue()));
        assertThat(data.getMethod(), is(equalTo("script")));
        Map<String, Object> params = data.getParameters();
        assertThat(params.get(AuthenticationData.PARAM_SCRIPT), is(nullValue()));
        assertThat(params.get(AuthenticationData.PARAM_SCRIPT_INLINE), is(equalTo(scriptContent)));
        assertThat(params.get(AuthenticationData.PARAM_SCRIPT_ENGINE), is(equalTo(engineName)));
        assertThat(params.get("field1"), is(equalTo("value1")));
        assertThat(params.get("field2"), is(equalTo("value2")));
    }

    @ParameterizedTest
    @CsvSource({"realm,realm", ",''", "'',''"})
    void shouldInitContextWithHttpAuth(String realm, String expectedRealm) {
        // Given
        Context context = new Context(null, -1);

        AuthenticationData data = new AuthenticationData();
        data.setMethod("http");
        data.getParameters().put(AuthenticationData.PARAM_HOSTNAME, "https://www.example.com");
        data.getParameters().put(AuthenticationData.PARAM_REALM, realm);
        data.getParameters().put(AuthenticationData.PARAM_PORT, 123);

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);
        AuthenticationMethod authMethod = context.getAuthenticationMethod();

        // Then
        assertThat(authMethod, is(notNullValue()));
        assertThat(authMethod.getClass(), is(equalTo(HttpAuthenticationMethod.class)));
        HttpAuthenticationMethod method = (HttpAuthenticationMethod) authMethod;
        assertThat(
                JobUtils.getPrivateField(method, AuthenticationData.PARAM_HOSTNAME),
                is(equalTo("https://www.example.com")));
        assertThat(
                JobUtils.getPrivateField(method, AuthenticationData.PARAM_REALM),
                is(equalTo(expectedRealm)));
        assertThat(
                JobUtils.getPrivateField(method, AuthenticationData.PARAM_PORT), is(equalTo(123)));
    }

    @Test
    void shouldInitContextWithFormAuth() {
        // Given
        Context context = new Context(null, -1);

        AuthenticationData data = new AuthenticationData();
        data.setMethod("form");
        data.getParameters().put(AuthenticationData.PARAM_LOGIN_PAGE_URL, TEST_URL_1);
        data.getParameters().put(AuthenticationData.PARAM_LOGIN_REQUEST_URL, TEST_URL_2);
        data.getParameters().put(AuthenticationData.PARAM_LOGIN_REQUEST_BODY, TEST_FORM_DATA);

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);
        AuthenticationMethod authMethod = context.getAuthenticationMethod();

        // Then
        assertThat(authMethod, is(notNullValue()));
        assertThat(authMethod.getClass(), is(equalTo(FormBasedAuthenticationMethod.class)));
        FormBasedAuthenticationMethod method = (FormBasedAuthenticationMethod) authMethod;
        assertThat(method.getLoginRequestURL(), is(equalTo(TEST_URL_2)));
        assertThat(
                JobUtils.getPrivateField(method, AuthenticationData.PARAM_LOGIN_PAGE_URL),
                is(equalTo(TEST_URL_1)));
        assertThat(
                JobUtils.getPrivateField(method, AuthenticationData.PARAM_LOGIN_REQUEST_BODY),
                is(equalTo(TEST_FORM_DATA)));
    }

    @Test
    void shouldInitContextWithJsonAuth() {
        // Given
        Context context = new Context(null, -1);

        AuthenticationData data = new AuthenticationData();
        data.setMethod("json");
        data.getParameters().put(AuthenticationData.PARAM_LOGIN_PAGE_URL, TEST_URL_1);
        data.getParameters().put(AuthenticationData.PARAM_LOGIN_REQUEST_URL, TEST_URL_2);
        data.getParameters().put(AuthenticationData.PARAM_LOGIN_REQUEST_BODY, TEST_JSON_DATA);

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);
        AuthenticationMethod authMethod = context.getAuthenticationMethod();

        // Then
        assertThat(authMethod, is(notNullValue()));
        assertThat(authMethod.getClass(), is(equalTo(JsonBasedAuthenticationMethod.class)));
        JsonBasedAuthenticationMethod method = (JsonBasedAuthenticationMethod) authMethod;
        assertThat(method.getLoginRequestURL(), is(equalTo(TEST_URL_2)));
        assertThat(
                JobUtils.getPrivateField(method, AuthenticationData.PARAM_LOGIN_PAGE_URL),
                is(equalTo(TEST_URL_1)));
        assertThat(
                JobUtils.getPrivateField(method, AuthenticationData.PARAM_LOGIN_REQUEST_BODY),
                is(equalTo(TEST_JSON_DATA)));
    }

    @Test
    void shouldInitContextWithScriptAuthWithInlinedContent() throws Exception {
        // Given
        Context context = new Context(null, -1);
        ExtensionScript extensionScript = mock(ExtensionScript.class);
        given(extensionLoader.getExtension(ExtensionScript.class)).willReturn(extensionScript);
        given(extensionLoader.getExtension(ExtensionAuthentication.class))
                .willReturn(mock(ExtensionAuthentication.class));

        ScriptWrapper sw = mock(ScriptWrapper.class);
        given(sw.getName()).willReturn("ScriptName");
        ScriptNode node = mock(ScriptNode.class);
        given(node.getUserObject()).willReturn(sw);
        given(extensionScript.addScript(any(), eq(false))).willReturn(node);
        ScriptEngineWrapper scriptEngine = mock(ScriptEngineWrapper.class);
        String scriptEngineName = "EngineName";
        given(extensionScript.getEngineWrapper(scriptEngineName)).willReturn(scriptEngine);
        AuthenticationScriptV2 authScript = mock(AuthenticationScriptV2.class);
        given(authScript.getRequiredParamsNames()).willReturn(new String[0]);
        given(authScript.getOptionalParamsNames()).willReturn(new String[0]);
        given(extensionScript.getInterface(sw, AuthenticationScriptV2.class))
                .willReturn(authScript);
        given(extensionScript.getScript("ScriptName")).willReturn(sw);

        AuthenticationData data = new AuthenticationData();
        data.setMethod("script");
        data.getParameters().put(AuthenticationData.PARAM_SCRIPT_INLINE, "Script Content");
        data.getParameters().put(AuthenticationData.PARAM_SCRIPT_ENGINE, scriptEngineName);

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);

        // Then
        AuthenticationMethod authMethod = context.getAuthenticationMethod();
        assertThat(authMethod, is(notNullValue()));
        assertThat(authMethod.getClass(), is(equalTo(ScriptBasedAuthenticationMethod.class)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(
                JobUtils.getPrivateField(authMethod, AuthenticationData.PARAM_SCRIPT),
                is(sameInstance(sw)));
    }

    @Test
    void shouldInitContextWithScriptAuthAndWarnOnScriptAndScriptInline() throws Exception {
        // Given
        Context context = new Context(null, -1);
        ExtensionScript extensionScript = mock(ExtensionScript.class);
        given(extensionLoader.getExtension(ExtensionScript.class)).willReturn(extensionScript);
        given(extensionLoader.getExtension(ExtensionAuthentication.class))
                .willReturn(mock(ExtensionAuthentication.class));

        ScriptWrapper sw = mock(ScriptWrapper.class);
        given(sw.getName()).willReturn("ScriptName");
        ScriptNode node = mock(ScriptNode.class);
        given(node.getUserObject()).willReturn(sw);
        given(extensionScript.addScript(any(), eq(false))).willReturn(node);
        ScriptEngineWrapper scriptEngine = mock(ScriptEngineWrapper.class);
        String scriptEngineName = "EngineName";
        given(extensionScript.getEngineWrapper(scriptEngineName)).willReturn(scriptEngine);
        AuthenticationScriptV2 authScript = mock(AuthenticationScriptV2.class);
        given(authScript.getRequiredParamsNames()).willReturn(new String[0]);
        given(authScript.getOptionalParamsNames()).willReturn(new String[0]);
        given(extensionScript.getInterface(sw, AuthenticationScriptV2.class))
                .willReturn(authScript);
        given(extensionScript.getScript("ScriptName")).willReturn(sw);

        AuthenticationData data = new AuthenticationData();
        data.setMethod("script");
        data.getParameters().put(AuthenticationData.PARAM_SCRIPT, "/path/to/some-file");
        data.getParameters().put(AuthenticationData.PARAM_SCRIPT_INLINE, "Script Content");
        data.getParameters().put(AuthenticationData.PARAM_SCRIPT_ENGINE, scriptEngineName);

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);

        // Then
        AuthenticationMethod authMethod = context.getAuthenticationMethod();
        assertThat(authMethod, is(notNullValue()));
        assertThat(authMethod.getClass(), is(equalTo(ScriptBasedAuthenticationMethod.class)));
        assertThat(
                JobUtils.getPrivateField(authMethod, AuthenticationData.PARAM_SCRIPT),
                is(sameInstance(sw)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
        assertThat(
                progress.getWarnings(),
                contains(
                        "Only one of 'scriptInline' or 'script' should be specified, not both. Using 'scriptInline' value."));
    }

    @Test
    void shouldInitContextWithOAuth2Auth() {
        // Given
        Context context = new Context(null, -1);
        ExtensionAuthentication extAuth = mock(ExtensionAuthentication.class);
        given(extensionLoader.getExtension(ExtensionAuthentication.class)).willReturn(extAuth);
        AuthenticationMethodType oauth2Type = mock(AuthenticationMethodType.class);
        TestOAuth2Method testMethod = new TestOAuth2Method(oauth2Type);
        given(oauth2Type.createAuthenticationMethod(anyInt())).willReturn(testMethod);
        given(extAuth.getAuthenticationMethodTypeForIdentifier(9)).willReturn(oauth2Type);

        AuthenticationData data = new AuthenticationData();
        data.setMethod("oauth2");
        data.getParameters().put(AuthenticationData.PARAM_GRANT_TYPE, "refresh_token");
        data.getParameters()
                .put(AuthenticationData.PARAM_TOKEN_ENDPOINT, "https://example.com/token");
        data.getParameters().put(AuthenticationData.PARAM_CLIENT_ID, "my-client");
        data.getParameters().put(AuthenticationData.PARAM_CLIENT_SECRET, "my-secret");
        data.getParameters()
                .put(
                        AuthenticationData.PARAM_EXTRA_TOKEN_PARAMS,
                        Map.of("audience", "https://api.example.com"));
        data.getParameters().put(AuthenticationData.PARAM_DIAGNOSTICS, true);

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);

        // Then
        assertThat(context.getAuthenticationMethod(), is(sameInstance(testMethod)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_GRANT_TYPE),
                is(equalTo("refresh_token")));
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_TOKEN_ENDPOINT),
                is(equalTo("https://example.com/token")));
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_CLIENT_ID),
                is(equalTo("my-client")));
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_CLIENT_SECRET),
                is(equalTo("my-secret")));
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_EXTRA_TOKEN_PARAMS),
                is(equalTo(Map.of("audience", "https://api.example.com"))));
        assertThat(JobUtils.getPrivateField(testMethod, "diagnostics"), is(equalTo(true)));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void shouldInitContextWithAiAuth(boolean diagnostics) {
        // Given
        Context context = new Context(null, -1);
        ExtensionAuthentication extAuth = mock(ExtensionAuthentication.class);
        given(extensionLoader.getExtension(ExtensionAuthentication.class)).willReturn(extAuth);
        AuthenticationMethodType aiType = mock(AuthenticationMethodType.class);
        TestAiMethod testMethod = new TestAiMethod(aiType);
        given(aiType.createAuthenticationMethod(anyInt())).willReturn(testMethod);
        given(extAuth.getAuthenticationMethodTypeForIdentifier(10)).willReturn(aiType);

        AuthenticationData data = new AuthenticationData();
        data.setMethod(AuthenticationData.METHOD_AI);
        data.getParameters()
                .put(AuthenticationData.PARAM_LOGIN_PAGE_URL, "https://example.com/login");
        data.getParameters().put(AuthenticationData.PARAM_LOGIN_AI_HINT, "Select Project1");
        data.getParameters().put(AuthenticationData.PARAM_DIAGNOSTICS, diagnostics);

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);

        // Then
        assertThat(context.getAuthenticationMethod(), is(sameInstance(testMethod)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_LOGIN_PAGE_URL),
                is(equalTo("https://example.com/login")));
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_LOGIN_AI_HINT),
                is(equalTo("Select Project1")));
        assertThat(JobUtils.getPrivateField(testMethod, "diagnostics"), is(equalTo(diagnostics)));
    }

    @Test
    void shouldNotEnableAiAuthDiagnosticsByDefault() {
        // Given
        Context context = new Context(null, -1);
        ExtensionAuthentication extAuth = mock(ExtensionAuthentication.class);
        given(extensionLoader.getExtension(ExtensionAuthentication.class)).willReturn(extAuth);
        AuthenticationMethodType aiType = mock(AuthenticationMethodType.class);
        TestAiMethod testMethod = new TestAiMethod(aiType);
        testMethod.diagnostics = true;
        given(aiType.createAuthenticationMethod(anyInt())).willReturn(testMethod);
        given(extAuth.getAuthenticationMethodTypeForIdentifier(10)).willReturn(aiType);

        AuthenticationData data = new AuthenticationData();
        data.setMethod(AuthenticationData.METHOD_AI);
        data.getParameters()
                .put(AuthenticationData.PARAM_LOGIN_PAGE_URL, "https://example.com/login");

        AutomationProgress progress = new AutomationProgress();

        // When
        data.initContextAuthentication(context, progress, new AutomationEnvironment(progress));

        // Then
        assertThat(JobUtils.getPrivateField(testMethod, "diagnostics"), is(equalTo(false)));
    }

    @Test
    void shouldKeepDefaultOAuth2GrantTypeWhenNotSpecified() {
        // Given
        Context context = new Context(null, -1);
        ExtensionAuthentication extAuth = mock(ExtensionAuthentication.class);
        given(extensionLoader.getExtension(ExtensionAuthentication.class)).willReturn(extAuth);
        AuthenticationMethodType oauth2Type = mock(AuthenticationMethodType.class);
        TestOAuth2Method testMethod = new TestOAuth2Method(oauth2Type);
        given(oauth2Type.createAuthenticationMethod(anyInt())).willReturn(testMethod);
        given(extAuth.getAuthenticationMethodTypeForIdentifier(9)).willReturn(oauth2Type);

        AuthenticationData data = new AuthenticationData();
        data.setMethod("oauth2");
        // Intentionally not setting grantType, relying on the method's built-in default.
        data.getParameters()
                .put(AuthenticationData.PARAM_TOKEN_ENDPOINT, "https://example.com/token");

        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = new AutomationEnvironment(progress);

        // When
        data.initContextAuthentication(context, progress, env);

        // Then
        assertThat(
                JobUtils.getPrivateField(testMethod, AuthenticationData.PARAM_GRANT_TYPE),
                is(equalTo("client_credentials")));
    }

    @Test
    void shouldFailOnInvalidAuthData() {
        // Given
        AutomationProgress progress = new AutomationProgress();

        // When
        new AuthenticationData("bad data", progress);

        // Then
        assertThat(progress.hasErrors(), is(true));
        assertThat(progress.getErrors().size(), is(1));
        assertThat(progress.getErrors().get(0), is("Invalid authentication in context: bad data"));
    }

    @Test
    void shouldFailOnInvalidAuthMethod() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        LinkedHashMap<String, Object> data = new LinkedHashMap<>();
        data.put("method", "badmethod");

        // When
        new AuthenticationData(data, progress);

        // Then
        assertThat(progress.hasErrors(), is(true));
        assertThat(progress.getErrors().size(), is(1));
        assertThat(
                progress.getErrors().get(0),
                is("Invalid authentication method: {method=badmethod}"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                AuthenticationData.PARAM_HOSTNAME,
                AuthenticationData.PARAM_REALM,
                AuthenticationData.PARAM_LOGIN_PAGE_URL,
                AuthenticationData.PARAM_LOGIN_REQUEST_BODY,
                AuthenticationData.PARAM_LOGIN_REQUEST_URL
            })
    void shouldFailOnBadStringParams(String param) {
        // Given
        AutomationProgress progress = new AutomationProgress();
        LinkedHashMap<String, Object> data = new LinkedHashMap<>();
        LinkedHashMap<String, Object> params = new LinkedHashMap<>();
        params.put(param, new LinkedHashMap<String, Object>());
        data.put("parameters", params);

        // When
        new AuthenticationData(data, progress);

        // Then
        assertThat(progress.hasErrors(), is(true));
        assertThat(progress.getErrors().size(), is(1));
        assertThat(
                progress.getErrors().get(0),
                is("Invalid authentication %s: {parameters={%s={}}}".formatted(param, param)));
    }

    @Test
    void shouldFailOnBadPortParam() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        LinkedHashMap<String, Object> data = new LinkedHashMap<>();
        LinkedHashMap<String, Object> params = new LinkedHashMap<>();
        params.put(AuthenticationData.PARAM_PORT, "not a num");
        data.put("parameters", params);

        // When
        new AuthenticationData(data, progress);

        // Then
        assertThat(progress.hasErrors(), is(true));
        assertThat(progress.getErrors().size(), is(1));
        assertThat(
                progress.getErrors().get(0),
                is("Invalid authentication port: {parameters={port=not a num}}"));
    }

    /**
     * Stand-in for {@code OAuth2AuthenticationMethod}, which lives in the authhelper add-on and
     * isn't available as a dependency here. Field names mirror the real class so that {@link
     * JobUtils#setPrivateField(Object, String, Object)} reflection behaves the same way.
     */
    private static class TestOAuth2Method extends TestAuthenticationMethod {

        private String grantType = "client_credentials";
        private String tokenEndpoint;
        private String clientId;
        private String clientSecret;
        private String clientAuthMethod;
        private String scope;
        private String accessTokenField;
        private String refreshTokenField;
        private Map<String, String> extraTokenParams = new LinkedHashMap<>();
        private boolean diagnostics;

        TestOAuth2Method(AuthenticationMethodType type) {
            super(type);
        }
    }

    /**
     * Stand-in for {@code AiAssistedAuthenticationMethod}, which lives in the authhelper add-on and
     * isn't available as a dependency here. Field names mirror the real class so that {@link
     * JobUtils#setPrivateField(Object, String, Object)} reflection behaves the same way.
     */
    private static class TestAiMethod extends TestAuthenticationMethod {

        private String loginPageUrl;
        private String browserId;
        private int loginPageWait;
        private String hint;
        private boolean diagnostics;

        TestAiMethod(AuthenticationMethodType type) {
            super(type);
        }
    }

    private abstract static class TestAuthenticationMethod extends AuthenticationMethod {

        private final AuthenticationMethodType type;

        TestAuthenticationMethod(AuthenticationMethodType type) {
            this.type = type;
        }

        @Override
        public boolean isConfigured() {
            return true;
        }

        @Override
        protected AuthenticationMethod duplicate() {
            return this;
        }

        @Override
        public AuthenticationCredentials createAuthenticationCredentials() {
            return null;
        }

        @Override
        public AuthenticationMethodType getType() {
            return type;
        }

        @Override
        public WebSession authenticate(
                SessionManagementMethod sessionManagementMethod,
                AuthenticationCredentials credentials,
                User user) {
            return null;
        }

        @Override
        public ApiResponse getApiResponseRepresentation() {
            return null;
        }

        @Override
        public void replaceUserDataInPollRequest(HttpMessage msg, User user) {}
    }
}
