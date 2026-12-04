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
package org.zaproxy.addon.authhelper;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.withSettings;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import javax.jdo.PersistenceManager;
import javax.jdo.PersistenceManagerFactory;
import javax.jdo.Transaction;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.openqa.selenium.By;
import org.openqa.selenium.JavascriptExecutor;
import org.openqa.selenium.OutputType;
import org.openqa.selenium.TakesScreenshot;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebDriverException;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.authhelper.AuthDiagnosticsPolicy.Mode;
import org.zaproxy.addon.authhelper.internal.db.Diagnostic;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticMessage;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticStep;
import org.zaproxy.addon.authhelper.internal.db.TableJdo;
import org.zaproxy.addon.network.common.ZapSocketTimeoutException;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.network.HttpSenderListener;
import org.zaproxy.zap.testutils.TestUtils;
import org.zaproxy.zap.users.User;

class AuthenticationDiagnosticsUnitTest extends TestUtils {

    private static final String CONTEXT_NAME = "context";

    private AuthDiagnosticsPolicy policy;
    private MockedStatic<TableJdo> tableJdo;
    private PersistenceManager pm;
    private Transaction tx;

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionAuthhelper());
        Model model = mock(Model.class);
        Session session = mock(Session.class);
        lenient().when(model.getSession()).thenReturn(session);
        lenient().when(session.getContext(CONTEXT_NAME)).thenReturn(mock(Context.class));
        Model.setSingletonForTesting(model);
        Control.initSingletonForTesting(model);

        policy =
                new AuthDiagnosticsPolicy() {
                    @Override
                    boolean register() {
                        return true;
                    }
                };
        AuthenticationDiagnostics.setRetention(policy);

        pm = mock(PersistenceManager.class);
        tx = mock(Transaction.class);
        lenient().when(pm.currentTransaction()).thenReturn(tx);
        PersistenceManagerFactory pmf = mock(PersistenceManagerFactory.class);
        lenient().when(pmf.getPersistenceManager()).thenReturn(pm);

        tableJdo = mockStatic(TableJdo.class);
        tableJdo.when(TableJdo::getPmf).thenReturn(pmf);
    }

    @AfterEach
    void tearDown() {
        AuthenticationDiagnostics.setRetention(null);
        policy.clearAll();
        tableJdo.close();
    }

    @Test
    void shouldPersistOnClose() {
        // Given / When
        new AuthenticationDiagnostics(true, "method", CONTEXT_NAME, "user").close();
        // Then
        verify(pm).makePersistent(any(Diagnostic.class));
        verify(tx).commit();
    }

    @Test
    void shouldDeferToPolicyInsteadOfPersistingWhenPolicyActive() {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 5);
        User user = mock(User.class);
        Context userContext = mock(Context.class);
        given(userContext.getName()).willReturn(CONTEXT_NAME);
        given(user.getContext()).willReturn(userContext);
        given(user.getName()).willReturn("user");

        // When: constructed disabled, but policy is active for this context.
        new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user").close();
        // Then: close() deferred to the policy rather than persisting directly.
        verify(pm, never()).makePersistent(any());

        // And: the policy can still commit the deferred diagnostic on failure.
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        verify(pm).makePersistent(any(Diagnostic.class));
    }

    @Test
    void shouldNotPersistWhenDisabled() {
        // Given
        AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user");
        // When
        diags.close();
        // Then
        verify(pm, never()).makePersistent(any());
    }

    private static WebDriver webDriver() {
        return mock(
                WebDriver.class,
                withSettings()
                        .defaultAnswer(Answers.RETURNS_DEEP_STUBS)
                        .extraInterfaces(TakesScreenshot.class, JavascriptExecutor.class));
    }

    static Stream<Arguments> stepRecording() {
        return Stream.of(
                arguments(false, Mode.AUTH_ON_FAILURE, false, true, false),
                arguments(false, Mode.AUTH_ON_FAILURE, true, true, false),
                arguments(false, Mode.AUTH_FAILURE_ROLLING, false, true, true),
                arguments(true, Mode.AUTH_ON_FAILURE, false, true, true));
    }

    @ParameterizedTest
    @MethodSource("stepRecording")
    void shouldRecordStepDataAccordingToModeAndStep(
            boolean enabled,
            Mode mode,
            boolean errorStep,
            boolean screenshot,
            boolean elementsAndStorage) {
        // Given
        policy.configure(CONTEXT_NAME, mode, 2);
        WebDriver wd = webDriver();
        try (AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(enabled, "method", CONTEXT_NAME, "user")) {
            // When
            if (errorStep) {
                diags.recordErrorStep(wd);
            } else {
                diags.recordStep(wd, "step");
            }
        }
        // Then
        verify((TakesScreenshot) wd, screenshot ? atLeastOnce() : never())
                .getScreenshotAs(OutputType.BASE64);
        verify(wd, elementsAndStorage ? atLeastOnce() : never()).findElements(any(By.class));
        verify((JavascriptExecutor) wd, elementsAndStorage ? atLeastOnce() : never())
                .executeScript(anyString());
    }

    @Test
    void shouldKeepOnlyLastStepOnAuthOnFailure() {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        // When
        try (AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
            diags.recordStep(webDriver(), "step 1");
            diags.recordStep(webDriver(), "step 2");
            diags.recordStep("step 3");
        }
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        // Then
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(1));
        assertThat(diagnostic.getSteps().get(0).getDescription(), is(equalTo("step 3")));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void shouldKeepLastStepAndErrorStepOnAuthOnFailure(boolean withWebDriver) {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        // When
        try (AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
            if (withWebDriver) {
                diags.recordStep(webDriver(), "step 1");
                diags.recordStep(webDriver(), "step 2");
                diags.recordErrorStep(webDriver());
            } else {
                diags.recordStep("step 1");
                diags.recordStep("step 2");
                diags.recordErrorStep(null);
            }
        }
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        // Then
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(2));
        assertThat(diagnostic.getSteps().get(0).getDescription(), is(equalTo("step 2")));
        assertThat(
                diagnostic.getSteps().get(1).getDescription(),
                is(
                        equalTo(
                                Constant.messages.getString(
                                        "authhelper.auth.method.diags.steps.error"))));
    }

    @Test
    void shouldKeepErrorStepAndLastStepOnAuthOnFailureIfStepRecordedAfterError() {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        // When
        try (AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
            diags.recordStep("step 1");
            diags.recordErrorStep(null);
            diags.recordStep("step 2");
            diags.recordStep("step 3");
        }
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        // Then
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(2));
        assertThat(
                diagnostic.getSteps().get(0).getDescription(),
                is(
                        equalTo(
                                Constant.messages.getString(
                                        "authhelper.auth.method.diags.steps.error"))));
        assertThat(diagnostic.getSteps().get(1).getDescription(), is(equalTo("step 3")));
    }

    @Test
    void shouldKeepPreviousStepOnAuthOnFailureIfRecordingStepFails() {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        WebDriver failingWebDriver = webDriver();
        given(failingWebDriver.getCurrentUrl()).willThrow(new WebDriverException("gone"));
        // When
        try (AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
            diags.recordStep("step 1");
            assertThrows(
                    WebDriverException.class, () -> diags.recordStep(failingWebDriver, "step 2"));
        }
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        // Then
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(1));
        assertThat(diagnostic.getSteps().get(0).getDescription(), is(equalTo("step 1")));
    }

    @Test
    void shouldNotRecordMessagesOfStepsOnAuthOnFailure() throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        HttpMessage msg = new HttpMessage();
        msg.getRequestHeader().setMethod("GET");
        msg.getRequestHeader().setURI(new URI("https://www.example.com", true));
        // When
        try (MockedConstruction<HistoryReference> history =
                mockConstruction(HistoryReference.class)) {
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                diags.recordStep(msg, "step");
            }
            // Then
            assertThat(history.constructed(), is(empty()));
        }
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(1));
        assertThat(diagnostic.getSteps().get(0).getUrl(), is(equalTo("https://www.example.com")));
        assertThat(diagnostic.getSteps().get(0).getMessages(), is(empty()));
    }

    @Test
    void shouldRecordVerificationRequestAndStepOnAuthOnFailure() throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        HttpMessage authMsg = new HttpMessage();
        authMsg.getRequestHeader().setMethod("GET");
        authMsg.getRequestHeader().setURI(new URI("https://www.example.com/login", true));
        HttpMessage pollMsg = new HttpMessage();
        pollMsg.getRequestHeader().setMethod("GET");
        pollMsg.getRequestHeader().setURI(new URI("https://www.example.com/poll", true));
        boolean authenticated;
        // When
        try (MockedStatic<HttpSender> sender = mockStatic(HttpSender.class);
                MockedConstruction<HistoryReference> history =
                        mockConstruction(HistoryReference.class)) {
            ArgumentCaptor<HttpSenderListener> captor =
                    ArgumentCaptor.forClass(HttpSenderListener.class);
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                authenticated =
                        diags.recordVerification(
                                authMsg,
                                () -> {
                                    sender.verify(() -> HttpSender.addListener(captor.capture()));
                                    captor.getAllValues()
                                            .get(captor.getAllValues().size() - 1)
                                            .onHttpResponseReceive(
                                                    pollMsg,
                                                    HttpSender.AUTHENTICATION_POLL_INITIATOR,
                                                    null);
                                    return false;
                                });
            }
            // Then
            assertThat(history.constructed(), hasSize(1));
            sender.verify(
                    () -> HttpSender.removeListener(any(HttpSenderListener.class)), atLeastOnce());
        }
        assertThat(authenticated, is(equalTo(false)));
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(1));
        assertThat(
                diagnostic.getSteps().get(0).getDescription(),
                is(equalTo("Unauthenticated Message")));
        assertThat(diagnostic.getSteps().get(0).getMessages(), hasSize(1));
    }

    @Test
    void shouldKeepStepBeforeFailedVerificationOnAuthOnFailure() throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        HttpMessage authMsg = new HttpMessage();
        authMsg.getRequestHeader().setMethod("GET");
        authMsg.getRequestHeader().setURI(new URI("https://www.example.com/login", true));
        // When
        try (MockedStatic<HttpSender> sender = mockStatic(HttpSender.class);
                MockedConstruction<HistoryReference> history =
                        mockConstruction(HistoryReference.class)) {
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                diags.recordStep("First");
                diags.recordStep("Second");
                diags.recordVerification(authMsg, () -> false);
            }
            sender.verify(
                    () -> HttpSender.removeListener(any(HttpSenderListener.class)), atLeastOnce());
            history.constructed();
        }
        // Then
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(2));
        assertThat(diagnostic.getSteps().get(0).getDescription(), is(equalTo("Second")));
        assertThat(
                diagnostic.getSteps().get(1).getDescription(),
                is(equalTo("Unauthenticated Message")));
    }

    @Test
    void shouldKeepLastStepWithScreenshotOnFailedVerificationOnAuthOnFailure() throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        HttpMessage authMsg = new HttpMessage();
        authMsg.getRequestHeader().setMethod("GET");
        authMsg.getRequestHeader().setURI(new URI("https://www.example.com/login", true));
        WebDriver wd = webDriver();
        given(((TakesScreenshot) wd).getScreenshotAs(OutputType.BASE64)).willReturn("data");
        // When
        try (MockedStatic<HttpSender> sender = mockStatic(HttpSender.class);
                MockedConstruction<HistoryReference> history =
                        mockConstruction(HistoryReference.class)) {
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                diags.recordStep(wd, "Useful");
                diags.recordStep("Session management");
                diags.recordVerification(authMsg, () -> false);
            }
            sender.verify(
                    () -> HttpSender.removeListener(any(HttpSenderListener.class)), atLeastOnce());
            history.constructed();
        }
        // Then
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(3));
        assertThat(diagnostic.getSteps().get(0).getDescription(), is(equalTo("Useful")));
        assertThat(diagnostic.getSteps().get(0).getScreenshot(), is(notNullValue()));
        assertThat(
                diagnostic.getSteps().get(1).getDescription(), is(equalTo("Session management")));
        assertThat(diagnostic.getSteps().get(1).getScreenshot(), is(nullValue()));
        assertThat(
                diagnostic.getSteps().get(2).getDescription(),
                is(equalTo("Unauthenticated Message")));
    }

    @Test
    void shouldKeepStepsFromLastScreenshotOnFailedVerificationOnAuthOnFailure() throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        WebDriver wd = webDriver();
        given(((TakesScreenshot) wd).getScreenshotAs(OutputType.BASE64)).willReturn("data");
        // When
        try (MockedStatic<HttpSender> sender = mockStatic(HttpSender.class);
                MockedConstruction<HistoryReference> history =
                        mockConstruction(HistoryReference.class)) {
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                diags.recordStep(wd, "Useful");
                diags.recordStep("Dropped");
                diags.recordErrorStep(null);
                diags.recordStep("Session management");
                diags.recordVerification(() -> false);
            }
            sender.verify(
                    () -> HttpSender.removeListener(any(HttpSenderListener.class)), atLeastOnce());
            history.constructed();
        }
        // Then
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(
                diagnostic.getSteps().stream().map(DiagnosticStep::getDescription).toList(),
                contains("Useful", "Error", "Session management", "Unauthenticated Message"));
    }

    @Test
    void shouldKeepStepBeforeFailedVerificationWithoutScreenshotOnAuthOnFailure() throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        // When
        try (MockedStatic<HttpSender> sender = mockStatic(HttpSender.class);
                MockedConstruction<HistoryReference> history =
                        mockConstruction(HistoryReference.class)) {
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                diags.recordStep("First");
                diags.recordStep("Second");
                diags.recordVerification(() -> false);
            }
            sender.verify(
                    () -> HttpSender.removeListener(any(HttpSenderListener.class)), atLeastOnce());
            history.constructed();
        }
        // Then
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(
                diagnostic.getSteps().stream().map(DiagnosticStep::getDescription).toList(),
                contains("Second", "Unauthenticated Message"));
    }

    @Test
    void shouldKeepLastStepWithScreenshotOnFailedVerificationWithoutMessageOnAuthOnFailure()
            throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        WebDriver wd = webDriver();
        given(((TakesScreenshot) wd).getScreenshotAs(OutputType.BASE64)).willReturn("data");
        // When
        try (MockedStatic<HttpSender> sender = mockStatic(HttpSender.class);
                MockedConstruction<HistoryReference> history =
                        mockConstruction(HistoryReference.class)) {
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                diags.recordStep(wd, "Useful");
                diags.recordStep("Token request");
                diags.recordStep("Token response");
                diags.recordVerification(() -> false);
            }
            sender.verify(
                    () -> HttpSender.removeListener(any(HttpSenderListener.class)), atLeastOnce());
            history.constructed();
        }
        // Then
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(
                diagnostic.getSteps().stream().map(DiagnosticStep::getDescription).toList(),
                contains("Useful", "Token response", "Unauthenticated Message"));
    }

    @Test
    void shouldOnlyKeepLastStepAfterPassedVerificationOnAuthOnFailure() throws Exception {
        // Given
        policy.configure(CONTEXT_NAME, Mode.AUTH_ON_FAILURE, 2);
        User user = mockUser();
        HttpMessage authMsg = new HttpMessage();
        authMsg.getRequestHeader().setMethod("GET");
        authMsg.getRequestHeader().setURI(new URI("https://www.example.com/login", true));
        // When
        try (MockedStatic<HttpSender> sender = mockStatic(HttpSender.class);
                MockedConstruction<HistoryReference> history =
                        mockConstruction(HistoryReference.class)) {
            try (AuthenticationDiagnostics diags =
                    new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user")) {
                diags.recordStep("First");
                diags.recordStep("Second");
                diags.recordVerification(authMsg, () -> true);
                diags.recordErrorStep(null);
            }
            sender.verify(
                    () -> HttpSender.removeListener(any(HttpSenderListener.class)), atLeastOnce());
            history.constructed();
        }
        // Then
        policy.onAuthenticationRequestFailure(user, mock(HttpMessage.class));
        Diagnostic diagnostic = persistedDiagnostic();
        assertThat(diagnostic.getSteps(), hasSize(2));
        assertThat(
                diagnostic.getSteps().get(0).getDescription(),
                is(equalTo("Authenticated Message")));
    }

    private static User mockUser() {
        User user = mock(User.class);
        Context userContext = mock(Context.class);
        given(userContext.getName()).willReturn(CONTEXT_NAME);
        given(user.getContext()).willReturn(userContext);
        given(user.getName()).willReturn("user");
        return user;
    }

    private Diagnostic persistedDiagnostic() {
        ArgumentCaptor<Diagnostic> captor = ArgumentCaptor.forClass(Diagnostic.class);
        verify(pm).makePersistent(captor.capture());
        return captor.getValue();
    }

    private static LlmExchangeData llmExchangeData(String parseError, String callError) {
        return new LlmExchangeData(
                3,
                "model-x",
                "system prompt",
                "user prompt",
                "raw reply",
                "IN_PROGRESS",
                parseError,
                callError,
                10,
                20,
                Instant.ofEpochMilli(1000),
                Duration.ofMillis(1500));
    }

    @Test
    void shouldCreateLlmExchangeMessage() throws Exception {
        // Given
        LlmExchangeData data = llmExchangeData(null, null);
        // When
        HttpMessage msg = AuthenticationDiagnostics.createLlmExchangeMessage(data);
        // Then
        assertThat(msg.getRequestHeader().getMethod(), is(equalTo("POST")));
        assertThat(
                msg.getRequestHeader().getURI().toString(),
                is(equalTo("https://llm.invalid/authhelper/ai-auth/turn/3")));
        assertThat(
                msg.getRequestHeader().getHeader(HttpHeader.CONTENT_TYPE),
                is(equalTo("text/plain; charset=UTF-8")));
        assertThat(msg.getRequestHeader().getHeader("X-ZAP-LLM-Model"), is(equalTo("model-x")));
        assertThat(
                msg.getRequestBody().toString(),
                is(equalTo("=== SYSTEM ===\nsystem prompt\n=== USER ===\nuser prompt")));
        assertThat(
                msg.getRequestHeader().getContentLength(),
                is(equalTo(msg.getRequestBody().length())));
        assertThat(msg.getTimeSentMillis(), is(equalTo(1000L)));
        assertThat(msg.getTimeElapsedMillis(), is(equalTo(1500)));
        assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(200)));
        assertThat(
                msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE),
                is(equalTo("text/plain; charset=UTF-8")));
        assertThat(msg.getResponseHeader().getHeader("X-ZAP-LLM-Input-Tokens"), is(equalTo("10")));
        assertThat(msg.getResponseHeader().getHeader("X-ZAP-LLM-Output-Tokens"), is(equalTo("20")));
        assertThat(
                msg.getResponseHeader().getHeader("X-ZAP-LLM-State"), is(equalTo("IN_PROGRESS")));
        assertThat(msg.getResponseHeader().getHeader("X-ZAP-LLM-Parse-Error"), is(nullValue()));
        assertThat(msg.getResponseBody().toString(), is(equalTo("raw reply")));
        assertThat(AuthenticationDiagnostics.isLlmExchangeMessage(msg), is(equalTo(true)));
    }

    @Test
    void shouldCreateLlmExchangeMessageWithParseErrorOnSingleLine() throws Exception {
        // Given
        LlmExchangeData data = llmExchangeData("line 1\r\nline 2", null);
        // When
        HttpMessage msg = AuthenticationDiagnostics.createLlmExchangeMessage(data);
        // Then
        assertThat(
                msg.getResponseHeader().getHeader("X-ZAP-LLM-Parse-Error"),
                is(equalTo("line 1 line 2")));
        assertThat(
                new HttpResponseHeader(msg.getResponseHeader().toString()).getStatusCode(),
                is(equalTo(200)));
    }

    @Test
    void shouldCreateFailureResponseInLlmExchangeMessageWhenCallFailed() throws Exception {
        // Given
        LlmExchangeData data = llmExchangeData(null, "LLM down");
        // When
        HttpMessage msg = AuthenticationDiagnostics.createLlmExchangeMessage(data);
        // Then
        assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(999)));
        assertThat(msg.getResponseBody().toString(), containsString("LLM down"));
        assertThat(msg.getRequestBody().toString(), containsString("user prompt"));
    }

    @Test
    void shouldNotIdentifyNormalMessageAsLlmExchange() {
        assertThat(
                AuthenticationDiagnostics.isLlmExchangeMessage(new HttpMessage()),
                is(equalTo(false)));
    }

    @Test
    void shouldRecordLlmExchangeAsAuthenticationMessageOfStep() {
        // Given
        AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(true, "method", CONTEXT_NAME, "user");
        List<Object> historyTypes = new ArrayList<>();
        // When
        try (MockedConstruction<HistoryReference> history =
                mockConstruction(
                        HistoryReference.class,
                        (mock, context) -> historyTypes.add(context.arguments().get(1)))) {
            diags.recordLlmExchange(llmExchangeData(null, null));
            diags.recordStep(webDriver(), "step");
            diags.close();
            // Then
            assertThat(history.constructed(), hasSize(1));
        }
        assertThat(historyTypes, contains(HistoryReference.TYPE_AUTHENTICATION));
        DiagnosticMessage message = persistedDiagnostic().getSteps().get(0).getMessages().get(0);
        assertThat(
                message.getInitiator(),
                is(equalTo(AuthenticationDiagnostics.LLM_EXCHANGE_INITIATOR)));
    }

    @Test
    void shouldNotRecordLlmExchangeWhenDisabled() {
        // Given
        AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(false, "method", CONTEXT_NAME, "user");
        // When
        try (MockedConstruction<HistoryReference> history =
                mockConstruction(HistoryReference.class)) {
            diags.recordLlmExchange(llmExchangeData(null, null));
            diags.close();
            // Then
            assertThat(history.constructed(), is(empty()));
        }
    }

    @Test
    void shouldRecordRequestWhenSendFails() throws Exception {
        // Given
        AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(true, "method", CONTEXT_NAME, "user", true);
        HttpMessage msg = new HttpMessage();
        msg.getRequestHeader().setMethod("GET");
        msg.getRequestHeader().setURI(new URI("https://www.example.com", true));
        // When
        try (MockedConstruction<HistoryReference> history =
                mockConstruction(HistoryReference.class)) {
            diags.recordSendFailure(msg, 1, new IOException("failed"));
            diags.recordStep(webDriver(), "step");
            diags.close();
            // Then
            assertThat(history.constructed(), hasSize(1));
        }
        assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(999)));
        assertThat(msg.getResponseBody().toString(), containsString("failed"));
        // The response header must survive a re-serialise/re-parse round-trip (e.g. persisting to
        // and reading back from the history DB), which a status code needing zero-padding (a
        // plain int toString() of 0-99) would not.
        HttpResponseHeader roundTripped =
                new HttpResponseHeader(msg.getResponseHeader().toString());
        assertThat(roundTripped.getStatusCode(), is(equalTo(999)));
        ArgumentCaptor<Diagnostic> captor = ArgumentCaptor.forClass(Diagnostic.class);
        verify(pm).makePersistent(captor.capture());
        assertThat(captor.getValue().getSteps().get(0).getMessages(), hasSize(1));
    }

    @Test
    void shouldRecordGatewayTimeoutResponseWhenSendTimesOut() throws Exception {
        // Given
        AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(true, "method", CONTEXT_NAME, "user", true);
        HttpMessage msg = new HttpMessage();
        msg.getRequestHeader().setMethod("GET");
        msg.getRequestHeader().setURI(new URI("https://www.example.com", true));
        ZapSocketTimeoutException cause =
                new ZapSocketTimeoutException(new SocketTimeoutException("timed out"), 20);
        // When
        try (MockedConstruction<HistoryReference> history =
                mockConstruction(HistoryReference.class)) {
            diags.recordSendFailure(msg, 1, cause);
            diags.recordStep(webDriver(), "step");
            diags.close();
            assertThat(history.constructed(), hasSize(1));
        }
        // Then
        assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(999)));
        assertThat(msg.getResponseBody().toString(), containsString("20"));
    }

    @Test
    void shouldNotRecordFailedRequestForRealAuthenticationDiagnostics() throws Exception {
        // Given
        AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(true, "method", CONTEXT_NAME, "user");
        HttpMessage msg = new HttpMessage();
        msg.getRequestHeader().setMethod("GET");
        msg.getRequestHeader().setURI(new URI("https://www.example.com", true));
        // When
        try (MockedConstruction<HistoryReference> history =
                mockConstruction(HistoryReference.class)) {
            diags.recordSendFailure(msg, 1, new IOException("failed"));
            diags.recordStep(webDriver(), "step");
            diags.close();
            // Then
            assertThat(history.constructed(), empty());
        }
        assertThat(msg.getResponseHeader().isEmpty(), is(equalTo(true)));
    }

    @Test
    void shouldRecordFailedRequestEvenIfNotRelevantToAuthDiags() throws Exception {
        // Given
        AuthenticationDiagnostics diags =
                new AuthenticationDiagnostics(true, "method", CONTEXT_NAME, "user", true);
        HttpMessage msg = new HttpMessage();
        msg.getRequestHeader().setMethod("GET");
        // An image request would be excluded by AuthUtils.isRelevantToAuthDiags(msg), which must
        // not apply here: there is no authentication flow to be relevant to for this traffic.
        msg.getRequestHeader().setURI(new URI("https://www.example.com/photo.png", true));
        // When
        try (MockedConstruction<HistoryReference> history =
                mockConstruction(HistoryReference.class)) {
            diags.recordSendFailure(msg, 1, new IOException("failed"));
            diags.recordStep(webDriver(), "step");
            diags.close();
            // Then
            assertThat(history.constructed(), hasSize(1));
        }
        assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(999)));
    }

    /** The session status hook, which does not use the stubs of the outer class. */
    @Nested
    @MockitoSettings(strictness = Strictness.LENIENT)
    class SessionStatusHook {

        @AfterEach
        void tearDown() {
            AuthenticationDiagnostics.setSessionStatusHook(null);
        }

        @Test
        void shouldNotBeSessionStatusWithoutHook() {
            assertThat(AuthenticationDiagnostics.isSessionStatus("context"), is(equalTo(false)));
            assertThat(AuthenticationDiagnostics.getSessionStatusStart("context"), is(nullValue()));
        }

        @Test
        void shouldUseHookForSessionStatus() {
            // Given
            Instant start = Instant.now();
            AuthenticationDiagnostics.setSessionStatusHook(c -> "context".equals(c) ? start : null);

            // When / Then
            assertThat(AuthenticationDiagnostics.isSessionStatus("context"), is(equalTo(true)));
            assertThat(
                    AuthenticationDiagnostics.getSessionStatusStart("context"), is(equalTo(start)));
            assertThat(AuthenticationDiagnostics.isSessionStatus("other"), is(equalTo(false)));
            assertThat(AuthenticationDiagnostics.getSessionStatusStart("other"), is(nullValue()));
        }
    }
}
