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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import dev.langchain4j.data.message.AiMessage;
import dev.langchain4j.data.message.ChatMessage;
import dev.langchain4j.data.message.UserMessage;
import dev.langchain4j.model.ModelProvider;
import dev.langchain4j.model.chat.listener.ChatModelRequestContext;
import dev.langchain4j.model.chat.request.ChatRequest;
import dev.langchain4j.model.chat.response.ChatResponse;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.openqa.selenium.By;
import org.openqa.selenium.ElementNotInteractableException;
import org.openqa.selenium.JavascriptExecutor;
import org.openqa.selenium.UnhandledAlertException;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebDriverException;
import org.openqa.selenium.WebElement;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.authhelper.AuthenticationDiagnostics;
import org.zaproxy.addon.authhelper.internal.InitiatorHistoryType;
import org.zaproxy.addon.authhelper.llm.AiAssistedAuthenticationMethodType.AiAssistedAuthenticationMethod;
import org.zaproxy.addon.llm.services.LlmCommunicationService;
import org.zaproxy.addon.llm.ui.LlmChatTabPanel;
import org.zaproxy.zap.utils.I18N;

class AiAuthScriptGeneratorUnitTest {

    private static final String USERNAME = "realUser";
    private static final String PASSWORD = "realS3cret";
    private static final String PROVIDER_URL = "https://llm.example.com/v1/chat/completions";

    private AiAssistedAuthenticationMethod config;
    private LlmCommunicationService llm;
    private AuthenticationDiagnostics diags;
    private LlmExchangeCapture capture;
    private AiAuthScriptGenerator generator;

    @BeforeAll
    static void beforeAll() {
        Constant.messages = mock(I18N.class);
    }

    @BeforeEach
    void setUp() {
        config = new AiAssistedAuthenticationMethodType().createAuthenticationMethod(0);
        config.setLoginPageUrl("http://localhost/login");
        llm = mock(LlmCommunicationService.class);
        diags = mock(AuthenticationDiagnostics.class);
        given(diags.isRecordingMessages()).willReturn(true);
        capture = new LlmExchangeCapture(PROVIDER_URL, null);
        generator = new AiAuthScriptGenerator(config, llm, null, diags, capture);
    }

    private static AiAuthInputElement element(String type, String value) {
        return new AiAuthInputElement(
                "input", type, "id", "name", "label", "placeholder", value, null, true);
    }

    /**
     * Stubs {@code llm.chat(...)} to return a response whose {@code aiMessage().text()} is json.
     */
    private void stubLlmResponse(String json) throws Exception {
        ChatResponse response = chatResponse(json);
        given(llm.chat(any(ChatRequest.class))).willReturn(response);
    }

    private static ChatResponse chatResponse(String json) {
        ChatResponse response = mock(ChatResponse.class);
        AiMessage aiMessage = mock(AiMessage.class);
        given(response.aiMessage()).willReturn(aiMessage);
        given(aiMessage.text()).willReturn(json);
        return response;
    }

    private static final String SUCCESS_RESPONSE =
            """
            { "state": "SUCCESS", "reasoning": "Logged in", "actions": [],
              "successIndicator": { "type": "URL_PATTERN", "value": "home" } }
            """;

    @Nested
    class MaskCredentialValues {

        @Test
        void shouldMaskFilledPasswordTypeField() {
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("password", PASSWORD)),
                            new CredentialMask(USERNAME, PASSWORD));

            assertThat(masked.get(0).value(), is(equalTo(AiAuthTurnPayload.PASSWORD_PLACEHOLDER)));
        }

        @Test
        void shouldNotMaskEmptyPasswordTypeField() {
            // An empty password field must stay empty, so the LLM can tell it still needs filling
            // in rather than believing it already contains a (masked) value.
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("password", "")),
                            new CredentialMask(USERNAME, PASSWORD));

            assertThat(masked.get(0).value(), is(equalTo("")));
        }

        @Test
        void shouldMaskTextFieldValueEqualToRealUsername() {
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("text", USERNAME)),
                            new CredentialMask(USERNAME, PASSWORD));

            assertThat(masked.get(0).value(), is(equalTo(AiAuthTurnPayload.USERNAME_PLACEHOLDER)));
        }

        @Test
        void shouldMaskTextFieldValueEqualToRealPassword() {
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("text", PASSWORD)),
                            new CredentialMask(USERNAME, PASSWORD));

            assertThat(masked.get(0).value(), is(equalTo(AiAuthTurnPayload.PASSWORD_PLACEHOLDER)));
        }

        @Test
        void shouldMaskUsernameInTextFieldValueInAnyCase() {
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("text", "x " + USERNAME.toUpperCase() + " y")),
                            new CredentialMask(USERNAME, PASSWORD));

            assertThat(
                    masked.get(0).value(),
                    is(equalTo("x " + AiAuthTurnPayload.USERNAME_PLACEHOLDER + " y")));
        }

        @Test
        void shouldNotMaskPasswordInPartOfTextFieldValue() {
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("text", "x " + PASSWORD)),
                            new CredentialMask(USERNAME, PASSWORD));

            assertThat(masked.get(0).value(), is(equalTo("x " + PASSWORD)));
        }

        @Test
        void shouldMaskUsernameInLabelPlaceholderAndOptions() {
            AiAuthInputElement element =
                    new AiAuthInputElement(
                            "select",
                            null,
                            USERNAME,
                            USERNAME,
                            "Account " + USERNAME,
                            "e.g. " + USERNAME,
                            null,
                            List.of("Other", USERNAME, PASSWORD),
                            true);

            AiAuthInputElement masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                                    List.of(element), new CredentialMask(USERNAME, PASSWORD))
                            .get(0);

            assertThat(masked.label(), is(equalTo("Account {{username}}")));
            assertThat(masked.placeholder(), is(equalTo("e.g. {{username}}")));
            assertThat(masked.options(), contains("Other", "{{username}}", PASSWORD));
            // Kept, for the selectors.
            assertThat(masked.id(), is(equalTo(USERNAME)));
            assertThat(masked.name(), is(equalTo(USERNAME)));
            assertThat(masked.value(), is(nullValue()));
        }

        @Test
        void shouldNotMaskUnrelatedFieldValues() {
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("text", "Project1")),
                            new CredentialMask(USERNAME, PASSWORD));

            assertThat(masked.get(0).value(), is(equalTo("Project1")));
        }

        @Test
        void shouldNotMaskNullValues() {
            List<AiAuthInputElement> masked =
                    AiAuthScriptGenerator.maskCredentialValues(
                            List.of(element("text", null)), new CredentialMask(USERNAME, PASSWORD));

            assertThat(masked.get(0).value(), nullValue());
        }
    }

    @Nested
    class ExecuteAction {

        private TestWebDriver wd;
        private WebElement webElement;

        @BeforeEach
        void setUpDriver() {
            wd = mock(TestWebDriver.class);
            webElement = mock(WebElement.class);
        }

        @Test
        void shouldClickResolvedElement() {
            when(wd.findElements(By.cssSelector("#submit"))).thenReturn(List.of(webElement));
            AiAuthAction action =
                    new AiAuthAction(AiAuthActionType.CLICK, List.of("#submit"), null);

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            verify(webElement).click();
            assertThat(result.success(), is(true));
            assertThat(result.usedSelector(), is(equalTo("#submit")));
        }

        @Test
        void shouldFailWithFirstLineOfErrorAsItIs() {
            when(wd.findElements(By.cssSelector("#submit"))).thenReturn(List.of(webElement));
            doThrow(
                            new RuntimeException(
                                    "element not interactable: "
                                            + PASSWORD
                                            + "\n  (Session info: chrome=1)\nBuild info: x"))
                    .when(webElement)
                    .click();
            AiAuthAction action =
                    new AiAuthAction(AiAuthActionType.CLICK, List.of("#submit"), null);

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
            assertThat(result.error(), is(equalTo("element not interactable: " + PASSWORD)));
        }

        @Test
        void shouldFailWithRawMessageOfSeleniumErrorAsItIs() {
            when(wd.findElements(By.cssSelector("#submit"))).thenReturn(List.of(webElement));
            doThrow(new ElementNotInteractableException("element not interactable: " + PASSWORD))
                    .when(webElement)
                    .click();
            AiAuthAction action =
                    new AiAuthAction(AiAuthActionType.CLICK, List.of("#submit"), null);

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
            assertThat(result.error(), is(equalTo("element not interactable: " + PASSWORD)));
        }

        @Test
        void shouldFailWithExceptionNameIfSeleniumErrorHasNoMessage() {
            when(wd.findElements(By.cssSelector("#submit"))).thenReturn(List.of(webElement));
            doThrow(new WebDriverException()).when(webElement).click();
            AiAuthAction action =
                    new AiAuthAction(AiAuthActionType.CLICK, List.of("#submit"), null);

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.error(), is(equalTo("WebDriverException")));
        }

        @Test
        void shouldFailWithExceptionNameIfErrorHasNoMessage() {
            when(wd.findElements(By.cssSelector("#submit"))).thenReturn(List.of(webElement));
            doThrow(new IllegalStateException()).when(webElement).click();
            AiAuthAction action =
                    new AiAuthAction(AiAuthActionType.CLICK, List.of("#submit"), null);

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.error(), is(equalTo("IllegalStateException")));
        }

        @Test
        void shouldFailWhenNoElementMatchesAnySelector() {
            when(wd.findElements(By.cssSelector("#missing"))).thenReturn(List.of());
            AiAuthAction action =
                    new AiAuthAction(AiAuthActionType.CLICK, List.of("#missing"), null);

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
        }

        @Test
        void shouldSendRealCredentialButKeepPlaceholderInResult() {
            when(wd.findElements(By.cssSelector("#password"))).thenReturn(List.of(webElement));
            AiAuthAction action =
                    new AiAuthAction(
                            AiAuthActionType.SEND_KEYS,
                            List.of("#password"),
                            AiAuthTurnPayload.PASSWORD_PLACEHOLDER);

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            verify(webElement).sendKeys(PASSWORD);
            assertThat(result.success(), is(true));
            assertThat(result.value(), is(equalTo(AiAuthTurnPayload.PASSWORD_PLACEHOLDER)));
        }

        @Test
        void shouldSelectOptionWithRealCredential() {
            when(wd.findElements(By.cssSelector("#account"))).thenReturn(List.of(webElement));
            when(webElement.getTagName()).thenReturn("select");
            when(webElement.isEnabled()).thenReturn(true);
            // Visible, as Select checks.
            when(webElement.getCssValue(any()))
                    .thenAnswer(
                            invocation ->
                                    switch (invocation.getArgument(0, String.class)) {
                                        case "visibility" -> "visible";
                                        case "opacity" -> "1";
                                        default -> "block";
                                    });
            when(webElement.findElements(any())).thenReturn(List.of());
            AiAuthAction action =
                    new AiAuthAction(
                            AiAuthActionType.SELECT,
                            List.of("#account"),
                            AiAuthTurnPayload.USERNAME_PLACEHOLDER);

            generator.performAction(wd, action, USERNAME, PASSWORD);

            // The options are looked up with the real username, not the placeholder.
            verify(webElement, atLeastOnce())
                    .findElements(argThat(by -> by.toString().contains(USERNAME)));
            verify(webElement, never())
                    .findElements(
                            argThat(
                                    by ->
                                            by.toString()
                                                    .contains(
                                                            AiAuthTurnPayload
                                                                    .USERNAME_PLACEHOLDER)));
        }

        @Test
        void shouldFailSelectWhenOptionNotFound() {
            when(wd.findElements(By.cssSelector("#domain"))).thenReturn(List.of(webElement));
            when(webElement.getTagName()).thenReturn("select");
            when(webElement.getAttribute("multiple")).thenReturn(null);
            when(webElement.findElements(any())).thenReturn(List.of());
            AiAuthAction action =
                    new AiAuthAction(AiAuthActionType.SELECT, List.of("#domain"), "Project1");

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
        }

        @Test
        void shouldWaitForGivenSeconds() {
            AiAuthAction action = new AiAuthAction(AiAuthActionType.WAIT, null, "0");

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(true));
        }

        @Test
        void shouldFailOnInvalidWaitValue() {
            AiAuthAction action = new AiAuthAction(AiAuthActionType.WAIT, null, "not-a-number");

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
        }

        @Test
        void shouldWaitForMaxAllowedSeconds() {
            AiAuthAction action =
                    new AiAuthAction(
                            AiAuthActionType.WAIT,
                            null,
                            String.valueOf(AiAuthScriptGenerator.MAX_WAIT_SECONDS));

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(true));
        }

        @Test
        void shouldFailWhenWaitExceedsMaxAllowedSeconds() {
            // A model-controlled WAIT value must be bounded, otherwise a response like
            // Integer.MAX_VALUE would block the auth worker thread for decades.
            AiAuthAction action =
                    new AiAuthAction(
                            AiAuthActionType.WAIT,
                            null,
                            String.valueOf(AiAuthScriptGenerator.MAX_WAIT_SECONDS + 1));

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
        }

        @Test
        void shouldFailWhenWaitIsExtremelyLarge() {
            AiAuthAction action =
                    new AiAuthAction(
                            AiAuthActionType.WAIT, null, String.valueOf(Integer.MAX_VALUE));

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
        }

        @Test
        void shouldFailWhenWaitIsNegative() {
            AiAuthAction action = new AiAuthAction(AiAuthActionType.WAIT, null, "-1");

            AiAuthActionResult result =
                    generator.performAction(wd, action, USERNAME, PASSWORD).result();

            assertThat(result.success(), is(false));
        }
    }

    @Nested
    class Run {

        private TestWebDriver wd;

        @BeforeEach
        void setUpDriver() {
            wd = mock(TestWebDriver.class);
            when(wd.executeScript(AiAuthScriptGenerator.PAGE_ELEMENTS_JS)).thenReturn("[]");
            when(wd.executeScript(AiAuthScriptGenerator.PAGE_TEXT_JS)).thenReturn("");
            when(wd.getCurrentUrl()).thenReturn("http://localhost/login");
            when(wd.getTitle()).thenReturn("Login");
        }

        @Test
        void shouldReturnFailureWhenLlmReturnsNoParseableResponse() throws Exception {
            given(llm.chat(any(ChatRequest.class))).willThrow(new RuntimeException("boom"));

            AiAuthResult result = generator.run(wd, USERNAME, PASSWORD);

            assertThat(result.success(), is(false));
        }

        @Test
        void shouldReportRawResponseToChatTabWhenNotParseable() throws Exception {
            given(
                            Constant.messages.getString(
                                    "authhelper.auth.method.ai.chat.error.unparseable",
                                    "this is not json"))
                    .willReturn("Unparseable LLM response: this is not json");
            LlmChatTabPanel chatTab = mock(LlmChatTabPanel.class);
            AiAuthScriptGenerator withChatTab =
                    new AiAuthScriptGenerator(config, llm, chatTab, diags, capture);
            stubLlmResponse("this is not json");

            withChatTab.run(wd, USERNAME, PASSWORD);

            verify(chatTab)
                    .appendToOutput(
                            eq(LlmChatTabPanel.ERROR_LABEL),
                            eq("Unparseable LLM response: this is not json"));
        }

        @Test
        void shouldNotThrowWhenLlmReturnsNullActionsForInProgressState() throws Exception {
            stubLlmResponse(
                    """
                    { "state": "IN_PROGRESS", "reasoning": "thinking", "actions": null,
                      "successIndicator": null }
                    """);

            AiAuthResult result = generator.run(wd, USERNAME, PASSWORD);

            // Every turn repeats the same IN_PROGRESS/null-actions response, so the loop should
            // run out its MAX_TURNS budget rather than throwing a NullPointerException.
            assertThat(result.success(), is(false));
        }

        @Test
        void shouldReturnSuccessOnTerminalSuccessState() throws Exception {
            stubLlmResponse(
                    """
                    { "state": "SUCCESS", "reasoning": "Logged in", "actions": [],
                      "successIndicator": { "type": "URL_PATTERN", "value": "home" } }
                    """);

            AiAuthResult result = generator.run(wd, USERNAME, PASSWORD);

            assertThat(result.success(), is(true));
            assertThat(result.finalState(), is(AiAuthState.SUCCESS));
        }

        @Test
        void shouldReturnFailureAfterMaxTurnsWhenStuckInProgress() throws Exception {
            stubLlmResponse(
                    """
                    { "state": "IN_PROGRESS", "reasoning": "still working", "actions": [],
                      "successIndicator": null }
                    """);

            AiAuthResult result = generator.run(wd, USERNAME, PASSWORD);

            assertThat(result.success(), is(false));
            assertThat(result.finalState(), is(AiAuthState.FAILURE));
        }

        @Test
        void shouldRecordTurnStepWithLlmExchange() throws Exception {
            stubLlmResponse(SUCCESS_RESPONSE);

            generator.run(wd, USERNAME, PASSWORD);

            HttpMessage msg = recordedLlmExchange();
            assertThat(msg.getRequestHeader().getURI().toString(), is(equalTo(PROVIDER_URL)));
            assertThat(msg.getRequestHeader().getHeader("X-ZAP-LLM-Turn"), is(equalTo("1")));
            assertThat(msg.getRequestBody().toString(), startsWith("=== SYSTEM ===\n"));
            assertThat(msg.getRequestBody().toString(), containsString("http://localhost/login"));
            assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(200)));
            assertThat(msg.getResponseBody().toString(), containsString("Logged in"));
            assertThat(
                    msg.getResponseHeader().getHeader("X-ZAP-LLM-State"), is(equalTo("SUCCESS")));
            assertThat(msg.getResponseHeader().getHeader("X-ZAP-LLM-Parse-Error"), is(nullValue()));
            verify(diags).recordStep(eq(wd), any(), isNull());
            verify(diags, never()).recordErrorStep(any());
        }

        @Test
        void shouldNotRecordLlmExchangeIfNotRecordingMessages() throws Exception {
            given(diags.isRecordingMessages()).willReturn(false);
            stubLlmResponse(SUCCESS_RESPONSE);

            generator.run(wd, USERNAME, PASSWORD);

            verify(diags, never()).recordMessage(any(), anyInt());
            verify(diags).recordStep(eq(wd), any(), isNull());
        }

        @Test
        void shouldRecordStepWithElementAfterEveryAction() throws Exception {
            WebElement button = mock(WebElement.class);
            when(wd.findElements(By.cssSelector("#login"))).thenReturn(List.of(button));
            ChatResponse inProgress =
                    chatResponse(
                            """
                            { "state": "IN_PROGRESS", "reasoning": "Click",
                              "actions": [
                                { "type": "CLICK", "selectors": ["#login"] },
                                { "type": "CLICK", "selectors": ["#missing"] }
                              ],
                              "successIndicator": null }
                            """);
            ChatResponse success = chatResponse(SUCCESS_RESPONSE);
            given(llm.chat(any(ChatRequest.class))).willReturn(inProgress, success);

            generator.run(wd, USERNAME, PASSWORD);

            // The 2 turns and the failed action.
            verify(diags, times(3)).recordStep(eq(wd), any(), isNull());
            verify(diags).recordStep(eq(wd), any(), eq(button));
            verify(diags, times(2))
                    .recordMessage(any(), eq(InitiatorHistoryType.LLM_EXCHANGE_INITIATOR));
        }

        @Test
        void shouldRecordActionErrorAsItIsButNotSendUsernameInItToLlm() throws Exception {
            WebElement button = mock(WebElement.class);
            when(wd.findElements(By.cssSelector("#login"))).thenReturn(List.of(button));
            String error = "element not interactable: " + USERNAME;
            doThrow(new ElementNotInteractableException(error)).when(button).click();
            given(
                            Constant.messages.getString(
                                    "authhelper.auth.method.diags.steps.ai.action.failed",
                                    1,
                                    1,
                                    AiAuthActionType.CLICK,
                                    error))
                    .willReturn("Action failed: " + error);
            ChatResponse inProgress =
                    chatResponse(
                            """
                            { "state": "IN_PROGRESS", "reasoning": "Click",
                              "actions": [ { "type": "CLICK", "selectors": ["#login"] } ],
                              "successIndicator": null }
                            """);
            ChatResponse success = chatResponse(SUCCESS_RESPONSE);
            given(llm.chat(any(ChatRequest.class))).willReturn(inProgress, success);

            generator.run(wd, USERNAME, PASSWORD);

            verify(diags).recordStep(wd, "Action failed: " + error, button);
            ArgumentCaptor<ChatRequest> captor = ArgumentCaptor.forClass(ChatRequest.class);
            verify(llm, times(2)).chat(captor.capture());
            String secondPrompt =
                    ((UserMessage) captor.getAllValues().get(1).messages().get(1)).singleText();
            assertThat(secondPrompt, not(containsString(USERNAME)));
            assertThat(
                    secondPrompt,
                    containsString(
                            "element not interactable: " + AiAuthTurnPayload.USERNAME_PLACEHOLDER));
        }

        @Test
        void shouldContinueIfRecordingStepFails() throws Exception {
            willThrow(new UnhandledAlertException("Alert shown"))
                    .given(diags)
                    .recordStep(any(WebDriver.class), any(), any());
            stubLlmResponse(SUCCESS_RESPONSE);

            AiAuthResult result = generator.run(wd, USERNAME, PASSWORD);

            assertThat(result.success(), is(true));
        }

        @Test
        void shouldRecordErrorStepWithLlmExchangeWhenCallFails() throws Exception {
            given(llm.chat(any(ChatRequest.class))).willThrow(new RuntimeException("boom"));

            generator.run(wd, USERNAME, PASSWORD);

            HttpMessage msg = recordedLlmExchange();
            assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(999)));
            assertThat(
                    msg.getResponseBody().toString(),
                    is(equalTo("java.lang.RuntimeException: boom")));
            verify(diags).recordErrorStep(wd);
            verify(diags, never()).recordStep(eq(wd), any(), any());
        }

        @Test
        void shouldRecordErrorStepWithLlmExchangeWhenReplyNotParseable() throws Exception {
            stubLlmResponse("this is not json");

            generator.run(wd, USERNAME, PASSWORD);

            HttpMessage msg = recordedLlmExchange();
            assertThat(msg.getResponseBody().toString(), is(equalTo("this is not json")));
            assertThat(
                    msg.getResponseHeader().getHeader("X-ZAP-LLM-Parse-Error"), is(notNullValue()));
            assertThat(msg.getResponseHeader().getHeader("X-ZAP-LLM-State"), is(nullValue()));
            verify(diags).recordErrorStep(wd);
        }

        @Test
        void shouldNotSendUsernameShownInPageToLlm() throws Exception {
            when(wd.getCurrentUrl()).thenReturn("http://localhost/home?user=" + USERNAME);
            when(wd.getTitle()).thenReturn("Welcome " + USERNAME);
            when(wd.executeScript(AiAuthScriptGenerator.PAGE_TEXT_JS))
                    .thenReturn("Logged in as " + USERNAME);
            stubLlmResponse(SUCCESS_RESPONSE);

            generator.run(wd, USERNAME, PASSWORD);

            String sent = sentUserPrompt();
            assertThat(sent, not(containsString(USERNAME)));
            assertThat(sent, containsString(AiAuthTurnPayload.USERNAME_PLACEHOLDER));
        }

        @Test
        void shouldSendHintAndUrlPathAsTheyAre() throws Exception {
            when(wd.getCurrentUrl()).thenReturn("http://localhost/" + USERNAME + "/login");
            config.setHint("Click the " + USERNAME + " tab");
            stubLlmResponse(SUCCESS_RESPONSE);

            generator.run(wd, USERNAME, PASSWORD);

            String sent = sentUserPrompt();
            assertThat(sent, containsString("http://localhost/" + USERNAME + "/login"));
            assertThat(sent, containsString("Click the " + USERNAME + " tab"));
        }

        @Test
        void shouldRecordPromptExactlyAsSent() throws Exception {
            stubLlmResponse(SUCCESS_RESPONSE);

            generator.run(wd, USERNAME, PASSWORD);

            assertThat(
                    recordedLlmExchange().getRequestBody().toString(),
                    containsString("=== USER ===\n" + sentUserPrompt()));
        }

        @Test
        void shouldRecordMessagesAsCapturedIncludingChatMemory() throws Exception {
            ChatResponse response = chatResponse(SUCCESS_RESPONSE);
            given(llm.chat(any(ChatRequest.class)))
                    .willAnswer(
                            invocation -> {
                                ChatRequest request = invocation.getArgument(0);
                                List<ChatMessage> sent = new ArrayList<>();
                                sent.add(UserMessage.from("Earlier prompt"));
                                sent.add(AiMessage.from("Earlier reply"));
                                sent.addAll(request.messages());
                                capture.onRequest(
                                        ChatModelRequestContext.builder()
                                                .chatRequest(
                                                        ChatRequest.builder()
                                                                .messages(sent)
                                                                .build())
                                                .modelProvider(ModelProvider.OTHER)
                                                .attributes(new HashMap<>())
                                                .build());
                                return response;
                            });

            generator.run(wd, USERNAME, PASSWORD);

            assertThat(
                    recordedLlmExchange().getRequestBody().toString(),
                    startsWith(
                            "=== USER ===\nEarlier prompt\n=== AI ===\nEarlier reply\n"
                                    + "=== SYSTEM ===\n"));
        }

        @Test
        void shouldNotFailIfRecordingLlmExchangeFails() throws Exception {
            stubLlmResponse(SUCCESS_RESPONSE);
            doThrow(new RuntimeException("diags failure"))
                    .when(diags)
                    .recordMessage(any(), anyInt());

            AiAuthResult result = generator.run(wd, USERNAME, PASSWORD);

            assertThat(result.success(), is(true));
        }

        private String sentUserPrompt() {
            ArgumentCaptor<ChatRequest> captor = ArgumentCaptor.forClass(ChatRequest.class);
            verify(llm).chat(captor.capture());
            return ((UserMessage) captor.getValue().messages().get(1)).singleText();
        }

        private HttpMessage recordedLlmExchange() {
            ArgumentCaptor<HttpMessage> captor = ArgumentCaptor.forClass(HttpMessage.class);
            verify(diags)
                    .recordMessage(
                            captor.capture(), eq(InitiatorHistoryType.LLM_EXCHANGE_INITIATOR));
            return captor.getValue();
        }
    }

    /** A WebDriver that also implements JavascriptExecutor, as ZAP's browsers always are. */
    private interface TestWebDriver extends WebDriver, JavascriptExecutor {}
}
