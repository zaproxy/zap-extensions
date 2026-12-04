/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2025 The ZAP Development Team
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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import javax.jdo.PersistenceManager;
import javax.jdo.Transaction;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.openqa.selenium.By;
import org.openqa.selenium.JavascriptExecutor;
import org.openqa.selenium.OutputType;
import org.openqa.selenium.ScriptKey;
import org.openqa.selenium.TakesScreenshot;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebDriverException;
import org.openqa.selenium.WebElement;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.authhelper.internal.db.Diagnostic;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticBrowserStorageItem;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticMessage;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticScreenshot;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticStep;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticWebElement;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticWebElement.SelectorType;
import org.zaproxy.addon.authhelper.internal.db.TableJdo;
import org.zaproxy.addon.network.common.ZapSocketTimeoutException;
import org.zaproxy.zap.extension.zest.ZestZapUtils;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.network.HttpSenderListener;
import org.zaproxy.zest.core.v1.ZestClientElement;
import org.zaproxy.zest.core.v1.ZestClientElementClear;
import org.zaproxy.zest.core.v1.ZestClientFailException;
import org.zaproxy.zest.core.v1.ZestClientLaunch;
import org.zaproxy.zest.core.v1.ZestClientScreenshot;
import org.zaproxy.zest.core.v1.ZestClientWindowClose;
import org.zaproxy.zest.core.v1.ZestRuntime;
import org.zaproxy.zest.core.v1.ZestScript;
import org.zaproxy.zest.core.v1.ZestStatement;

public class AuthenticationDiagnostics implements AutoCloseable {

    private static final Logger LOGGER = LogManager.getLogger(AuthenticationDiagnostics.class);

    /**
     * The initiator of the synthetic messages that record the exchanges with an LLM, chosen to not
     * clash with the {@link HttpSender} initiators.
     */
    public static final int LLM_EXCHANGE_INITIATOR = 1000;

    static final String LLM_EXCHANGE_URL = "https://llm.invalid/authhelper/ai-auth/turn/";
    static final String HEADER_SYNTHETIC = "X-ZAP-Synthetic";
    static final String HEADER_SYNTHETIC_LLM_VALUE = "llm-exchange";
    static final String HEADER_LLM_MODEL = "X-ZAP-LLM-Model";
    static final String HEADER_LLM_INPUT_TOKENS = "X-ZAP-LLM-Input-Tokens";
    static final String HEADER_LLM_OUTPUT_TOKENS = "X-ZAP-LLM-Output-Tokens";
    static final String HEADER_LLM_STATE = "X-ZAP-LLM-State";
    static final String HEADER_LLM_PARSE_ERROR = "X-ZAP-LLM-Parse-Error";

    // Plain text, rather than JSON, so the authhelper passive scan rules (which also scan
    // authentication messages) do not parse the prompt's credential placeholders as a login.
    private static final String TEXT_PLAIN_CONTENT_TYPE = "text/plain; charset=UTF-8";

    private static final List<DiagnosticDataProvider> diagnosticDataProviders =
            Collections.synchronizedList(new ArrayList<>());

    private static final List<MessageAccessedConsumer> messageAccessedConsumers =
            Collections.synchronizedList(new ArrayList<>());

    private static volatile Retention retention;

    private static final String ELEMENT_SELECTOR_SCRIPT =
            """
function isElementPathUnique(path, documentElement) {
  const elements = documentElement.querySelectorAll(path);
  return elements.length === 1;
}

function isElementXPathUnique(xpath, documentElement) {
  const result = documentElement.evaluate(
    xpath,
    documentElement,
    null,
    XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,
    null,
  );
  return result.snapshotLength === 1;
}

function getCSSSelector(element, documentElement) {
  let selector = element.tagName.toLowerCase();
  if (selector === "html") {
    selector = "body";
  } else if (element === documentElement.body) {
    selector = "body";
  } else if (element.parentNode) {
    const parentSelector = getCSSSelector(element.parentNode, documentElement);
    selector = `${parentSelector} > ${selector}`;
  }
  return selector;
}

function getXPath(element, documentElement) {
  if (!element.tagName) {
    return "";
  }

  let selector = element.tagName.toLowerCase();

  if (element.id && isElementXPathUnique(selector, documentElement)) {
    selector += `[@id="${element.id}"]`;
  } else {
    let index = 1;
    let sibling = element.previousSibling;
    let isUnique = true;
    while (sibling) {
      if (
        sibling.nodeType === Node.ELEMENT_NODE &&
        sibling.nodeName === element.nodeName
      ) {
        index += 1;
        isUnique = false;
      }
      sibling = sibling.previousSibling;
    }

    if (isUnique) {
      sibling = element.nextSibling;
      while (sibling) {
        if (
          sibling.nodeType === Node.ELEMENT_NODE &&
          sibling.nodeName === element.nodeName
        ) {
          isUnique = false;
          break;
        }
        sibling = sibling.nextSibling;
      }
    }

    if (index !== 1 || !isUnique) {
      selector += `[${index}]`;
    }
  }

  if (element.parentNode) {
    const parentSelector = getXPath(element.parentNode, documentElement);
    selector = `${parentSelector}/${selector}`;
  }
  return selector;
}

function getSelector(element, documentElement) {
  const selector = { type: "", value: "" };

  if (element.id) {
    selector.type = "css";
    selector.value = `#${element.id}`;
  } else if (
    element.classList.length === 1 &&
    element.classList.item(0) != null &&
    isElementPathUnique(`.${element.classList.item(0)}`, documentElement)
  ) {
    selector.type = "css";
    selector.value = `.${element.classList.item(0)}`;
  } else {
    const cssSelector = getCSSSelector(element, documentElement);
    if (cssSelector && isElementPathUnique(cssSelector, documentElement)) {
      selector.type = "css";
      selector.value = cssSelector;
    } else {
      const xpath = getXPath(element, documentElement);
      if (xpath) {
        selector.type = "xpath";
        selector.value = xpath;
      }
    }
  }

  return selector;
}

return getSelector(arguments[0], document)
""";

    private final HttpSenderListener messageAccessedListener;

    private final boolean enabled;
    private final boolean failureOnly;
    private final boolean recordSendFailures;

    private Diagnostic diagnostic;
    private HttpSenderListener listener;
    private DiagnosticStep currentStep;
    private DiagnosticStep errorStep;
    private ScriptKey elementSelectorScriptKey;
    private boolean interrupted;

    public AuthenticationDiagnostics(
            boolean enabled, String authenticationMethod, String context, String user) {
        this(enabled, authenticationMethod, context, user, null);
    }

    public AuthenticationDiagnostics(
            boolean enabled,
            String authenticationMethod,
            String context,
            String user,
            String script) {
        this(enabled, authenticationMethod, context, user, script, false);
    }

    /**
     * Constructs an instance that also records the request of any message that failed to send (e.g.
     * DNS failure), for the diagnostics job's own (non authentication-specific) traffic recording.
     */
    public AuthenticationDiagnostics(
            boolean enabled,
            String authenticationMethod,
            String context,
            String user,
            boolean recordSendFailures) {
        this(enabled, authenticationMethod, context, user, null, recordSendFailures);
    }

    private AuthenticationDiagnostics(
            boolean enabled,
            String authenticationMethod,
            String context,
            String user,
            String script,
            boolean recordSendFailures) {
        this.recordSendFailures = recordSendFailures;
        Retention currentRetention = retention;
        boolean retained = currentRetention != null && currentRetention.isActive(context);
        this.enabled = enabled || retained;
        boolean retainedOnly = !enabled && retained;
        this.failureOnly = retainedOnly && !currentRetention.isDetailed(context);

        messageAccessedListener =
                new HttpSenderListener() {

                    private Context ctx = Model.getSingleton().getSession().getContext(context);

                    @Override
                    public void onHttpResponseReceive(
                            HttpMessage msg, int initiator, HttpSender sender) {
                        // Nothing to do.

                    }

                    @Override
                    public void onHttpRequestSend(
                            HttpMessage msg, int initiator, HttpSender sender) {
                        messageAccessedConsumers.forEach(e -> e.messageAccessed(ctx, msg));
                    }

                    @Override
                    public int getListenerOrder() {
                        return 0;
                    }
                };
        if (!retainedOnly) {
            HttpSender.addListener(messageAccessedListener);
        }

        if (!this.enabled) {
            return;
        }

        diagnostic = new Diagnostic(authenticationMethod, context, user);
        diagnostic.setScript(script);
        diagnostic.setCreateTimestamp(Instant.now());

        createStep();

        if (failureOnly) {
            return;
        }

        listener =
                new HttpSenderListener() {

                    @Override
                    public void onHttpRequestSend(
                            HttpMessage msg, int initiator, HttpSender sender) {
                        // Nothing to do, recording the whole message.
                    }

                    @Override
                    public void onHttpResponseReceive(
                            HttpMessage msg, int initiator, HttpSender sender) {
                        if (!AuthUtils.isRelevantToAuthDiags(msg)) {
                            return;
                        }
                        addMessageToStep(msg, initiator);
                    }

                    // TODO Add @Override once targeting core 2.18.0
                    public void onHttpSendFailed(
                            HttpMessage msg, int initiator, HttpSender sender, IOException cause) {
                        recordSendFailure(msg, initiator, cause);
                    }

                    @Override
                    public int getListenerOrder() {
                        return Integer.MAX_VALUE;
                    }
                };
        HttpSender.addListener(listener);
    }

    /**
     * Records the request of a message that failed to send, if this instance was constructed to
     * record send failures.
     *
     * <p>Increased visibility for Unit Test pusposes only.
     */
    void recordSendFailure(HttpMessage msg, int initiator, IOException cause) {
        if (recordSendFailures) {
            setFailureResponse(msg, cause);
            addMessageToStep(msg, initiator);
        }
    }

    /**
     * Sets a synthetic response on the given message describing the given failure, so the reason
     * the request has no real response is recorded along with it.
     */
    private static void setFailureResponse(HttpMessage msg, Exception cause) {
        StringBuilder message = new StringBuilder();
        if (cause instanceof ZapSocketTimeoutException timeoutException) {
            message.append("Read timeout (").append(timeoutException.getTimeout()).append("s): ");
        }
        message.append(cause);
        setFailureResponse(msg, message.toString());
    }

    private static void setFailureResponse(HttpMessage msg, String reason) {
        // 999 marks 'no response received', there being no real HTTP status code for a failed
        // send.
        String statusCode = "999";
        String reasonPhrase = "No Response";
        try {
            HttpResponseHeader responseHeader =
                    new HttpResponseHeader(
                            HttpHeader.HTTP11 + " " + statusCode + " " + reasonPhrase);
            responseHeader.setHeader(HttpHeader.CONTENT_TYPE, TEXT_PLAIN_CONTENT_TYPE);
            msg.setResponseHeader(responseHeader);
            setResponseBody(msg, reason);
        } catch (HttpMalformedHeaderException e) {
            LOGGER.warn("Failed to create failure response header:", e);
        }
    }

    private static void setResponseBody(HttpMessage msg, String body) {
        msg.getResponseHeader()
                .setHeader(
                        HttpHeader.CONTENT_LENGTH,
                        Integer.toString(body.getBytes(StandardCharsets.UTF_8).length));
        msg.setResponseBody(body);
    }

    /**
     * Tells whether or not messages are being recorded, that is, the diagnostics are enabled and
     * not just retained on failure.
     *
     * @return {@code true} if messages are being recorded, {@code false} otherwise
     */
    public boolean isRecordingMessages() {
        return enabled && !failureOnly;
    }

    /**
     * Records the given exchange with an LLM as a synthetic message of the current step.
     *
     * <p>Like other messages, it is not recorded if only the failure essentials are being kept.
     *
     * @param data the data of the exchange.
     */
    public void recordLlmExchange(LlmExchangeData data) {
        if (!isRecordingMessages()) {
            return;
        }
        try {
            addMessageToStep(createLlmExchangeMessage(data), LLM_EXCHANGE_INITIATOR);
        } catch (HttpMalformedHeaderException | URIException e) {
            LOGGER.warn("Failed to create the LLM exchange message:", e);
        }
    }

    /**
     * Creates a synthetic message representing the given exchange with an LLM: the prompts in the
     * request body and the raw reply (or the call failure) in the response body.
     */
    static HttpMessage createLlmExchangeMessage(LlmExchangeData data)
            throws HttpMalformedHeaderException, URIException {
        HttpRequestHeader requestHeader =
                new HttpRequestHeader(
                        HttpRequestHeader.POST,
                        new URI(LLM_EXCHANGE_URL + data.turn(), true),
                        HttpHeader.HTTP11);
        requestHeader.setHeader(HttpHeader.CONTENT_TYPE, TEXT_PLAIN_CONTENT_TYPE);
        requestHeader.setHeader(HEADER_SYNTHETIC, HEADER_SYNTHETIC_LLM_VALUE);
        setHeaderIfPresent(requestHeader, HEADER_LLM_MODEL, data.model());

        String requestBody =
                "=== SYSTEM ===\n"
                        + Objects.toString(data.systemPrompt(), "")
                        + "\n=== USER ===\n"
                        + Objects.toString(data.userPrompt(), "");
        requestHeader.setContentLength(requestBody.getBytes(StandardCharsets.UTF_8).length);

        HttpMessage msg = new HttpMessage(requestHeader);
        msg.setRequestBody(requestBody);
        msg.setTimeSentMillis(data.start().toEpochMilli());
        msg.setTimeElapsedMillis((int) data.duration().toMillis());

        if (data.callError() != null) {
            setFailureResponse(msg, data.callError());
            return msg;
        }

        HttpResponseHeader responseHeader = new HttpResponseHeader(HttpHeader.HTTP11 + " 200 OK");
        responseHeader.setHeader(HttpHeader.CONTENT_TYPE, TEXT_PLAIN_CONTENT_TYPE);
        setHeaderIfPresent(responseHeader, HEADER_LLM_INPUT_TOKENS, data.inputTokens());
        setHeaderIfPresent(responseHeader, HEADER_LLM_OUTPUT_TOKENS, data.outputTokens());
        setHeaderIfPresent(responseHeader, HEADER_LLM_STATE, data.state());
        setHeaderIfPresent(responseHeader, HEADER_LLM_PARSE_ERROR, data.parseError());
        msg.setResponseHeader(responseHeader);
        setResponseBody(msg, Objects.toString(data.reply(), ""));
        return msg;
    }

    private static void setHeaderIfPresent(HttpHeader header, String name, Object value) {
        if (value != null) {
            // Header values must be on a single line.
            header.setHeader(name, value.toString().replaceAll("[\\r\\n]+", " "));
        }
    }

    /** Tells whether the given message is a synthetic message recording an exchange with an LLM. */
    public static boolean isLlmExchangeMessage(HttpMessage msg) {
        return HEADER_SYNTHETIC_LLM_VALUE.equals(
                msg.getRequestHeader().getHeader(HEADER_SYNTHETIC));
    }

    /**
     * Sets the script used for the authentication, for example one generated during it.
     *
     * @param script the script.
     */
    public void setScript(String script) {
        if (enabled) {
            diagnostic.setScript(script);
        }
    }

    private void addMessageToStep(HttpMessage msg) {
        addMessageToStep(msg, 0);
    }

    // Synchronised, as messages are added from the proxy threads while the steps are created.
    private synchronized void addMessageToStep(HttpMessage msg, int initiator) {
        try {
            HistoryReference ref =
                    new HistoryReference(
                            Model.getSingleton().getSession(),
                            HistoryReference.TYPE_AUTHENTICATION,
                            msg);

            DiagnosticMessage message = new DiagnosticMessage();
            message.setCreateTimestamp(Instant.now());
            message.setStep(currentStep);
            message.setMessageId(ref.getHistoryId());
            message.setInitiator(initiator);
            currentStep.getMessages().add(message);
        } catch (HttpMalformedHeaderException | DatabaseException e) {
            LOGGER.warn("Failed to persist message:", e);
        }
    }

    public void insertDiagnostics(ZestScript zestScript) {
        if (!enabled || failureOnly) {
            return;
        }

        for (int i = 0; i < zestScript.getStatements().size(); i++) {
            ZestStatement stmt = zestScript.getStatements().get(i);
            if (stmt instanceof ZestClientElementClear || !stmt.isEnabled()) {
                continue;
            }

            if (stmt instanceof ZestClientLaunch launch) {
                ZestClientScreenshotDiag screenshotDiag = new ZestClientScreenshotDiag();
                screenshotDiag.setWindowHandle(launch.getWindowHandle());
                screenshotDiag.setDescription(
                        Constant.messages.getString("authhelper.auth.method.diags.zest.open"));
                i += 1;
                zestScript.getStatements().add(i, screenshotDiag);
            } else if (stmt instanceof ZestClientElement element) {
                ZestClientScreenshotDiag screenshotDiag = new ZestClientScreenshotDiag();
                screenshotDiag.setClientElement(element);
                screenshotDiag.setWindowHandle(element.getWindowHandle());
                screenshotDiag.setDescription(
                        Constant.messages.getString(
                                "authhelper.auth.method.diags.zest.interaction",
                                element.getIndex(),
                                ZestZapUtils.toUiString(element, false)));
                i += 1;
                zestScript.getStatements().add(i, screenshotDiag);
            } else if (stmt instanceof ZestClientWindowClose close) {
                ZestClientScreenshotDiag screenshotDiag = new ZestClientScreenshotDiag();
                screenshotDiag.setWindowHandle(close.getWindowHandle());
                zestScript.getStatements().add(i, screenshotDiag);
                screenshotDiag.setDescription(
                        Constant.messages.getString("authhelper.auth.method.diags.zest.close"));
                i += 1;
            }
        }
    }

    private synchronized void createStep() {
        if (currentStep != null) {
            currentStep.setDiagnostic(diagnostic);
            diagnostic.getSteps().add(currentStep);
        }
        currentStep = new DiagnosticStep();
    }

    private void keepErrorAndLastStepOnly() {
        if (failureOnly) {
            List<DiagnosticStep> steps = diagnostic.getSteps();
            DiagnosticStep last = steps.get(steps.size() - 1);
            DiagnosticStep useful = lastUsefulStep(steps);
            steps.removeIf(step -> step != last && step != errorStep && step != useful);
        }
    }

    /**
     * Gets the most recent step with a screenshot, skipping non-descript (e.g. HTTP only) steps.
     *
     * @param steps the steps.
     * @return the step, or {@code null} if none has a screenshot.
     */
    private static DiagnosticStep lastUsefulStep(List<DiagnosticStep> steps) {
        for (int i = steps.size() - 1; i >= 0; i--) {
            if (steps.get(i).getScreenshot() != null) {
                return steps.get(i);
            }
        }
        return null;
    }

    public void recordStep(WebDriver wd, String description) {
        recordStep(wd, description, null);
    }

    public void recordStep(WebDriver wd, String description, WebElement element) {
        if (!enabled) {
            return;
        }
        recordStepImpl(wd, description, element);
        keepErrorAndLastStepOnly();
    }

    private void recordStepImpl(WebDriver wd, String description, WebElement element) {
        try {
            Thread.sleep(150);
        } catch (InterruptedException e) {
            interrupted = true;
        }

        String url = withInterruptHandled(wd::getCurrentUrl);
        currentStep.setCreateTimestamp(Instant.now());
        currentStep.setUrl(url);
        currentStep.setDescription(description);

        if (wd instanceof TakesScreenshot ts) {
            String data = captureScreenshot(ts, url);
            if (data != null) {
                DiagnosticScreenshot screenshot = new DiagnosticScreenshot();
                screenshot.setData(data);
                screenshot.setCreateTimestamp(Instant.now());
                screenshot.setStep(currentStep);
                currentStep.setScreenshot(screenshot);
            }
        }

        try {
            if (!failureOnly) {
                recordElements(wd, element);
                recordStorage(wd);
            }
        } catch (WebDriverException e) {
            if (!(e.getCause() instanceof InterruptedException)) {
                throw e;
            }
            interrupted = true;
        }

        createStep();

        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private void recordElements(WebDriver wd, WebElement element) {
        if (interrupted) {
            return;
        }

        List<WebElement> foundElements =
                resetWait(wd, () -> wd.findElements(By.xpath("//input|//button")), () -> List.of());
        List<WebElement> forms =
                resetWait(wd, () -> wd.findElements(By.xpath("//form")), () -> List.of());

        currentStep.setWebElement(createDiagnosticWebElement(wd, forms, element));
        for (WebElement foundElement : foundElements) {
            DiagnosticWebElement field = createDiagnosticWebElement(wd, forms, foundElement);
            if (field != null) {
                currentStep.getWebElements().add(field);
            }
        }
    }

    private void recordStorage(WebDriver wd) {
        if (interrupted) {
            return;
        }

        if (wd instanceof JavascriptExecutor je) {
            for (var type : DiagnosticBrowserStorageItem.Type.values()) {
                processStorage(je, type);
            }
        }
    }

    private <T> T withInterruptHandled(Supplier<T> function) {
        interrupted |= Thread.interrupted();

        try {
            return function.get();
        } catch (WebDriverException e) {
            if (!(e.getCause() instanceof InterruptedException)) {
                throw e;
            }

            // Retry again with interruption cleared.
            interrupted |= Thread.interrupted();

            return function.get();
        }
    }

    private static String captureScreenshot(TakesScreenshot ts, String url) {
        try {
            return ts.getScreenshotAs(OutputType.BASE64);
        } catch (Exception e) {
            LOGGER.warn("Failed to capture the screenshot at {}", url);
            return null;
        }
    }

    /**
     * Reset the webdriver implicit wait - use when you want the current state and don't want any
     * delays.
     */
    private static <T> T resetWait(
            WebDriver wd, Supplier<? extends T> function, Supplier<T> defaultValue) {
        Duration duration = wd.manage().timeouts().getImplicitWaitTimeout();
        wd.manage().timeouts().implicitlyWait(Duration.ofMillis(0));
        try {
            return function.get();
        } catch (Exception e) {
            return defaultValue.get();
        } finally {
            wd.manage().timeouts().implicitlyWait(duration);
        }
    }

    private void processStorage(JavascriptExecutor je, DiagnosticBrowserStorageItem.Type type) {
        try {
            @SuppressWarnings("unchecked")
            List<Map<String, String>> storage =
                    (List<Map<String, String>>) je.executeScript(type.getScript());
            if (storage == null || storage.isEmpty()) {
                return;
            }

            storage.stream()
                    .map(
                            e -> {
                                DiagnosticBrowserStorageItem item =
                                        new DiagnosticBrowserStorageItem();
                                item.setCreateTimestamp(Instant.now());
                                item.setStep(currentStep);
                                item.setType(type);
                                item.setKey(e.get("key"));
                                item.setValue(e.get("value"));
                                return item;
                            })
                    .forEach(currentStep.getBrowserStorageItems()::add);
        } catch (WebDriverException e) {
            LOGGER.debug("Failed to process the storage:", e);
        }
    }

    private DiagnosticWebElement createDiagnosticWebElement(
            WebDriver wd, List<WebElement> forms, WebElement element) {
        if (element == null) {
            return null;
        }

        try {
            DiagnosticWebElement diagElement = new DiagnosticWebElement();
            diagElement.setCreateTimestamp(Instant.now());
            if (wd instanceof JavascriptExecutor je) {
                WebElement form =
                        (WebElement) je.executeScript("return arguments[0].form", element);
                if (form != null) {
                    int idx = forms.indexOf(form);
                    diagElement.setFormIndex(idx != -1 ? idx : null);
                }

                if (elementSelectorScriptKey == null) {
                    elementSelectorScriptKey = je.pin(ELEMENT_SELECTOR_SCRIPT);
                }

                @SuppressWarnings("unchecked")
                Map<String, String> data =
                        (Map<String, String>) je.executeScript(elementSelectorScriptKey, element);
                diagElement.setSelectorType(
                        "xpath".equals(data.get("type")) ? SelectorType.XPATH : SelectorType.CSS);
                diagElement.setSelectorValue(data.get("value"));
            }

            diagElement.setTagName(element.getTagName());
            diagElement.setAttributeType(element.getAttribute("type"));
            diagElement.setAttributeId(element.getAttribute("id"));
            diagElement.setAttributeName(element.getAttribute("name"));
            diagElement.setAttributeValue(element.getAttribute("value"));
            diagElement.setText(element.getText());
            diagElement.setDisplayed(element.isDisplayed());
            diagElement.setEnabled(element.isEnabled());

            return diagElement;
        } catch (WebDriverException e) {
            LOGGER.debug("Failed to obtain field data:", e);
            return null;
        }
    }

    private void finishCurrentStep(String url, String description) {
        currentStep.setCreateTimestamp(Instant.now());
        currentStep.setUrl(url);
        currentStep.setDescription(description);
        createStep();
    }

    public void recordErrorStep(WebDriver webDriver) {
        if (!enabled) {
            return;
        }

        try {
            String description =
                    Constant.messages.getString("authhelper.auth.method.diags.steps.error");
            if (webDriver == null) {
                recordStepImpl(description);
            } else {
                recordStepImpl(webDriver, description, null);
            }
            List<DiagnosticStep> steps = diagnostic.getSteps();
            errorStep = steps.get(steps.size() - 1);
        } catch (Exception e) {
            LOGGER.warn("An error occurred while recording the error step:", e);
        }
    }

    public void reportFlowException(Exception cause) {
        if (!enabled) {
            return;
        }

        LOGGER.info("Exception during steps:", cause);
    }

    public void recordStep(String description) {
        if (!enabled) {
            return;
        }
        recordStepImpl(description);
        keepErrorAndLastStepOnly();
    }

    private void recordStepImpl(String description) {
        finishCurrentStep("", description);
    }

    public void recordStep(HttpMessage message, String description) {
        if (!enabled) {
            return;
        }
        recordStepImpl(message, description);
        keepErrorAndLastStepOnly();
    }

    private void recordStepImpl(HttpMessage message, String description) {
        if (!failureOnly) {
            addMessageToStep(message);
        }
        finishCurrentStep(message.getRequestHeader().getURI().toString(), description);
    }

    /**
     * Runs the given verification and records it as the current step, including the verification
     * request, if sent by the core (e.g. poll URL), even if only the failure is being retained. A
     * failed verification is the error step, retained with the last step with a screenshot.
     *
     * @param message the authentication message.
     * @param verification the verification, returns {@code true} if authenticated.
     * @return {@code true} if authenticated, {@code false} otherwise.
     */
    public boolean recordVerification(HttpMessage message, BooleanSupplier verification) {
        return recordVerification(
                verification, description -> recordStepImpl(message, description));
    }

    /**
     * Runs the given verification and records it as the current step, without adding a message, but
     * including the verification request, if sent by the core (e.g. poll URL), even if only the
     * failure is being retained.
     *
     * @param verification the verification, returns {@code true} if authenticated.
     * @return {@code true} if authenticated, {@code false} otherwise.
     */
    public boolean recordVerification(BooleanSupplier verification) {
        return recordVerification(verification, this::recordStepImpl);
    }

    private boolean recordVerification(
            BooleanSupplier verification, Consumer<String> stepRecorder) {
        if (!enabled) {
            return verification.getAsBoolean();
        }

        // When not only retaining failures the listener recording all messages already has them.
        List<HttpMessage> pollMessages = new CopyOnWriteArrayList<>();
        HttpSenderListener pollListener = null;
        if (failureOnly) {
            Thread verificationThread = Thread.currentThread();
            pollListener =
                    new HttpSenderListener() {

                        @Override
                        public void onHttpRequestSend(
                                HttpMessage msg, int initiator, HttpSender sender) {
                            // Nothing to do.
                        }

                        @Override
                        public void onHttpResponseReceive(
                                HttpMessage msg, int initiator, HttpSender sender) {
                            // The listener is global, ignore other threads' (and users') requests.
                            if (initiator == HttpSender.AUTHENTICATION_POLL_INITIATOR
                                    && Thread.currentThread() == verificationThread) {
                                pollMessages.add(msg);
                            }
                        }

                        @Override
                        public int getListenerOrder() {
                            return Integer.MAX_VALUE;
                        }
                    };
            HttpSender.addListener(pollListener);
        }

        boolean authenticated;
        try {
            authenticated = verification.getAsBoolean();
        } finally {
            if (pollListener != null) {
                HttpSender.removeListener(pollListener);
            }
        }

        pollMessages.forEach(
                msg -> addMessageToStep(msg, HttpSender.AUTHENTICATION_POLL_INITIATOR));
        stepRecorder.accept(
                Constant.messages.getString(
                        authenticated
                                ? "authhelper.auth.method.diags.steps.authenticated"
                                : "authhelper.auth.method.diags.steps.unauthenticated"));
        if (authenticated) {
            keepErrorAndLastStepOnly();
        } else {
            // The verification step is the error step, kept with the last step with a screenshot
            // (see keepErrorAndLastStepOnly) and the step before it, which show how it got there.
            List<DiagnosticStep> steps = diagnostic.getSteps();
            errorStep = steps.get(steps.size() - 1);
        }
        return authenticated;
    }

    @Override
    public void close() {
        HttpSender.removeListener(messageAccessedListener);

        if (!enabled) {
            return;
        }

        if (listener != null) {
            HttpSender.removeListener(listener);
        }

        diagnosticDataProviders.forEach(
                provider -> {
                    try {
                        provider.addDiagnostics(diagnostic);
                    } catch (Exception e) {
                        LOGGER.error("An error occurred calling a data provider:", e);
                    }
                });

        Retention currentRetention = retention;
        if (currentRetention != null && currentRetention.isActive(diagnostic.getContext())) {
            currentRetention.defer(diagnostic);
            return;
        }

        persist(diagnostic, interrupted);
    }

    /**
     * Persists the given diagnostic, populating its identity on success.
     *
     * @param diagnostic the diagnostic to persist.
     * @param interrupted whether the current thread was already found interrupted.
     */
    static void persist(Diagnostic diagnostic, boolean interrupted) {
        interrupted |= Thread.interrupted();

        PersistenceManager pm = TableJdo.getPmf().getPersistenceManager();
        Transaction tx = pm.currentTransaction();
        try {
            tx.begin();
            pm.makePersistent(diagnostic);
            tx.commit();
        } catch (Exception e) {
            LOGGER.warn("Failed to persist diagnostics:", e);
        } finally {
            if (tx.isActive()) {
                tx.rollback();
            }
            pm.close();

            // JDO/DataNucleus does not restore the interruption.
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * Deletes the diagnostic with the given id, if it still exists.
     *
     * @param id the id of the diagnostic to delete.
     */
    public static void delete(int id) {
        PersistenceManager pm = TableJdo.getPmf().getPersistenceManager();
        Transaction tx = pm.currentTransaction();
        try {
            tx.begin();
            pm.deletePersistent(pm.getObjectById(Diagnostic.class, id));
            tx.commit();
        } catch (Exception e) {
            LOGGER.warn("Failed to delete diagnostic {}:", id, e);
        } finally {
            if (tx.isActive()) {
                tx.rollback();
            }
            pm.close();
        }
    }

    private class ZestClientScreenshotDiag extends ZestClientScreenshot {

        private String description;

        private ZestClientElement element;

        public void setClientElement(ZestClientElement element) {
            this.element = element;
        }

        public void setDescription(String description) {
            this.description = description;
        }

        @Override
        public String invoke(ZestRuntime runtime) throws ZestClientFailException {
            recordStep(
                    runtime.getWebDriver(this.getWindowHandle()),
                    description,
                    getWebElement(runtime, element));
            return null;
        }

        private WebElement getWebElement(ZestRuntime runtime, ZestClientElement element) {
            if (element == null) {
                return null;
            }

            WebDriver wd = runtime.getWebDriver(this.getWindowHandle());
            if (wd == null) {
                return null;
            }

            return resetWait(
                    wd,
                    () -> {
                        int waitForMsec = element.getWaitForMsec();
                        try {
                            element.setWaitForMsec(0);
                            return element.getWebElement(runtime);
                        } catch (ZestClientFailException e) {
                            return null;
                        } finally {
                            element.setWaitForMsec(waitForMsec);
                        }
                    },
                    () -> null);
        }
    }

    public static void addMessageAccessedConsumer(MessageAccessedConsumer consumer) {
        Objects.requireNonNull(consumer);
        messageAccessedConsumers.add(consumer);
    }

    public static void removeMessageAccessedConsumer(MessageAccessedConsumer consumer) {
        Objects.requireNonNull(consumer);
        messageAccessedConsumers.remove(consumer);
    }

    public interface MessageAccessedConsumer {

        void messageAccessed(Context ctx, HttpMessage message);
    }

    public static void addDiagnosticDataProvider(DiagnosticDataProvider provider) {
        Objects.requireNonNull(provider);
        diagnosticDataProviders.add(provider);
    }

    public static void removeDiagnosticDataProvider(DiagnosticDataProvider provider) {
        Objects.requireNonNull(provider);
        diagnosticDataProviders.remove(provider);
    }

    private static FlushRunnable flushHook;

    public static void setFlushHook(FlushRunnable hook) {
        flushHook = hook;
    }

    public static void callFlushHook() {
        if (flushHook != null) {
            flushHook.flush();
        }
    }

    private static Function<String, Instant> sessionStatusHook;

    /**
     * Sets the hook which gives when the recording of a context with the {@code session_status}
     * type of the {@code diagnostics} job started.
     *
     * @param hook the hook, given the name of the context, returns when the recording started, or
     *     {@code null} if the context is not being recorded with that type; or {@code null} if no
     *     hook.
     */
    public static void setSessionStatusHook(Function<String, Instant> hook) {
        sessionStatusHook = hook;
    }

    /**
     * Gets when the recording of the given context with the {@code session_status} type of the
     * {@code diagnostics} job started, in which case the authentication status of the report is
     * given by the requests made since then.
     *
     * @param context the name of the context.
     * @return when the recording started, or {@code null} if the context is not being recorded with
     *     that type, including if there is no hook.
     */
    public static Instant getSessionStatusStart(String context) {
        Function<String, Instant> hook = sessionStatusHook;
        return hook != null ? hook.apply(context) : null;
    }

    /**
     * Tells whether the given context is being recorded with the {@code session_status} type of the
     * {@code diagnostics} job.
     *
     * @param context the name of the context.
     * @return {@code true} if it is, {@code false} otherwise, including if there is no hook.
     * @see #getSessionStatusStart(String)
     */
    public static boolean isSessionStatus(String context) {
        return getSessionStatusStart(context) != null;
    }

    public interface DiagnosticDataProvider {

        void addDiagnostics(Diagnostic diagnostic);
    }

    /**
     * Sets the retention that takes over the persistence of diagnostics for the contexts it is
     * active for.
     *
     * @param retention the retention, or {@code null} to always persist on {@link #close()}.
     */
    public static void setRetention(Retention retention) {
        AuthenticationDiagnostics.retention = retention;
    }

    /** Decides what happens to a diagnostic when it is closed, instead of persisting it. */
    public interface Retention {

        /** Tells whether this retention applies to the given context. */
        boolean isActive(String context);

        /** Tells whether the retention keeps all the data of the steps, or just the essentials. */
        boolean isDetailed(String context);

        /** Takes ownership of the diagnostic, which is not persisted by {@link #close()}. */
        void defer(Diagnostic diagnostic);
    }

    public interface FlushRunnable {

        void flush();
    }
}
