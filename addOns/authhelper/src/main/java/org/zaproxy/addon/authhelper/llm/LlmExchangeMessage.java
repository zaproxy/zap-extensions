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

import dev.langchain4j.data.message.AiMessage;
import dev.langchain4j.data.message.ChatMessage;
import dev.langchain4j.data.message.SystemMessage;
import dev.langchain4j.data.message.ToolExecutionResultMessage;
import dev.langchain4j.data.message.UserMessage;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.addon.authhelper.AuthenticationDiagnostics;
import org.zaproxy.addon.llm.LlmProvider;

/**
 * Creates the synthetic HTTP messages that record the exchanges with an LLM in the diagnostics.
 *
 * <p>The messages are sent to the URL of the LLM provider, but their bodies are a plain text
 * rendering of the messages sent and the raw reply, not the provider's own format.
 */
public final class LlmExchangeMessage {

    static final String HEADER_SYNTHETIC = "X-ZAP-Synthetic";
    static final String HEADER_SYNTHETIC_LLM_VALUE = "llm-exchange";
    static final String HEADER_LLM_TURN = "X-ZAP-LLM-Turn";
    static final String HEADER_LLM_MODEL = "X-ZAP-LLM-Model";
    static final String HEADER_LLM_INPUT_TOKENS = "X-ZAP-LLM-Input-Tokens";
    static final String HEADER_LLM_OUTPUT_TOKENS = "X-ZAP-LLM-Output-Tokens";
    static final String HEADER_LLM_STATE = "X-ZAP-LLM-State";
    static final String HEADER_LLM_PARSE_ERROR = "X-ZAP-LLM-Parse-Error";

    /**
     * The URL of the messages whose LLM provider URL is not known, a reserved domain that never
     * resolves.
     */
    static final String UNKNOWN_PROVIDER_URL = "https://llm.invalid/";

    private LlmExchangeMessage() {}

    /**
     * Creates a synthetic message representing the given exchange with an LLM: the messages sent in
     * the request body and the raw reply (or the call failure) in the response body.
     *
     * @param data the data of the exchange.
     * @return the message.
     * @throws HttpMalformedHeaderException if the headers could not be created.
     * @throws URIException if the URL of the exchange is not valid.
     * @see #UNKNOWN_PROVIDER_URL
     */
    public static HttpMessage create(LlmExchangeData data)
            throws HttpMalformedHeaderException, URIException {
        HttpRequestHeader requestHeader =
                new HttpRequestHeader(
                        HttpRequestHeader.POST,
                        new URI(data.url() != null ? data.url() : UNKNOWN_PROVIDER_URL, false),
                        HttpHeader.HTTP11);
        requestHeader.setHeader(
                HttpHeader.CONTENT_TYPE, AuthenticationDiagnostics.TEXT_PLAIN_CONTENT_TYPE);
        requestHeader.setHeader(HEADER_SYNTHETIC, HEADER_SYNTHETIC_LLM_VALUE);
        requestHeader.setHeader(HEADER_LLM_TURN, Integer.toString(data.turn()));
        setHeaderIfPresent(requestHeader, HEADER_LLM_MODEL, data.model());

        String requestBody = toRequestBody(data.messages());
        requestHeader.setContentLength(requestBody.getBytes(StandardCharsets.UTF_8).length);

        HttpMessage msg = new HttpMessage(requestHeader);
        msg.setRequestBody(requestBody);
        msg.setTimeSentMillis(data.start().toEpochMilli());
        msg.setTimeElapsedMillis((int) data.duration().toMillis());

        if (data.callError() != null) {
            AuthenticationDiagnostics.setFailureResponse(msg, data.callError());
            return msg;
        }

        HttpResponseHeader responseHeader = new HttpResponseHeader(HttpHeader.HTTP11 + " 200 OK");
        responseHeader.setHeader(
                HttpHeader.CONTENT_TYPE, AuthenticationDiagnostics.TEXT_PLAIN_CONTENT_TYPE);
        setHeaderIfPresent(responseHeader, HEADER_LLM_INPUT_TOKENS, data.inputTokens());
        setHeaderIfPresent(responseHeader, HEADER_LLM_OUTPUT_TOKENS, data.outputTokens());
        setHeaderIfPresent(responseHeader, HEADER_LLM_STATE, data.state());
        setHeaderIfPresent(responseHeader, HEADER_LLM_PARSE_ERROR, data.parseError());
        msg.setResponseHeader(responseHeader);
        AuthenticationDiagnostics.setResponseBody(msg, Objects.toString(data.reply(), ""));
        return msg;
    }

    /**
     * Renders the given messages as plain text, each under a heading with its type, for example
     * {@code === SYSTEM ===}.
     */
    static String toRequestBody(List<ChatMessage> messages) {
        return messages.stream()
                .map(message -> "=== " + message.type() + " ===\n" + getText(message))
                .collect(Collectors.joining("\n"));
    }

    private static String getText(ChatMessage message) {
        String text;
        if (message instanceof SystemMessage system) {
            text = system.text();
        } else if (message instanceof UserMessage user) {
            text = user.hasSingleText() ? user.singleText() : user.contents().toString();
        } else if (message instanceof AiMessage ai) {
            text = ai.text();
        } else if (message instanceof ToolExecutionResultMessage tool) {
            text = tool.text();
        } else {
            text = message.toString();
        }
        return Objects.toString(text, "");
    }

    /**
     * Gets the URL that the given LLM provider is called on.
     *
     * <p>The providers with no configurable endpoint (Claude and Google Gemini) are called on the
     * default URL of their client library, which is not known here, so they get a synthetic URL on
     * the reserved domain, {@code https://llm.invalid/<provider>/<model>}.
     *
     * @param provider the provider.
     * @param endpoint the endpoint configured for the provider, might be {@code null}.
     * @param model the name of the model.
     * @return the URL, or {@code null} if not known, for example no endpoint configured.
     */
    public static String getProviderUrl(LlmProvider provider, String endpoint, String model) {
        if (provider == null) {
            return null;
        }
        return switch (provider) {
            case OPENAI_COMPATIBLE -> appendPath(endpoint, "chat/completions");
            case OLLAMA -> appendPath(endpoint, "api/chat");
            case AZURE_OPENAI ->
                    appendPath(endpoint, "openai/deployments/" + model + "/chat/completions");
            case CLAUDE, GOOGLE_GEMINI ->
                    appendPath(
                            UNKNOWN_PROVIDER_URL,
                            provider.name().toLowerCase(Locale.ROOT).replace('_', '-')
                                    + "/"
                                    + Objects.toString(model, "").strip());
            default -> null;
        };
    }

    private static String appendPath(String endpoint, String path) {
        if (endpoint == null || endpoint.isBlank()) {
            return null;
        }
        String base = endpoint.strip();
        return (base.endsWith("/") ? base : base + "/") + path;
    }

    private static void setHeaderIfPresent(HttpHeader header, String name, Object value) {
        if (value != null) {
            // Header values must be on a single line.
            header.setHeader(name, value.toString().replaceAll("[\\r\\n]+", " "));
        }
    }
}
