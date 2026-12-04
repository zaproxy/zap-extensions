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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

import dev.langchain4j.data.message.AiMessage;
import dev.langchain4j.data.message.ChatMessage;
import dev.langchain4j.data.message.SystemMessage;
import dev.langchain4j.data.message.UserMessage;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.addon.llm.LlmProvider;

/** Unit test for {@link LlmExchangeMessage}. */
class LlmExchangeMessageUnitTest {

    private static final String URL = "https://api.example.com/v1/chat/completions";

    private static LlmExchangeData data(String parseError, String callError) {
        return data(URL, parseError, callError);
    }

    private static LlmExchangeData data(String url, String parseError, String callError) {
        return new LlmExchangeData(
                3,
                url,
                "model-x",
                List.of(SystemMessage.from("system prompt"), UserMessage.from("user prompt")),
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
    void shouldCreateMessageWithPlaceholderUrlIfProviderUrlUnknown() throws Exception {
        // Given
        LlmExchangeData data = data(null, null, null);
        // When
        HttpMessage msg = LlmExchangeMessage.create(data);
        // Then
        assertThat(
                msg.getRequestHeader().getURI().toString(),
                is(equalTo(LlmExchangeMessage.UNKNOWN_PROVIDER_URL)));
        assertThat(msg.getResponseBody().toString(), is(equalTo("raw reply")));
    }

    @Test
    void shouldCreateMessage() throws Exception {
        // Given
        LlmExchangeData data = data(null, null);
        // When
        HttpMessage msg = LlmExchangeMessage.create(data);
        // Then
        assertThat(msg.getRequestHeader().getMethod(), is(equalTo("POST")));
        assertThat(msg.getRequestHeader().getURI().toString(), is(equalTo(URL)));
        assertThat(
                msg.getRequestHeader().getHeader(HttpHeader.CONTENT_TYPE),
                is(equalTo("text/plain; charset=UTF-8")));
        assertThat(
                msg.getRequestHeader().getHeader("X-ZAP-Synthetic"), is(equalTo("llm-exchange")));
        assertThat(msg.getRequestHeader().getHeader("X-ZAP-LLM-Turn"), is(equalTo("3")));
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
    }

    @Test
    void shouldCreateMessageWithParseErrorOnSingleLine() throws Exception {
        // Given
        LlmExchangeData data = data("line 1\r\nline 2", null);
        // When
        HttpMessage msg = LlmExchangeMessage.create(data);
        // Then
        assertThat(
                msg.getResponseHeader().getHeader("X-ZAP-LLM-Parse-Error"),
                is(equalTo("line 1 line 2")));
        assertThat(
                new HttpResponseHeader(msg.getResponseHeader().toString()).getStatusCode(),
                is(equalTo(200)));
    }

    @Test
    void shouldCreateFailureResponseWhenCallFailed() throws Exception {
        // Given
        LlmExchangeData data = data(null, "LLM down");
        // When
        HttpMessage msg = LlmExchangeMessage.create(data);
        // Then
        assertThat(msg.getResponseHeader().getStatusCode(), is(equalTo(999)));
        assertThat(msg.getResponseBody().toString(), containsString("LLM down"));
        assertThat(msg.getRequestBody().toString(), containsString("user prompt"));
    }

    @Test
    void shouldRenderAllMessagesInOrder() {
        // Given
        List<ChatMessage> messages =
                List.of(
                        SystemMessage.from("system"),
                        UserMessage.from("first"),
                        AiMessage.from("reply"),
                        UserMessage.from("second"));
        // When
        String body = LlmExchangeMessage.toRequestBody(messages);
        // Then
        assertThat(
                body,
                is(
                        equalTo(
                                "=== SYSTEM ===\nsystem\n=== USER ===\nfirst\n=== AI ===\nreply\n"
                                        + "=== USER ===\nsecond")));
    }

    @ParameterizedTest
    @CsvSource({
        "OPENAI_COMPATIBLE, https://api.openai.com/v1, https://api.openai.com/v1/chat/completions",
        "OPENAI_COMPATIBLE, https://api.openai.com/v1/, https://api.openai.com/v1/chat/completions",
        "OLLAMA, http://localhost:11434/, http://localhost:11434/api/chat",
        "AZURE_OPENAI, https://x.openai.azure.com,"
                + " https://x.openai.azure.com/openai/deployments/gpt/chat/completions",
        "CLAUDE, , https://llm.invalid/claude/gpt",
        "CLAUDE, https://example.com, https://llm.invalid/claude/gpt",
        "GOOGLE_GEMINI, , https://llm.invalid/google-gemini/gpt",
    })
    void shouldGetProviderUrl(LlmProvider provider, String endpoint, String url) {
        assertThat(LlmExchangeMessage.getProviderUrl(provider, endpoint, "gpt"), is(equalTo(url)));
    }

    @ParameterizedTest
    @CsvSource({"OPENAI_COMPATIBLE,", "OLLAMA,", "NONE, https://example.com"})
    void shouldNotGetProviderUrlIfNotKnown(LlmProvider provider, String endpoint) {
        assertThat(LlmExchangeMessage.getProviderUrl(provider, endpoint, "gpt"), is(nullValue()));
    }
}
