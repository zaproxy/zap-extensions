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

import dev.langchain4j.data.message.ChatMessage;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * The data of an exchange with an LLM, recorded in the diagnostics as a synthetic HTTP message.
 *
 * @param turn the turn of the authentication flow, starting at 1.
 * @param url the URL of the LLM provider, might be {@code null} if not known.
 * @param model the name of the model that replied, might be {@code null}.
 * @param messages the messages sent, including the ones of the chat memory.
 * @param reply the raw reply of the LLM, {@code null} if the call failed.
 * @param state the state parsed from the reply, {@code null} if not parsed.
 * @param parseError why the reply could not be parsed, {@code null} if it was parsed.
 * @param callError the description of the error that made the call fail, {@code null} if it
 *     succeeded.
 * @param inputTokens the number of input tokens, might be {@code null}.
 * @param outputTokens the number of output tokens, might be {@code null}.
 * @param start when the call was started.
 * @param duration how long the call took.
 */
public record LlmExchangeData(
        int turn,
        String url,
        String model,
        List<ChatMessage> messages,
        String reply,
        String state,
        String parseError,
        String callError,
        Integer inputTokens,
        Integer outputTokens,
        Instant start,
        Duration duration) {}
