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

import dev.langchain4j.model.chat.listener.ChatModelErrorContext;
import dev.langchain4j.model.chat.listener.ChatModelListener;
import dev.langchain4j.model.chat.listener.ChatModelRequestContext;
import dev.langchain4j.model.chat.listener.ChatModelResponseContext;
import dev.langchain4j.model.chat.request.ChatRequest;

/**
 * Captures the requests exactly as sent to the LLM, including the messages of the chat memory, so
 * that they can be recorded in the diagnostics.
 *
 * <p>The events are also passed to the given listener, for example to log them.
 */
public class LlmExchangeCapture implements ChatModelListener {

    private final String providerUrl;
    private final ChatModelListener delegate;
    private volatile ChatRequest lastRequest;

    /**
     * Constructs a {@code LlmExchangeCapture} with the given provider URL and listener.
     *
     * @param providerUrl the URL of the LLM provider, might be {@code null} if not known.
     * @param delegate the listener to also pass the events to, might be {@code null}.
     */
    public LlmExchangeCapture(String providerUrl, ChatModelListener delegate) {
        this.providerUrl = providerUrl;
        this.delegate = delegate;
    }

    /**
     * Gets the URL of the LLM provider.
     *
     * @return the URL, might be {@code null} if not known.
     */
    public String getProviderUrl() {
        return providerUrl;
    }

    /**
     * Gets and clears the last request sent.
     *
     * @return the request, or {@code null} if none was sent since the last call.
     */
    public ChatRequest takeLastRequest() {
        ChatRequest request = lastRequest;
        lastRequest = null;
        return request;
    }

    @Override
    public void onRequest(ChatModelRequestContext requestContext) {
        lastRequest = requestContext.chatRequest();
        if (delegate != null) {
            delegate.onRequest(requestContext);
        }
    }

    @Override
    public void onResponse(ChatModelResponseContext responseContext) {
        if (delegate != null) {
            delegate.onResponse(responseContext);
        }
    }

    @Override
    public void onError(ChatModelErrorContext errorContext) {
        if (delegate != null) {
            delegate.onError(errorContext);
        }
    }
}
