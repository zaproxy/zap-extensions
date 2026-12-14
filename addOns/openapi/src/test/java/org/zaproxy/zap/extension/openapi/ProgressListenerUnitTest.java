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
package org.zaproxy.zap.extension.openapi;

import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.ui.ProgressPane;

/** Unit test for {@link ProgressListener}. */
class ProgressListenerUnitTest extends AbstractOpenApiTest {

    private ProgressPane progressPane;
    private ProgressListener listener;

    @BeforeEach
    void createListener() {
        progressPane = mock(ProgressPane.class);
        listener = new ProgressListener(progressPane);
    }

    @Test
    void shouldOnlyUpdateCurrentTaskWhenHandlingMessages() throws Exception {
        // Given
        HttpMessage message = message("HTTP/1.1 200 OK");
        HttpMessage redirection = message("HTTP/1.1 302 Found");
        // When
        listener.handleMessage(redirection, 0);
        listener.handleMessage(message, 0);
        // Then
        verify(progressPane, never()).setProcessedTasks(anyInt());
        verify(progressPane, times(2)).setCurrentTask(anyString());
    }

    @Test
    void shouldCountEachCompletedRequestOnce() throws Exception {
        // Given
        HttpMessage redirected = message("HTTP/1.1 302 Found");
        // When
        listener.handleMessage(redirected, 0);
        listener.requestCompleted(redirected, 0);
        listener.requestCompleted(message("HTTP/1.1 500 Internal Server Error"), 0);
        // Then
        InOrder inOrder = inOrder(progressPane);
        inOrder.verify(progressPane).setProcessedTasks(1);
        inOrder.verify(progressPane).setProcessedTasks(2);
        verify(progressPane, never()).setProcessedTasks(3);
    }

    private static HttpMessage message(String statusLine) throws Exception {
        HttpMessage message = new HttpMessage(new URI("http://example.com/path", true));
        message.setResponseHeader(statusLine + "\r\nContent-Length: 0\r\n\r\n");
        return message;
    }
}
