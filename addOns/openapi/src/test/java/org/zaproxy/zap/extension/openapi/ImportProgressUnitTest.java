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

import static fi.iki.elonen.NanoHTTPD.newFixedLengthResponse;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import fi.iki.elonen.NanoHTTPD.IHTTPSession;
import fi.iki.elonen.NanoHTTPD.Response;
import fi.iki.elonen.NanoHTTPD.Response.Status;
import java.net.ServerSocket;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.commonlib.ui.ProgressPane;
import org.zaproxy.zap.extension.openapi.network.RequestMethod;
import org.zaproxy.zap.extension.openapi.network.RequestModel;
import org.zaproxy.zap.extension.openapi.network.Requestor;
import org.zaproxy.zap.testutils.NanoServerHandler;

/**
 * Tests the progress shown while importing, that is, a {@link Requestor} with a {@link
 * ProgressListener}.
 */
class ImportProgressUnitTest extends AbstractServerTest {

    @Test
    void shouldCountRequestsWhoseRedirectionsNeverEnd() {
        // Given
        String baseUrl = "http://localhost:" + nano.getListeningPort();
        this.nano.addHandler(
                new NanoServerHandler("/") {
                    @Override
                    protected Response serve(IHTTPSession session) {
                        if ("/loop".equals(session.getUri())) {
                            Response response =
                                    newFixedLengthResponse(Status.REDIRECT, "text/plain", "");
                            response.addHeader("Location", "/loop");
                            return response;
                        }
                        return newFixedLengthResponse("");
                    }
                });
        ProgressPane progressPane = mock(ProgressPane.class);
        Requestor requestor = new Requestor(HttpSender.MANUAL_REQUEST_INITIATOR);
        requestor.addListener(new ProgressListener(progressPane));
        // When
        List<String> errors =
                requestor.run(
                        Arrays.asList(
                                requestModel(baseUrl + "/ok"), requestModel(baseUrl + "/loop")));
        // Then
        assertThat(errors, is(empty()));
        verify(progressPane).setProcessedTasks(2);
    }

    @Test
    void shouldNotCountRequestsThatFail() throws Exception {
        // Given
        int unusedPort;
        try (ServerSocket socket = new ServerSocket(0)) {
            unusedPort = socket.getLocalPort();
        }
        ProgressPane progressPane = mock(ProgressPane.class);
        Requestor requestor = new Requestor(HttpSender.MANUAL_REQUEST_INITIATOR);
        requestor.addListener(new ProgressListener(progressPane));
        // When
        List<String> errors =
                requestor.run(Arrays.asList(requestModel("http://localhost:" + unusedPort + "/")));
        // Then
        assertThat(errors.size(), is(1));
        verify(progressPane, never()).setProcessedTasks(1);
    }

    private static RequestModel requestModel(String url) {
        RequestModel request = new RequestModel();
        request.setMethod(RequestMethod.GET);
        request.setUrl(url);
        request.setHeaders(Collections.emptyList());
        request.setBody("");
        return request;
    }
}
