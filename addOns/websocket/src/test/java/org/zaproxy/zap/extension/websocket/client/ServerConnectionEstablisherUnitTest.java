/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2018 The ZAP Development Team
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
package org.zaproxy.zap.extension.websocket.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import fi.iki.elonen.NanoHTTPD;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.control.Control.Mode;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;
import org.zaproxy.zap.extension.websocket.utility.WebSocketUtils;
import org.zaproxy.zap.testutils.NanoServerHandler;
import org.zaproxy.zap.testutils.WebSocketTestUtils;
import org.zaproxy.zap.testutils.websocket.server.NanoWebSocketConnection;
import org.zaproxy.zap.testutils.websocket.server.NanoWebSocketTestServer;

class ServerConnectionEstablisherUnitTest extends WebSocketTestUtils {
    private static final String HOST_NAME = "localhost";

    @AfterEach
    void stopHttpServer() {
        stopServer();
    }

    @BeforeEach
    void openWebSocketServer() throws Exception {
        super.startWebSocketServer(HOST_NAME);
        super.setUpZap();
    }

    @AfterEach
    @Override
    public void stopWebSocketServer() {
        super.stopWebSocketServer();
    }

    @Override
    protected void setUpMessages() {
        mockMessages(new ExtensionWebSocket());
    }

    @Test
    void shouldReceiveUpgradeStatusCode() throws Exception {
        ServerConnectionEstablisher establisher = new ServerConnectionEstablisher();
        NanoWebSocketTestServer webSocketServer = super.getWebSocketTestServer();
        HttpMessage handshakeRequest =
                new HttpMessage(
                        HttpHandshakeBuilder.getHttpHandshakeRequestHeader(super.getServerUrl()));
        establisher.send(new HandshakeConfig(handshakeRequest, false, false));
        assertEquals(101, handshakeRequest.getResponseHeader().getStatusCode());
        assertEquals(
                webSocketServer
                        .getLastConnection()
                        .getHandshakeResponse()
                        .getHeader(HttpHandshakeBuilder.SEC_WEB_SOCKET_ACCEPT),
                WebSocketUtils.encodeWebSocketKey(
                        handshakeRequest
                                .getRequestHeader()
                                .getHeader(HttpHandshakeBuilder.SEC_WEB_SOCKET_KEY)));
    }

    @Test
    void shouldReturnWSProxy() throws Exception {
        ServerConnectionEstablisher establisher = new ServerConnectionEstablisher();
        HttpMessage handshakeRequest =
                new HttpMessage(
                        HttpHandshakeBuilder.getHttpHandshakeRequestHeader(super.getServerUrl()));
        WebSocketProxy webSocketProxy =
                establisher.send(new HandshakeConfig(handshakeRequest, false, false));
        NanoWebSocketConnection webSocketConnection =
                super.getWebSocketTestServer().getLastConnection();
        assertEquals(101, handshakeRequest.getResponseHeader().getStatusCode());
        assertNotNull(webSocketProxy);
        assertTrue(webSocketProxy.isConnected());
        assertEquals(
                webSocketConnection
                        .getHandshakeResponse()
                        .getHeader(HttpHandshakeBuilder.SEC_WEB_SOCKET_ACCEPT),
                WebSocketUtils.encodeWebSocketKey(
                        handshakeRequest
                                .getRequestHeader()
                                .getHeader(HttpHandshakeBuilder.SEC_WEB_SOCKET_KEY)));
    }

    @Test
    void shouldReportOutOfScopeRedirectionWithWebSocketMessage() throws Exception {
        // Given
        startServer();
        Model model = mock();
        OptionsParam options = mock();
        when(model.getOptionsParam()).thenReturn(options);
        when(options.getViewParam()).thenReturn(mock());
        Control.initSingletonForTesting(model, mock());
        Control.getSingleton().setMode(Mode.safe);
        nano.addHandler(
                new NanoServerHandler("/") {
                    @Override
                    protected NanoHTTPD.Response serve(NanoHTTPD.IHTTPSession session) {
                        NanoHTTPD.Response response =
                                NanoHTTPD.newFixedLengthResponse(
                                        NanoHTTPD.Response.Status.REDIRECT,
                                        NanoHTTPD.MIME_PLAINTEXT,
                                        "");
                        response.addHeader("Location", "http://example.org/out");
                        return response;
                    }
                });
        HttpMessage handshakeRequest =
                new HttpMessage(
                        new URI("http://localhost:" + nano.getListeningPort() + "/", false));

        // When / Then
        RequestOutOfScopeException exception =
                assertThrows(
                        RequestOutOfScopeException.class,
                        () ->
                                new ServerConnectionEstablisher()
                                        .send(new HandshakeConfig(handshakeRequest, true, false)));
        assertEquals(
                Constant.messages.getString(
                        "websocket.manual_send.exception.outofscope.redirection"),
                exception.getMessage());
    }
}
