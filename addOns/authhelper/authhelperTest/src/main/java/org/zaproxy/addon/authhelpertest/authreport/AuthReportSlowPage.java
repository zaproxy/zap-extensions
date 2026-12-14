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
package org.zaproxy.addon.authhelpertest.authreport;

import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.dev.DevUtils;
import org.zaproxy.addon.dev.TestProxyServer;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/**
 * A protected page which waits before responding as {@link AuthReportProtectedPage} does, so that
 * the request times out if the delay is longer than the connection timeout, e.g. to check the send
 * failures in the diagnostics. The delay is set with the {@code delay} query parameter, in
 * milliseconds.
 */
public class AuthReportSlowPage extends AuthReportProtectedPage {

    static final String DELAY_PARAM = "delay";
    static final long DEFAULT_DELAY_MS = 3000;
    static final long MAX_DELAY_MS = 10000;

    public AuthReportSlowPage(TestProxyServer server, String name) {
        super(server, name);
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        long delay =
                DevUtils.getLongParam(
                        msg.getRequestHeader().getURI().getEscapedQuery(),
                        DELAY_PARAM,
                        DEFAULT_DELAY_MS,
                        MAX_DELAY_MS);
        try {
            Thread.sleep(delay);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        super.handleMessage(ctx, msg);
    }
}
