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
package org.zaproxy.addon.dev;

import java.util.concurrent.atomic.AtomicInteger;
import net.sf.json.JSONObject;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/**
 * A page of a {@link TestAuthDirectory} which is only accessible with a valid token in the {@code
 * Authorization} header, which the directory accepts, it returns a 200 response with {@code
 * {"result":"Success"}} if so, otherwise a 403 response with {@code {"result":"FAIL"}}.
 *
 * <p>It counts the authorised and unauthorised requests, which can be checked with a {@link
 * TokenAccessCountsPage}.
 */
public class TokenProtectedPage extends TestPage {

    private final AtomicInteger authorised = new AtomicInteger();
    private final AtomicInteger unauthorised = new AtomicInteger();

    public TokenProtectedPage(TestProxyServer server, String name) {
        super(server, name);
        onReset(
                () -> {
                    authorised.set(0);
                    unauthorised.set(0);
                });
    }

    public int getAuthorisedCount() {
        return authorised.get();
    }

    public int getUnauthorisedCount() {
        return unauthorised.get();
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        String user =
                getParent()
                        .getAcceptedUser(
                                msg.getRequestHeader().getHeader(HttpHeader.AUTHORIZATION), true);

        JSONObject response = new JSONObject();
        if (user != null) {
            authorised.incrementAndGet();
            response.put("result", "Success");
            getServer().setJsonResponse(TestProxyServer.STATUS_OK, response, msg);
        } else {
            unauthorised.incrementAndGet();
            response.put("result", "FAIL");
            getServer().setJsonResponse(TestProxyServer.STATUS_FORBIDDEN, response, msg);
        }
    }

    @Override
    public TestAuthDirectory getParent() {
        return (TestAuthDirectory) super.getParent();
    }
}
