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

import net.sf.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/**
 * A page of a {@link TokenAuthDirectory} to set the number of authorised accesses after which all
 * of the tokens are rejected.
 *
 * <p>A {@code POST} with the form param {@code failAfter=<n>} sets it, restarting the count, and
 * {@code action=reset} sets it back to zero, never reject. It always returns the current values as
 * JSON, for example {@code {"failAfter":1,"accepted":0}}.
 */
public class TokenAuthConfigPage extends TestPage {

    public TokenAuthConfigPage(TestProxyServer server, String name) {
        super(server, name);
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        if (HttpRequestHeader.POST.equals(msg.getRequestHeader().getMethod())) {
            if ("reset".equals(DevUtils.getFormParam(msg, "action"))) {
                getParent().setFailAfter(0);
            } else {
                try {
                    getParent()
                            .setFailAfter(
                                    Integer.parseInt(DevUtils.getFormParam(msg, "failAfter")));
                } catch (NumberFormatException e) {
                    // Invalid or missing value, keep the current one.
                }
            }
        }
        JSONObject response = new JSONObject();
        response.put("failAfter", getParent().getFailAfter());
        response.put("accepted", getParent().getAcceptedCount());
        getServer().setJsonResponse(response, msg);
    }

    @Override
    public TokenAuthDirectory getParent() {
        return (TokenAuthDirectory) super.getParent();
    }
}
