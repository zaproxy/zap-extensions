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
package org.zaproxy.addon.authhelpertest;

import net.sf.json.JSONException;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.dev.TestAuthDirectory;
import org.zaproxy.addon.dev.TestPage;
import org.zaproxy.addon.dev.TestProxyServer;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/**
 * A login endpoint, named {@code login}, which takes the credentials as JSON ({@code user} and
 * {@code password}) and returns {@code {"result":"OK","accesstoken":"..."}} if they are valid in
 * the parent directory, otherwise {@code {"result":"FAIL"}}.
 */
public class JsonLoginPage extends TestPage {

    private static final Logger LOGGER = LogManager.getLogger(JsonLoginPage.class);

    public JsonLoginPage(TestProxyServer server) {
        super(server, "login");
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        String username = null;
        String password = null;
        if (msg.getRequestHeader().hasContentType("json")) {
            String postData = msg.getRequestBody().toString();
            try {
                JSONObject jsonObject = JSONObject.fromObject(postData);
                username = jsonObject.getString("user");
                password = jsonObject.getString("password");
            } catch (JSONException e) {
                LOGGER.debug("Unable to parse as JSON: {}", postData, e);
            }
        }
        JSONObject response = new JSONObject();
        if (getParent().isValid(username, password)) {
            response.put("result", "OK");
            response.put("accesstoken", getParent().getToken(username));
        } else {
            response.put("result", "FAIL");
        }
        getServer().setJsonResponse(response, msg);
    }

    @Override
    public TestAuthDirectory getParent() {
        return (TestAuthDirectory) super.getParent();
    }
}
