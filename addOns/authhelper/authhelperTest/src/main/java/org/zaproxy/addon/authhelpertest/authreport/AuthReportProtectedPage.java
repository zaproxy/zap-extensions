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

import net.sf.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.authhelpertest.AuthTestUtils;
import org.zaproxy.addon.dev.TestAuthDirectory;
import org.zaproxy.addon.dev.TestPage;
import org.zaproxy.addon.dev.TestProxyServer;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/**
 * A page which returns 200 with the user, for a valid bearer token, and 401 otherwise. Used for
 * both the verification URL and the protected resource.
 */
public class AuthReportProtectedPage extends TestPage {

    static final String STATUS_UNAUTHORIZED = "401 Unauthorized";

    public AuthReportProtectedPage(TestProxyServer server, String name) {
        super(server, name);
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        String user = getParent().getUser(AuthTestUtils.getBearerToken(msg));
        JSONObject response = new JSONObject();
        if (user != null) {
            response.put("result", "OK");
            response.put("user", user);
            getServer().setJsonResponse(response, msg);
        } else {
            response.put("result", "FAIL");
            getServer().setJsonResponse(STATUS_UNAUTHORIZED, response, msg);
        }
    }

    @Override
    public TestAuthDirectory getParent() {
        return (TestAuthDirectory) super.getParent();
    }
}
