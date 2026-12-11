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
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/**
 * A verification page of a {@link TestAuthDirectory}, which returns JSON with the user of the token
 * in the {@code Authorization} header, if the directory accepts it, always with a 200 response.
 */
public class TokenVerificationPage extends TestPage {

    private static final Logger LOGGER = LogManager.getLogger(TokenVerificationPage.class);

    public TokenVerificationPage(TestProxyServer server, String name) {
        super(server, name);
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        String token = msg.getRequestHeader().getHeader(HttpHeader.AUTHORIZATION);
        String user = getParent().getAcceptedUser(token, false);
        LOGGER.debug("Token: {} user: {}", token, user);

        JSONObject response = new JSONObject();
        if (user != null) {
            response.put("result", "OK");
            response.put("user", user);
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
