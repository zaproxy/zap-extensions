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

import java.util.List;
import net.sf.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

/**
 * A page which returns the number of authorised and unauthorised requests made to the given {@link
 * TokenProtectedPage}s, as JSON, for example {@code {"authorised":2,"unauthorised":0}}.
 *
 * <p>Allows to check, for example in an Automation Framework plan, that the requests to the pages
 * were (or not) authenticated, regardless of their method.
 */
public class TokenAccessCountsPage extends TestPage {

    private final List<TokenProtectedPage> pages;

    public TokenAccessCountsPage(TestProxyServer server, String name, TokenProtectedPage... pages) {
        super(server, name);
        this.pages = List.of(pages);
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        JSONObject response = new JSONObject();
        response.put(
                "authorised",
                pages.stream().mapToInt(TokenProtectedPage::getAuthorisedCount).sum());
        response.put(
                "unauthorised",
                pages.stream().mapToInt(TokenProtectedPage::getUnauthorisedCount).sum());
        getServer().setJsonResponse(response, msg);
    }
}
