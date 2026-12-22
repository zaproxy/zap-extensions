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
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.addon.authhelpertest.JsonLoginPage;
import org.zaproxy.addon.dev.TestAuthDirectory;
import org.zaproxy.addon.dev.TestProxyServer;

/**
 * A login page which uses one JSON request to the login endpoint, with a verification URL ({@code
 * user}) and a protected resource ({@code data}) which return 200 for a valid bearer token and 401
 * otherwise. A static token is also accepted, for header based authentication. Used to check the
 * authentication report for each authentication method, in passing and failing cases.
 *
 * <p>The login endpoint is also served on a third party domain ({@link #LOGIN_DOMAIN}), to check
 * the report when the login is not on the domain of the context.
 */
public class AuthReportDir extends TestAuthDirectory {

    /** A long lived token, accepted as the test user, for header based authentication. */
    public static final String STATIC_TOKEN = "zap-auth-report-static-token";

    static final String STATIC_TOKEN_USER = "test@test.com";

    /** The third party domain which also serves the login endpoint. */
    public static final String LOGIN_DOMAIN = "https://login.auth-report.zap";

    private final JsonLoginPage loginPage;

    public AuthReportDir(TestProxyServer server, String name) {
        super(server, name);
        loginPage = new JsonLoginPage(server);
        addPage(loginPage);
        addPage(new AuthReportProtectedPage(server, "user"));
        addPage(new AuthReportProtectedPage(server, "data"));
        addPage(new AuthReportSlowPage(server, "slow"));
        server.addDomainHandler(LOGIN_DOMAIN, this::handleLoginDomainRequest);
    }

    void handleLoginDomainRequest(HttpMessage msg) {
        if (HttpRequestHeader.POST.equals(msg.getRequestHeader().getMethod())
                && loginPage.getName().equals(getPageName(msg))) {
            // The login page does not use the handler context.
            loginPage.handleMessage(null, msg);
        }
    }

    @Override
    public String getUser(String token) {
        return STATIC_TOKEN.equals(token) ? STATIC_TOKEN_USER : super.getUser(token);
    }
}
