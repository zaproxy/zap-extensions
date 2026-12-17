/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2023 The ZAP Development Team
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

import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;

public class TestDirectory extends TestNode {

    private static final Logger LOGGER = LogManager.getLogger(TestDirectory.class);

    public static final String INDEX_PAGE = "index.html";

    private Map<String, TestDirectory> subDirs = new ConcurrentHashMap<>();
    private Map<String, TestPage> pages = new ConcurrentHashMap<>();

    public TestDirectory(TestProxyServer server, String name) {
        super(server, name);
    }

    public String getHierarchicName() {
        TestDirectory parent = getParent();
        if (parent == null) {
            return getName();
        }
        return parent.getHierarchicName() + "/" + getName();
    }

    public String getPageName(HttpMessage msg) {
        String name = msg.getRequestHeader().getURI().getEscapedName();
        if (StringUtils.isEmpty(name)) {
            name = INDEX_PAGE;
        }
        int qIndex = name.indexOf('?');
        if (qIndex > 0) {
            name = name.substring(0, qIndex - 1);
        }
        return name;
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
        LOGGER.debug(
                "handleMessage {} {}",
                msg.getRequestHeader().getMethod(),
                msg.getRequestHeader().getURI());

        String name = getPageName(msg);
        boolean isIndex = INDEX_PAGE.equals(name);

        try {
            TestPage page = getPage(name);
            if (page != null) {
                page.handleMessage(ctx, msg);
                return;
            }

            String body = getServer().getTextFile(this, name);
            if (body == null && isIndex) {
                body = getServer().getTextFile(name);
            }

            if (body == null) {
                if (name.equals(this.getName())) {
                    // Redirect with a trailing slash
                    DevUtils.setRedirect(msg, name + "/");
                    return;
                }
                LOGGER.debug("Failed to find tutorial file {}", name);
                body = getServer().getTextFile("404.html");
                msg.setResponseBody(body);
                msg.setResponseHeader(
                        TestProxyServer.getDefaultResponseHeader(
                                TestProxyServer.STATUS_NOT_FOUND,
                                "text/html",
                                msg.getResponseBody().length()));
            } else {
                if (isIndex) {
                    StringBuilder sb = new StringBuilder();
                    sb.append("<ul>\n");
                    if (!getName().isEmpty()) {
                        sb.append("<li><a href=\"..\">..</a>\n");
                    }
                    (new TreeSet<>(getSubDirectoryNames()))
                            .forEach(
                                    d -> {
                                        sb.append("<li><a href=\"");
                                        sb.append(d);
                                        sb.append("/\">");
                                        sb.append(d);
                                        sb.append("</a>\n");
                                    });

                    sb.append("</ul>\n");
                    body = body.replace("<!-- SUBDIRS -->", sb.toString());
                    body =
                            body.replace(
                                    "<!-- CLIENT_CERT_PATH -->",
                                    Path.of(
                                                    Constant.getZapHome(),
                                                    ExtensionDev.DIRECTORY_NAME,
                                                    "auth",
                                                    "cert-auth",
                                                    "test-client.p12")
                                            .toString());
                    body =
                            body.replace(
                                    "<!-- CA_CERT_PATH -->",
                                    Path.of(
                                                    Constant.getZapHome(),
                                                    ExtensionDev.DIRECTORY_NAME,
                                                    "auth",
                                                    "cert-auth",
                                                    "ca.crt")
                                            .toString());
                }

                boolean allowCache = false;
                msg.setResponseBody(body);
                String contentType = "text/plain"; // Fallback
                if (name.endsWith(".html")) {
                    contentType = "text/html";
                } else if (name.endsWith(".css")) {
                    contentType = "text/css";
                    allowCache = true;
                } else if (name.endsWith(".js")) {
                    contentType = "text/javascript";
                    allowCache = true;
                } else if (name.endsWith(".json")) {
                    contentType = "application/json";
                } else if (name.endsWith(".yaml")) {
                    contentType = "application/yaml";
                } else if (name.endsWith(".wsdl") || name.endsWith(".xml")) {
                    contentType = "text/xml";
                } else if (name.endsWith(".graphql")) {
                    contentType = "application/graphql";
                } else {
                    LOGGER.error("Unexpected tutorial file extension: {}", name);
                }
                msg.setResponseHeader(
                        TestProxyServer.getDefaultResponseHeader(
                                contentType, msg.getResponseBody().length(), allowCache));
            }
        } catch (HttpMalformedHeaderException e) {
            LOGGER.error(e.getMessage(), e);
        }
    }

    /**
     * Resets the state of the directory, as well as that of its sub directories and pages.
     *
     * @see TestNode#reset()
     */
    @Override
    public void reset() {
        super.reset();
        subDirs.values().forEach(TestDirectory::reset);
        pages.values().forEach(TestPage::reset);
    }

    public void addDirectory(TestDirectory td) {
        this.subDirs.put(td.getName(), td);
        td.setParent(this);
    }

    /**
     * Removes a sub directory.
     *
     * @param name the name of the sub directory.
     * @return the directory removed, or {@code null} if there was no such sub directory.
     */
    public TestDirectory removeDirectory(String name) {
        TestDirectory td = name == null ? null : this.subDirs.remove(name);
        if (td != null) {
            td.setParent(null);
        }
        return td;
    }

    public TestDirectory getSubDir(String name) {
        return name == null ? null : this.subDirs.get(name);
    }

    public Set<String> getSubDirectoryNames() {
        return this.subDirs.keySet();
    }

    public void addPage(TestPage page) {
        this.pages.put(page.getName(), page);
        page.setParent(this);
    }

    public TestPage getPage(String name) {
        return name == null ? null : this.pages.get(name);
    }
}
