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
package org.zaproxy.addon.dev;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import net.sf.json.JSON;
import org.apache.commons.httpclient.URI;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.dev.api.openapi.simpleAuth.OpenApiSimpleAuthDir;
import org.zaproxy.addon.dev.api.openapi.simpleUnauth.OpenApiSimpleUnauthDir;
import org.zaproxy.addon.dev.auth.basicHttp.BasicHttpDir;
import org.zaproxy.addon.dev.auth.jsonMultipleCookies.JsonMultipleCookiesDir;
import org.zaproxy.addon.dev.auth.nonStdJsonBearer.NonStdJsonBearerDir;
import org.zaproxy.addon.dev.auth.oauth2.OAuth2RootDir;
import org.zaproxy.addon.dev.auth.passswordAddedNoSubmit.PasswordAddedNoSubmitDir;
import org.zaproxy.addon.dev.auth.passwordAddedJson.PasswordAddedJsonDir;
import org.zaproxy.addon.dev.auth.passwordHiddenJson.PasswordHiddenJsonDir;
import org.zaproxy.addon.dev.auth.passwordNewPage.PasswordNewPageDir;
import org.zaproxy.addon.dev.auth.simpleJson.SimpleJsonDir;
import org.zaproxy.addon.dev.auth.simpleJsonBearer.SimpleJsonBearerDir;
import org.zaproxy.addon.dev.auth.simpleJsonBearerCookie.SimpleJsonBearerCookieDir;
import org.zaproxy.addon.dev.auth.simpleJsonBearerDiffCookies.SimpleJsonBearerDiffCookiesDir;
import org.zaproxy.addon.dev.auth.simpleJsonBearerJsCookie.SimpleJsonBearerJsCookieDir;
import org.zaproxy.addon.dev.auth.simpleJsonCookie.SimpleJsonCookieDir;
import org.zaproxy.addon.dev.auth.sso1.SSO1RootDir;
import org.zaproxy.addon.dev.auth.sso2.SSO2RootDir;
import org.zaproxy.addon.dev.auth.ssoMs.SSOMSRootDir;
import org.zaproxy.addon.dev.auth.ssoMsPopup.SSOMSPopupRootDir;
import org.zaproxy.addon.dev.auth.uuidLogin.UuidLoginRootDir;
import org.zaproxy.addon.dev.csrf.basic.BasicCsrfDir;
import org.zaproxy.addon.dev.full.basicVulnAuth.BasicVulnAuthDir;
import org.zaproxy.addon.dev.rnd.SimpleDir;
import org.zaproxy.addon.dev.seq.performance.PerformanceDir;
import org.zaproxy.addon.network.ExtensionNetwork;
import org.zaproxy.addon.network.server.HttpMessageHandler;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;
import org.zaproxy.addon.network.server.Server;
import org.zaproxy.zap.model.SessionStructure;
import org.zaproxy.zap.network.HttpSenderListener;

public class TestProxyServer {

    public static final String STATUS_OK = "200 OK";
    public static final String STATUS_FORBIDDEN = "403 Forbidden";
    public static final String STATUS_NOT_FOUND = "404 Not Found";
    public static final String STATUS_INTERNAL_SERVER_ERROR = "500 Internal Server Error";
    public static final String STATUS_REDIRECT = "302 Found";

    public static final String CONTENT_TYPE_HTML_UTF8 = "text/html; charset=UTF-8";

    private static final Logger LOGGER = LogManager.getLogger(TestProxyServer.class);

    private ExtensionDev extension;
    private ExtensionNetwork extensionNetwork;
    private Server server;

    private TestDirectory root;

    private final Map<String, DomainHandler> domainHandlers = new ConcurrentHashMap<>();

    public TestProxyServer(ExtensionDev extension, ExtensionNetwork extensionNetwork) {
        this.extension = extension;
        this.extensionNetwork = extensionNetwork;

        // This is the hierarchy of directories and pages.
        root = new TestDirectory(this, "");

        TestDirectory authDir = new TestDirectory(this, "auth");
        authDir.addDirectory(new BasicHttpDir(this, "basic-http"));
        authDir.addDirectory(new SimpleJsonDir(this, "simple-json"));
        authDir.addDirectory(new SimpleJsonDir(this, "simple-json-blocking-ui"));
        authDir.addDirectory(new SimpleJsonDir(this, "simple-json-blocking-ui-scroll-fields"));
        authDir.addDirectory(new SimpleJsonDir(this, "simple-json-existing-values"));
        authDir.addDirectory(new SimpleJsonDir(this, "simple-json-shadow-dom"));
        authDir.addDirectory(new SimpleJsonBearerDir(this, "simple-json-bearer"));
        authDir.addDirectory(new NonStdJsonBearerDir(this, "non-std-json-bearer"));
        authDir.addDirectory(new SimpleJsonBearerCookieDir(this, "simple-json-bearer-cookie"));
        authDir.addDirectory(new SimpleJsonBearerJsCookieDir(this, "simple-json-bearer-js-cookie"));
        authDir.addDirectory(
                new SimpleJsonBearerDiffCookiesDir(this, "simple-json-bearer-js-diff-cookies"));
        authDir.addDirectory(new SimpleJsonCookieDir(this, "simple-json-cookie"));
        authDir.addDirectory(new PasswordAddedJsonDir(this, "password-added-json"));
        authDir.addDirectory(new PasswordHiddenJsonDir(this, "password-hidden-json"));
        authDir.addDirectory(new PasswordNewPageDir(this, "password-new-page"));
        authDir.addDirectory(new PasswordAddedNoSubmitDir(this, "password-added-nosubmit"));
        authDir.addDirectory(new JsonMultipleCookiesDir(this, "json-multiple-cookies"));
        authDir.addDirectory(new SSO1RootDir(this, "sso1"));
        authDir.addDirectory(new SSO2RootDir(this, "sso2"));
        authDir.addDirectory(new SSOMSRootDir(this, "sso-ms"));
        authDir.addDirectory(new SSOMSPopupRootDir(this, "sso-ms-popup"));
        authDir.addDirectory(new UuidLoginRootDir(this, "uuid-login"));
        authDir.addDirectory(new OAuth2RootDir(this, "oauth2"));

        TestDirectory apiDir = new TestDirectory(this, "api");
        TestDirectory openapiDir = new TestDirectory(this, "openapi");
        apiDir.addDirectory(openapiDir);
        openapiDir.addDirectory(new OpenApiSimpleAuthDir(this, "simple-auth"));
        openapiDir.addDirectory(new OpenApiSimpleUnauthDir(this, "simple-unauth"));

        TestDirectory csrfDir = new TestDirectory(this, "csrf");
        TestDirectory csrfBasicDir = new BasicCsrfDir(this, "basic");
        csrfDir.addDirectory(csrfBasicDir);

        TestDirectory htmlDir = new TestDirectory(this, "html");
        TestDirectory elStoreDir = new TestDirectory(this, "elements");
        TestDirectory locStoreDir = new TestDirectory(this, "localStorage");
        TestDirectory sessStoreDir = new TestDirectory(this, "sessionStorage");
        htmlDir.addDirectory(elStoreDir);
        htmlDir.addDirectory(locStoreDir);
        htmlDir.addDirectory(sessStoreDir);

        TestDirectory seqDir = new TestDirectory(this, "seq");
        seqDir.addDirectory(new PerformanceDir(this, "performance"));

        TestDirectory fullDir = new TestDirectory(this, "full");
        fullDir.addDirectory(new BasicVulnAuthDir(this, "basic-vuln-auth"));

        TestDirectory rndDir = new TestDirectory(this, "rnd");
        rndDir.addDirectory(new SimpleDir(this));

        root.addDirectory(authDir);
        root.addDirectory(apiDir);
        root.addDirectory(csrfDir);
        root.addDirectory(fullDir);
        root.addDirectory(htmlDir);
        root.addDirectory(rndDir);
        root.addDirectory(seqDir);
    }

    /**
     * Adds a directory to the server, so that add-ons can plug in their own test apps.
     *
     * <p>Any missing directories in {@code parentPath} are created. The directory is served from
     * {@code <ZAP home>/addOnData/dev/server/<parentPath>/<name>}, which add-ons can populate using
     * {@code zapHomeFiles}. Add-ons should call {@link #removeDirectory(String)} when they are
     * unloaded.
     *
     * @param parentPath the slash separated path of the parent directory, for example {@code auth},
     *     empty for the root.
     * @param directory the directory to add.
     * @throws IllegalArgumentException if a directory with the same name already exists in the
     *     parent.
     */
    public synchronized void addDirectory(String parentPath, TestDirectory directory) {
        TestDirectory parent = root;
        for (String name : splitPath(parentPath)) {
            TestDirectory child = parent.getSubDir(name);
            if (child == null) {
                child = new TestDirectory(this, name);
                parent.addDirectory(child);
            }
            parent = child;
        }
        if (parent.getSubDir(directory.getName()) != null) {
            throw new IllegalArgumentException(
                    "A directory already exists: "
                            + parent.getHierarchicName()
                            + "/"
                            + directory.getName());
        }
        parent.addDirectory(directory);
    }

    /**
     * Removes a directory previously added, including everything below it. Directories created
     * implicitly for its path are left in place.
     *
     * @param path the slash separated path of the directory, for example {@code llm/mock}.
     * @return {@code true} if a directory was removed.
     */
    public synchronized boolean removeDirectory(String path) {
        List<String> names = splitPath(path);
        if (names.isEmpty()) {
            return false;
        }
        TestDirectory parent = root;
        for (String name : names.subList(0, names.size() - 1)) {
            parent = parent.getSubDir(name);
            if (parent == null) {
                return false;
            }
        }
        return parent.removeDirectory(names.get(names.size() - 1)) != null;
    }

    private static List<String> splitPath(String path) {
        return Arrays.stream(path.split("/")).filter(n -> !n.isEmpty()).toList();
    }

    /**
     * Resets the state of all of the test directories and pages, for example the tokens that have
     * been issued, called when ZAP's session changes.
     */
    public void reset() {
        root.reset();
    }

    private Server getServer() {
        if (server == null) {
            this.server = extensionNetwork.createHttpServer(new TestListener());
        }
        return server;
    }

    /** The server is started after initialisation so that the parameters will have been loaded. */
    public void start() {
        try {
            getServer()
                    .start(
                            extension.getDevParam().getTestHost(),
                            extension.getDevParam().getTestPort());
        } catch (IOException e) {
            LOGGER.warn("An error occurred while starting the server.", e);
        }
    }

    public void stop() {
        if (server == null) {
            return;
        }

        try {
            getServer().stop();
        } catch (IOException e) {
            LOGGER.debug("An error occurred while stopping the server.", e);
        }
    }

    public String getTextFile(String name) {
        return getTextFile(root, name);
    }

    public String getTextFile(TestDirectory dir, String name) {
        StringBuilder sb = new StringBuilder();
        sb.append(extension.getDevParam().getBaseDirectory());
        if (!sb.toString().endsWith("/")) {
            sb.append("/");
        }
        if (dir != null) {
            sb.append(dir.getHierarchicName());
        }
        sb.append("/");
        sb.append(name);

        File f = new File(sb.toString());

        if (!f.exists()) {
            LOGGER.debug("No such file {}", f.getAbsolutePath());
            return null;
        }
        // Quick way to read a small text file
        try {
            return Files.readString(f.toPath(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            LOGGER.error(e.getMessage(), e);
            return null;
        }
    }

    public static String getDefaultResponseHeader(
            String contentType, int contentLength, boolean allowCache) {
        return getDefaultResponseHeader(STATUS_OK, contentType, contentLength, allowCache);
    }

    public static String getDefaultResponseHeader(String contentType, int contentLength) {
        return getDefaultResponseHeader(STATUS_OK, contentType, contentLength);
    }

    public static String getDefaultResponseHeader(
            String responseStatus, String contentType, int contentLength) {
        return getDefaultResponseHeader(responseStatus, contentType, contentLength, false);
    }

    public static String getDefaultResponseHeader(
            String responseStatus, String contentType, int contentLength, boolean allowCache) {
        StringBuilder sb = new StringBuilder(250);

        sb.append("HTTP/1.1 ").append(responseStatus).append("\r\n");

        if (allowCache) {
            sb.append("Cache-Control: public\r\n");
            sb.append("Expires: ")
                    .append(
                            DateTimeFormatter.RFC_1123_DATE_TIME
                                    .withZone(ZoneOffset.UTC)
                                    .format(Instant.now().plus(7, ChronoUnit.DAYS)))
                    .append("\r\n");
        } else {
            sb.append("Pragma: no-cache\r\n");
            sb.append("Cache-Control: no-cache, no-store, must-revalidate\r\n");
        }
        sb.append("Access-Control-Allow-Methods: GET,POST,OPTIONS\r\n");
        sb.append("Access-Control-Allow-Headers: ZAP-Header\r\n");
        sb.append("X-Frame-Options: DENY\r\n");
        sb.append("X-XSS-Protection: 1; mode=block\r\n");
        sb.append("X-Content-Type-Options: nosniff\r\n");
        sb.append("X-Clacks-Overhead: GNU Terry Pratchett\r\n");
        sb.append("Content-Length: ").append(contentLength).append("\r\n");
        sb.append("Content-Type: ").append(contentType).append("\r\n");

        return sb.toString();
    }

    public void handleFile(String name, HttpMessage msg) {
        handleFile(root, name, msg);
    }

    public void handleFile(TestDirectory dir, String name, HttpMessage msg) {
        try {
            String body = getTextFile(dir, name);

            if (body == null) {
                LOGGER.debug("Failed to find file {}", name);
                setNotFound(msg);
            } else {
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
                } else {
                    LOGGER.error("Unexpected tutorial file extension: {}", name);
                }
                msg.setResponseHeader(
                        getDefaultResponseHeader(
                                contentType, msg.getResponseBody().length(), allowCache));
            }
        } catch (HttpMalformedHeaderException e) {
            LOGGER.error(e.getMessage(), e);
        }
    }

    public void setJsonResponse(JSON json, HttpMessage msg) {
        this.setJsonResponse(STATUS_OK, json, msg);
    }

    public void setJsonResponse(String responseStatus, JSON json, HttpMessage msg) {
        try {
            String body = json.toString();
            LOGGER.debug("{} returning {}", msg.getRequestHeader().getURI(), body);
            msg.setResponseBody(body);
            msg.setResponseHeader(
                    getDefaultResponseHeader(
                            responseStatus, "application/json", msg.getResponseBody().length()));
        } catch (HttpMalformedHeaderException e) {
            LOGGER.error(e.getMessage(), e);
        }
    }

    public void addDomainListener(String domain, HttpSenderListener listener) {
        this.extension.addDomainListener(domain, listener);
    }

    public void removeDomainListener(String domain) {
        this.extension.removeDomainListener(domain);
    }

    /**
     * Adds a handler for a fake domain. Requests to the domain are redirected to this server, which
     * passes them to the handler, so the responses are real responses from the server.
     *
     * @param domain the domain, with the scheme, for example {@code https://api.oauth2.zap}.
     * @param handler the handler of the requests to the domain.
     */
    public void addDomainHandler(String domain, DomainHandler handler) {
        domainHandlers.put(domain, handler);
        addDomainListener(
                domain,
                new DevHttpSenderListener(this) {
                    @Override
                    public void onHttpResponseReceive(
                            HttpMessage msg, int initiator, HttpSender sender) {
                        // Nothing to do, the response is from the handler.
                    }
                });
    }

    /**
     * Removes the handler of a fake domain, previously added with {@link #addDomainHandler(String,
     * DomainHandler)}. Requests to the domain are no longer redirected to this server.
     *
     * @param domain the domain, with the scheme, for example {@code https://api.oauth2.zap}.
     */
    public void removeDomainHandler(String domain) {
        domainHandlers.remove(domain);
        removeDomainListener(domain);
    }

    /**
     * Passes a request that was redirected to this server to the handler of its original domain.
     *
     * <p>The message is changed to be as it was sent to the original domain, it is not the message
     * ZAP is sending, which is restored when the response is received.
     *
     * @param msg the request received.
     * @return {@code true} if the request was for a domain with a handler, in which case the
     *     response was set, {@code false} otherwise.
     */
    boolean handleDomainRequest(HttpMessage msg) {
        String originalUrl = msg.getRequestHeader().getHeader(AltDomainListener.ZAP_SSO_HEADER);
        if (originalUrl == null) {
            return false;
        }
        try {
            // The header has the escaped URL.
            URI uri = new URI(originalUrl, true);
            String domain = SessionStructure.getHostName(uri);
            DomainHandler handler = domainHandlers.get(domain);
            if (handler == null) {
                return false;
            }
            msg.getRequestHeader().setURI(uri);
            if (domain.toLowerCase(Locale.ROOT).startsWith("https://")) {
                domain = domain.substring(8);
            } else {
                // http://
                domain = domain.substring(7);
            }
            msg.getRequestHeader().setHeader("host", domain);
            LOGGER.debug("Passing the request to {} to the handler of the domain", originalUrl);
            try {
                handler.handle(msg);
                if (msg.getResponseHeader().isEmpty()) {
                    // Not one of the handler's pages.
                    setNotFound(msg);
                }
            } catch (Exception e) {
                LOGGER.error(
                        "Failed to handle the request to {}: {}", originalUrl, e.getMessage(), e);
                setServerError(msg);
            }
            return true;
        } catch (Exception e) {
            LOGGER.error(e.getMessage(), e);
            return false;
        }
    }

    private void setNotFound(HttpMessage msg) throws HttpMalformedHeaderException {
        String body = getTextFile(root, "404.html");
        msg.setResponseBody(body != null ? body : "Not Found");
        msg.setResponseHeader(
                getDefaultResponseHeader(
                        STATUS_NOT_FOUND, "text/html", msg.getResponseBody().length()));
    }

    private static void setServerError(HttpMessage msg) {
        try {
            msg.setResponseBody("");
            msg.setResponseHeader(
                    getDefaultResponseHeader(STATUS_INTERNAL_SERVER_ERROR, "text/plain", 0));
        } catch (HttpMalformedHeaderException e) {
            LOGGER.error(e.getMessage(), e);
        }
    }

    public String getHost() {
        return extension.getDevParam().getTestHost();
    }

    public int getPort() {
        return extension.getDevParam().getTestPort();
    }

    private class TestListener implements HttpMessageHandler {

        @Override
        public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {
            ctx.overridden();

            if (handleDomainRequest(msg)) {
                return;
            }

            String path = msg.getRequestHeader().getURI().getEscapedPath();
            TestDirectory dir = root;
            String[] dirs = path.split("/");
            for (int i = 1; i < dirs.length; i++) {
                TestDirectory d = dir.getSubDir(dirs[i]);
                if (d != null) {
                    dir = d;
                } else {
                    break;
                }
            }
            dir.handleMessage(ctx, msg);
        }
    }
}
