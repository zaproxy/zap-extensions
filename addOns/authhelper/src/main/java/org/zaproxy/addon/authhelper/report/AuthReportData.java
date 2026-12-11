/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2025 The ZAP Development Team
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
package org.zaproxy.addon.authhelper.report;

import java.io.Closeable;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.jdo.PersistenceManager;
import javax.jdo.PersistenceManagerFactory;
import javax.jdo.Query;
import lombok.Getter;
import lombok.Setter;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.lookup.StrSubstitutor;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.authhelper.internal.db.Diagnostic;
import org.zaproxy.addon.authhelper.internal.db.TableJdo;
import org.zaproxy.zap.authentication.AuthenticationMethod;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.model.Context;

@Getter
@Setter
public class AuthReportData implements Closeable {

    private static final String KEY_PREFIX = "auth.failure.";
    private static final String PREFIX = "authhelper.authreport.summary.fail.detail.";

    @Getter
    public enum FailureDetail {
        OVERALL("overall.failed"),
        PASS_COUNT("pass.count.failed"),
        SESSION_MGMT("sessmgmt.failed"),
        LOGGED_IN("loggedin.failed"),
        LOGIN_FAILURES("login.failures"),
        AF_PLAN_ERRORS("afplan.errors"),
        NO_SUCCESSFUL_LOGINS("no.successful.logins"),
        VERIF_IDENT("verif.failed"),
        VERIF_FAILED("verification.failed"),
        REQUESTS_LOGGED_OUT("requests.loggedout"),
        NO_AUTHENTICATED_REQUESTS("no.authenticated.requests");

        private final String key;
        private final String detail;

        private FailureDetail(String resName) {
            key = KEY_PREFIX + name().toLowerCase(Locale.ROOT);
            this.detail = Constant.messages.getString(PREFIX + resName);
        }
    }

    private static final Logger LOGGER = LogManager.getLogger(AuthReportData.class);

    private String site;
    private boolean validReport;
    private String afEnv;
    private List<SummaryItem> summaryItems = new ArrayList<>();
    private List<StatsItem> statistics = new ArrayList<>();
    private List<String> nextSteps = new ArrayList<>();
    private PersistenceManager pm;
    private List<Diagnostic> diagnostics;
    private List<FailureDetail> failureDetails;
    private List<String> afPlanErrors = new ArrayList<>();
    private Set<String> domains;
    private Set<String> domainsPartiallyOutOfScope;
    private Set<String> domainsOutOfScope;

    public void addSummaryItem(boolean passed, String key, String description) {
        summaryItems.add(new SummaryItem(passed, key, description));
    }

    public void addSummaryItem(String key, long value, String description) {
        summaryItems.add(new SummaryItem(key, description, value));
    }

    public void addFailureDetail(FailureDetail detail) {
        if (failureDetails == null) {
            failureDetails = new ArrayList<>();
        }
        failureDetails.add(detail);
    }

    public boolean hasFailureDetails() {
        return failureDetails != null && !failureDetails.isEmpty();
    }

    public void addStatsItem(String key, String scope, long value) {
        addStatsItem(key, scope, null, value);
    }

    public void addStatsItem(String key, String scope, String site, long value) {
        statistics.add(new StatsItem(key, scope, site, value));
    }

    List<StatsItem> getStatisticsImpl() {
        return statistics;
    }

    public Object[] getStatistics() {
        Collections.sort(statistics, (a, b) -> a.key().compareTo(b.key));
        return statistics.toArray();
    }

    public List<Diagnostic> getDiagnostics() {
        if (diagnostics == null) {
            diagnostics = readDiagnostics();
        }
        return diagnostics;
    }

    @SuppressWarnings("try")
    private List<Diagnostic> readDiagnostics() {
        PersistenceManagerFactory pmf = TableJdo.getPmf();
        if (pmf == null) {
            return List.of();
        }

        pm = pmf.getPersistenceManager();
        try (Query<Diagnostic> query = pm.newQuery(Diagnostic.class)) {
            return new ArrayList<>(query.executeList());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOGGER.warn("Interrupted while reading diagnostics", e);
        } catch (Exception e) {
            LOGGER.error("An error occurred while getting the diagnostics:", e);
        }
        return List.of();
    }

    public String getLogContent() {
        try {
            LoggerContext context = (LoggerContext) LogManager.getContext(false);
            StrSubstitutor strSubstitutor = context.getConfiguration().getStrSubstitutor();
            String pathLogFile =
                    strSubstitutor.replace(strSubstitutor.getVariableResolver().lookup("filename"));
            return Files.readString(Paths.get(pathLogFile));
        } catch (Exception e) {
            LOGGER.error("An error occurred while getting the log content:", e);
            return "";
        }
    }

    /**
     * Gets the first context matching the message's URL and whether the message matches that
     * context's logged in/out indicators, tested as the context's verification strategy does. The
     * matches are not evaluated if the context verifies by polling (the indicators then only apply
     * to the poll responses) or auto-detects, or if the message has no response when it is needed.
     */
    public MessageIndicators getMessageIndicators(HttpMessage msg) {
        List<Context> contexts =
                Model.getSingleton()
                        .getSession()
                        .getContextsForUrl(msg.getRequestHeader().getURI().toString());
        if (contexts.isEmpty()) {
            return MessageIndicators.NONE;
        }
        Context context = contexts.get(0);
        AuthenticationMethod authMethod = context.getAuthenticationMethod();
        List<String> content = getContentToTest(authMethod.getAuthCheckingStrategy(), msg);
        if (content.isEmpty()) {
            return new MessageIndicators(context.getName(), null, null);
        }
        return new MessageIndicators(
                context.getName(),
                matches(authMethod.getLoggedInIndicatorPattern(), content),
                matches(authMethod.getLoggedOutIndicatorPattern(), content));
    }

    /**
     * Gets the content of the message tested by the given verification strategy, empty if the
     * strategy does not test the message (poll or auto-detect) or the message has no response when
     * it is needed.
     */
    static List<String> getContentToTest(AuthCheckingStrategy strategy, HttpMessage msg) {
        List<String> request =
                List.of(msg.getRequestHeader().toString(), msg.getRequestBody().toString());
        List<String> response =
                msg.getResponseHeader().isEmpty()
                        ? List.of()
                        : List.of(
                                msg.getResponseHeader().toString(),
                                msg.getResponseBody().toString());
        return switch (strategy) {
            case EACH_REQ -> request;
            case EACH_REQ_RESP ->
                    response.isEmpty()
                            ? List.of()
                            : Stream.concat(request.stream(), response.stream()).toList();
            case EACH_RESP -> response;
            case POLL_URL, AUTO_DETECT -> List.of();
        };
    }

    /**
     * Tells whether the given pattern matches any of the given content.
     *
     * @return {@code null} if there is no pattern, otherwise whether it matches.
     */
    static Boolean matches(Pattern pattern, List<String> content) {
        if (pattern == null) {
            return null;
        }
        return content.stream().anyMatch(c -> pattern.matcher(c).find());
    }

    @Override
    public void close() throws IOException {
        if (pm != null) {
            pm.close();
        }
    }

    public record MessageIndicators(String context, Boolean loggedInMatch, Boolean loggedOutMatch) {
        static final MessageIndicators NONE = new MessageIndicators(null, null, null);
    }

    public record SummaryItem(boolean passed, String key, String description, Long value) {

        public SummaryItem(boolean passed, String key, String description) {
            this(passed, key, description, null);
        }

        public SummaryItem(String key, String description, long value) {
            this(false, key, description, value);
        }
    }

    public record StatsItem(String key, String scope, String site, long value) {

        public StatsItem(String key, String scope, long value) {
            this(key, scope, null, value);
        }
    }
}
