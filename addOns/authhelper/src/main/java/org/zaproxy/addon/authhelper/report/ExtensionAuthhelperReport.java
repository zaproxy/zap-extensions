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

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.control.Control.Mode;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.authhelper.AuthUtils;
import org.zaproxy.addon.authhelper.AuthenticationDiagnostics;
import org.zaproxy.addon.authhelper.AutoDetectSessionManagementMethodType;
import org.zaproxy.addon.authhelper.BrowserBasedAuthenticationMethodType;
import org.zaproxy.addon.authhelper.ClientScriptBasedAuthenticationMethodType;
import org.zaproxy.addon.authhelper.OAuth2AuthenticationMethodType.OAuth2AuthenticationMethod;
import org.zaproxy.addon.authhelper.internal.db.Diagnostic;
import org.zaproxy.addon.authhelper.report.AuthReportData.FailureDetail;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationPlan;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.ExtensionAutomation;
import org.zaproxy.addon.reports.ExtensionReports;
import org.zaproxy.addon.reports.ReportData;
import org.zaproxy.zap.authentication.AuthenticationHelper;
import org.zaproxy.zap.authentication.AuthenticationMethod;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.authentication.ManualAuthenticationMethodType.ManualAuthenticationMethod;
import org.zaproxy.zap.authentication.ScriptBasedAuthenticationMethodType.ScriptBasedAuthenticationMethod;
import org.zaproxy.zap.extension.stats.ExtensionStats;
import org.zaproxy.zap.extension.stats.InMemoryStats;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.model.SessionStructure;

public class ExtensionAuthhelperReport extends ExtensionAdaptor {

    public static final String NAME = "ExtensionAuthhelperReport";

    private static final List<Class<? extends Extension>> DEPENDENCIES =
            List.of(ExtensionReports.class);
    private static final Logger LOGGER = LogManager.getLogger(ExtensionAuthhelperReport.class);

    private enum ContextState {
        IN_CONTEXT,
        OUT_OF_CONTEXT,
        PARTIAL_OUT_OF_CONTEXT,
    }

    private static Map<String, ContextState> domainsAccessed =
            Collections.synchronizedMap(new HashMap<>());

    private ExtensionAutomation extensionAutomation;
    private AuthReportDataHandler authReportDataHandler;
    private AuthenticationDiagnostics.DiagnosticDataProvider diagnosticDataProvider;
    private AuthenticationDiagnostics.MessageAccessedConsumer messageAccessedConsumer;

    public ExtensionAuthhelperReport() {
        super(NAME);
    }

    @Override
    public void init() {
        extensionAutomation = AuthUtils.getExtension(ExtensionAutomation.class);
        if (extensionAutomation != null) {
            diagnosticDataProvider = this::addDiagnosticData;
            AuthenticationDiagnostics.addDiagnosticDataProvider(diagnosticDataProvider);
        }
        messageAccessedConsumer = this::processMessageAccessed;
        AuthenticationDiagnostics.addMessageAccessedConsumer(messageAccessedConsumer);
    }

    private void processMessageAccessed(Context ctx, HttpMessage msg) {
        try {
            String domain = SessionStructure.getHostName(msg);
            domainsAccessed.compute(
                    domain,
                    (k, v) -> {
                        boolean inCtx = ctx.isInContext(msg.getRequestHeader().getURI().toString());
                        if (v == null) {
                            return inCtx ? ContextState.IN_CONTEXT : ContextState.OUT_OF_CONTEXT;
                        }

                        return switch (v) {
                            case IN_CONTEXT ->
                                    inCtx
                                            ? ContextState.IN_CONTEXT
                                            : ContextState.PARTIAL_OUT_OF_CONTEXT;
                            case OUT_OF_CONTEXT ->
                                    inCtx
                                            ? ContextState.PARTIAL_OUT_OF_CONTEXT
                                            : ContextState.OUT_OF_CONTEXT;
                            default -> ContextState.PARTIAL_OUT_OF_CONTEXT;
                        };
                    });
        } catch (URIException ignore) {
            // Nothing to do.
        }
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        extensionHook.addSessionListener(
                new SessionChangedListener() {

                    @Override
                    public void sessionScopeChanged(Session session) {
                        // Nothing to do.

                    }

                    @Override
                    public void sessionModeChanged(Mode mode) {
                        // Nothing to do.

                    }

                    @Override
                    public void sessionChanged(Session session) {
                        domainsAccessed.clear();
                    }

                    @Override
                    public void sessionAboutToChange(Session session) {
                        // Nothing to do.
                    }
                });
    }

    private void addDiagnosticData(Diagnostic diagnostic) {
        List<AutomationPlan> plans = extensionAutomation.getRunningPlans();
        if (plans.isEmpty()) {
            diagnostic.setAfPlan("");
            return;
        }
        try {
            diagnostic.setAfPlan(plans.get(plans.size() - 1).toYaml());
        } catch (IOException e) {
            LOGGER.warn("An error occurred while setting the AF plan:", e);
        }
    }

    @Override
    public boolean supportsDb(String type) {
        return true;
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return DEPENDENCIES;
    }

    @Override
    public void optionsLoaded() {
        ExtensionReports extReports = AuthUtils.getExtension(ExtensionReports.class);
        authReportDataHandler = new AuthReportDataHandler();
        extReports.addReportDataHandler(authReportDataHandler);
    }

    @Override
    public void unload() {
        ExtensionReports extReports = AuthUtils.getExtension(ExtensionReports.class);
        if (authReportDataHandler != null) {
            extReports.removeReportDataHandler(authReportDataHandler);
        }

        if (diagnosticDataProvider != null) {
            AuthenticationDiagnostics.removeDiagnosticDataProvider(diagnosticDataProvider);
        }

        if (messageAccessedConsumer != null) {
            AuthenticationDiagnostics.removeMessageAccessedConsumer(messageAccessedConsumer);
            messageAccessedConsumer = null;
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString("authhelper.authreport.desc");
    }

    @Override
    public String getUIName() {
        return Constant.messages.getString("authhelper.authreport.name");
    }

    private static void addSummaryItem(AuthReportData ard, String key, boolean pass) {
        ard.addSummaryItem(
                pass,
                "auth.summary." + key,
                Constant.messages.getString(
                        "authhelper.authreport.summary." + key + (pass ? ".pass" : ".fail")));
    }

    /**
     * Adds the verification summary item, which passes if the verification strategy is not auto
     * detect. Only the poll strategy has a verification URL, the others verify the requests or the
     * responses.
     */
    static void addVerifSummaryItem(AuthReportData ard, AuthCheckingStrategy strategy) {
        if (strategy == AuthCheckingStrategy.AUTO_DETECT) {
            addSummaryItem(ard, "verif", false);
        } else if (strategy == AuthCheckingStrategy.POLL_URL) {
            addSummaryItem(ard, "verif", true);
        } else {
            ard.addSummaryItem(
                    true,
                    "auth.summary.verif",
                    Constant.messages.getString("authhelper.authreport.summary.verif.pass.method"));
        }
    }

    private static void addConnectionSummaryItems(AuthReportData ard) {
        InMemoryStats inMemoryStats = getInMemoryStats();
        if (inMemoryStats == null) {
            addSummaryItem(ard, "stats", false);
            return;
        }
        addConnectionSummaryItems(ard, inMemoryStats);
    }

    private static void addConnectionSummaryItems(AuthReportData ard, InMemoryStats inMemoryStats) {
        long successes =
                Objects.requireNonNullElse(inMemoryStats.getStat("stats.network.send.success"), 0L);
        long failures =
                Objects.requireNonNullElse(inMemoryStats.getStat("stats.network.send.failure"), 0L);
        ard.addSummaryItem(
                "auth.summary.connection_successes",
                successes,
                Constant.messages.getString("authhelper.authreport.summary.connection_successes"));
        ard.addSummaryItem(
                "auth.summary.connection_failures",
                failures,
                Constant.messages.getString("authhelper.authreport.summary.connection_failures"));
    }

    /**
     * Gets the first context with authentication configured, which is any method other than manual,
     * or the manual method when the diagnostics record the session status of the context (e.g. the
     * authentication header is added by a replacer rule), as that does not depend on the logins.
     */
    private static Context getFirstAuthConfiguredContext(ReportData reportData) {
        List<Context> contexts = reportData.getContexts();
        for (Context c : contexts) {
            if (!(c.getAuthenticationMethod() instanceof ManualAuthenticationMethod)
                    || AuthenticationDiagnostics.isSessionStatus(c.getName())) {
                return c;
            }
        }
        return null;
    }

    protected static String getHostName(String regexStr) throws URIException {
        return SessionStructure.getHostName(new URI(regexStr.replace(".*", ""), false));
    }

    private static InMemoryStats getInMemoryStats() {
        ExtensionStats extStats =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionStats.class);
        if (extStats != null) {
            return extStats.getInMemoryStats();
        }
        return null;
    }

    private static String setSiteFromIncludeInContextRegexes(
            AuthReportData ard, List<String> incRegexes) {
        if (!incRegexes.isEmpty()) {
            try {
                String hostname = getHostName(incRegexes.get(0));
                ard.setSite(hostname);
                return hostname;
            } catch (Exception e) {
                LOGGER.warn(e.getMessage(), e);
            }
        }
        return null;
    }

    protected static class AuthReportDataHandler implements ExtensionReports.ReportDataHandler {

        @Override
        public void handle(ReportData reportData) {
            // Just add data if its one of the reports in this add-on
            if (!reportData.getTemplateName().startsWith("auth-report-")) {
                return;
            }
            AuthenticationDiagnostics.callFlushHook();
            AuthReportData ard = new AuthReportData();
            reportData.addReportObjects("authdata", ard);

            ard.setDomains(getDomains(null));
            ard.setDomainsPartiallyOutOfScope(getDomains(ContextState.PARTIAL_OUT_OF_CONTEXT));
            ard.setDomainsOutOfScope(getDomains(ContextState.OUT_OF_CONTEXT));
            domainsAccessed.clear();

            Context authContext = getFirstAuthConfiguredContext(reportData);
            if (authContext == null) {
                if (reportData.getSections().isEmpty() || reportData.isIncludeSection("summary")) {
                    ard.setValidReport(true);
                    addConnectionSummaryItems(ard);
                }
                List<Context> contexts = reportData.getContexts();
                if (!contexts.isEmpty()) {
                    Context context = contexts.get(0);
                    setSiteFromIncludeInContextRegexes(ard, context.getIncludeInContextRegexs());
                    setAfEnvFromContext(ard, context);
                }
                return;
            }
            ard.setValidReport(true);

            boolean sessionPassed =
                    !(authContext.getSessionManagementMethod()
                            instanceof
                            AutoDetectSessionManagementMethodType
                                    .AutoDetectSessionManagementMethod);
            boolean verificationUrlIdentified =
                    !(AuthCheckingStrategy.AUTO_DETECT.equals(
                            authContext.getAuthenticationMethod().getAuthCheckingStrategy()));

            List<String> incRegexes = authContext.getIncludeInContextRegexs();

            InMemoryStats inMemoryStats = getInMemoryStats();

            if (!incRegexes.isEmpty() && inMemoryStats != null) {
                String hostname;
                try {
                    hostname = setSiteFromIncludeInContextRegexes(ard, incRegexes);

                    AuthenticationMethod authMethod = authContext.getAuthenticationMethod();

                    boolean authBBA =
                            authMethod
                                    instanceof
                                    BrowserBasedAuthenticationMethodType
                                            .BrowserBasedAuthenticationMethod;
                    boolean authClient =
                            authMethod
                                    instanceof
                                    ClientScriptBasedAuthenticationMethodType
                                            .ClientScriptBasedAuthenticationMethod;

                    /*
                     * The AUTH_SUCCESS_STATS / AUTH_FAILURE_STATS stats can get raised on another domain.
                     * Any successes are good, as long as there are not more failures.
                     */
                    List<String> otherHosts =
                            new ArrayList<>(getOtherAuthHosts(authMethod, hostname));
                    List<String> authHosts = new ArrayList<>();
                    authHosts.add(hostname);
                    authHosts.addAll(otherHosts);
                    Long successStat =
                            sumStat(
                                    inMemoryStats,
                                    authHosts,
                                    AuthenticationHelper.AUTH_SUCCESS_STATS);
                    if (authMethod instanceof ScriptBasedAuthenticationMethod
                            && !authClient
                            && successStat == null
                            && sumStat(
                                            inMemoryStats,
                                            authHosts,
                                            AuthenticationHelper.AUTH_FAILURE_STATS)
                                    == null) {
                        /*
                         * The script can login on any domain, which is not known, so if there are
                         * no logins on the known hosts use the hosts with logins. The stats are not
                         * per context, so this might include the logins of other contexts.
                         */
                        List<String> loginHosts =
                                getHostsWithAnyStat(
                                        inMemoryStats,
                                        authHosts,
                                        AuthenticationHelper.AUTH_SUCCESS_STATS,
                                        AuthenticationHelper.AUTH_FAILURE_STATS);
                        otherHosts.addAll(loginHosts);
                        authHosts.addAll(loginHosts);
                        successStat =
                                sumStat(
                                        inMemoryStats,
                                        authHosts,
                                        AuthenticationHelper.AUTH_SUCCESS_STATS);
                    }

                    // Add all of the stats
                    otherHosts.forEach(host -> addSiteStats(ard, inMemoryStats, host));
                    inMemoryStats.getStats("").forEach((k, v) -> ard.addStatsItem(k, "global", v));
                    addSiteStats(ard, inMemoryStats, hostname);

                    Long failureStat =
                            sumStat(
                                    inMemoryStats,
                                    authHosts,
                                    AuthenticationHelper.AUTH_FAILURE_STATS);

                    Long verificationFailedStat =
                            sumStat(
                                    inMemoryStats,
                                    authHosts,
                                    AuthUtils.AUTH_VERIFICATION_FAILED_STATS);
                    boolean verificationFailed = verificationFailedStat != null;

                    // A failed verification is also counted as a failure, but the login worked.
                    Long loginFailureStat =
                            failureStat != null && verificationFailed
                                    ? Long.valueOf(failureStat - verificationFailedStat)
                                    : failureStat;
                    boolean hasMoreFailures =
                            loginFailureStat != null
                                    && loginFailureStat > 0
                                    && (successStat == null
                                            || loginFailureStat.compareTo(successStat) > 0);

                    SessionStatus.Counts sessionStatus = getSessionStatus(ard, authContext);

                    AutomationProgress afProg =
                            (AutomationProgress) reportData.getReportObject("automation.progress");
                    boolean hasAfErrors = afProg != null && afProg.hasErrors();
                    // The AF plan errors are assessed for the browser based methods and with the
                    // session status.
                    if (hasAfErrors && (authBBA || authClient || sessionStatus != null)) {
                        ard.setAfPlanErrors(afProg.getErrors());
                    }

                    // With the session status the auth status is given by the requests made, for
                    // any method, instead of by the logins.
                    if (sessionStatus != null) {
                        addSessionStatus(
                                ard,
                                sessionStatus,
                                sessionPassed,
                                verificationUrlIdentified,
                                hasAfErrors);
                    }

                    if (authBBA || authClient) {

                        Long passedCount =
                                inMemoryStats.getStat(
                                        hostname, AuthUtils.AUTH_BROWSER_PASSED_STATS);

                        boolean loggedIn = isLoggedIn(ard) && !isLoggedUnknown(ard);

                        if (sessionStatus == null) {
                            boolean overallStatus =
                                    sessionPassed
                                            && verificationUrlIdentified
                                            && (!authBBA || passedCount != null)
                                            && !hasAfErrors
                                            && !hasMoreFailures
                                            && !verificationFailed
                                            && loggedIn;
                            addSummaryItem(ard, "auth", overallStatus);
                            if (!overallStatus) {
                                if (!sessionPassed) {
                                    ard.addFailureDetail(FailureDetail.SESSION_MGMT);
                                }
                                if (!verificationUrlIdentified) {
                                    ard.addFailureDetail(FailureDetail.VERIF_IDENT);
                                }
                                if (authBBA && passedCount == null) {
                                    ard.addFailureDetail(FailureDetail.PASS_COUNT);
                                }
                                if (successStat == null) {
                                    ard.addFailureDetail(FailureDetail.NO_SUCCESSFUL_LOGINS);
                                }
                                if (hasMoreFailures) {
                                    ard.addFailureDetail(FailureDetail.LOGIN_FAILURES);
                                }
                                if (hasAfErrors) {
                                    ard.addFailureDetail(FailureDetail.AF_PLAN_ERRORS);
                                }
                                if (verificationFailed) {
                                    ard.addFailureDetail(FailureDetail.VERIF_FAILED);
                                }
                                if (!loggedIn) {
                                    ard.addFailureDetail(FailureDetail.LOGGED_IN);
                                }

                                // We got this far so did fail overall
                                if (!ard.hasFailureDetails()) {
                                    ard.addFailureDetail(FailureDetail.OVERALL);
                                }
                            }
                        }

                        if (passedCount != null) {
                            addSummaryItem(ard, "username", true);
                            addSummaryItem(ard, "password", true);
                        } else if (authBBA) {
                            Long noUserCount =
                                    inMemoryStats.getStat(
                                            hostname, AuthUtils.AUTH_NO_USER_FIELD_STATS);
                            Long noPwdCount =
                                    inMemoryStats.getStat(
                                            hostname, AuthUtils.AUTH_NO_PASSWORD_FIELD_STATS);

                            addSummaryItem(ard, "username", noUserCount == null);
                            addSummaryItem(ard, "password", noPwdCount == null);
                        }
                    } else if (sessionStatus == null) {
                        boolean overallStatus =
                                sessionPassed
                                        && verificationUrlIdentified
                                        && successStat != null
                                        && !hasMoreFailures
                                        && !verificationFailed;
                        addSummaryItem(ard, "auth", overallStatus);
                        if (!overallStatus) {
                            if (!sessionPassed) {
                                ard.addFailureDetail(FailureDetail.SESSION_MGMT);
                            }
                            if (!verificationUrlIdentified) {
                                ard.addFailureDetail(FailureDetail.VERIF_IDENT);
                            }
                            if (successStat == null) {
                                ard.addFailureDetail(FailureDetail.NO_SUCCESSFUL_LOGINS);
                            }
                            if (hasMoreFailures) {
                                ard.addFailureDetail(FailureDetail.LOGIN_FAILURES);
                            }
                            if (verificationFailed) {
                                ard.addFailureDetail(FailureDetail.VERIF_FAILED);
                            }
                            if (!ard.hasFailureDetails()) {
                                ard.addFailureDetail(FailureDetail.OVERALL);
                            }
                        }
                    }

                } catch (Exception e) {
                    LOGGER.warn(e.getMessage(), e);
                }

            } else {
                addSummaryItem(ard, "stats", false);
            }

            addSummaryItem(ard, "session", sessionPassed);
            addVerifSummaryItem(
                    ard, authContext.getAuthenticationMethod().getAuthCheckingStrategy());
            if (inMemoryStats != null) {
                addConnectionSummaryItems(ard, inMemoryStats);
            }

            setAfEnvFromContext(ard, authContext);
        }

        private static void setAfEnvFromContext(AuthReportData ard, Context context) {
            AutomationProgress progress = new AutomationProgress();
            AutomationEnvironment env = new AutomationEnvironment(progress);
            env.addContext(context);
            AutomationPlan plan = new AutomationPlan(env, new ArrayList<>(), progress);
            try {
                ard.setAfEnv(plan.toYaml());
            } catch (IOException e) {
                LOGGER.error(e.getMessage(), e);
            }
        }

        private static Set<String> getDomains(ContextState state) {
            return domainsAccessed.entrySet().stream()
                    .filter(e -> state == null || e.getValue() == state)
                    .map(Map.Entry::getKey)
                    .collect(Collectors.toCollection(TreeSet::new));
        }

        /**
         * Gets the hosts, other than the target one, that can have authentication related stats,
         * e.g. the poll URL host or the OAuth2 token endpoint host.
         */
        static List<String> getOtherAuthHosts(AuthenticationMethod authMethod, String hostname)
                throws URIException {
            List<String> hosts = new ArrayList<>();
            if (authMethod.getAuthCheckingStrategy() == AuthCheckingStrategy.POLL_URL
                    && StringUtils.isNotEmpty(authMethod.getPollUrl())) {
                hosts.add(getHost(authMethod.getPollUrl()));
            }
            if (authMethod instanceof OAuth2AuthenticationMethod oauth2
                    && StringUtils.isNotEmpty(oauth2.getTokenEndpoint())) {
                hosts.add(getHost(oauth2.getTokenEndpoint()));
            }
            return hosts.stream().filter(h -> !h.equals(hostname)).distinct().toList();
        }

        /** Gets the hosts, other than the excluded ones, that have any of the given stats. */
        static List<String> getHostsWithAnyStat(
                InMemoryStats inMemoryStats, List<String> excludedHosts, String... stats) {
            return inMemoryStats.getSites().stream()
                    .filter(site -> !excludedHosts.contains(site))
                    .filter(
                            site ->
                                    Arrays.stream(stats)
                                            .anyMatch(
                                                    stat ->
                                                            inMemoryStats.getStat(site, stat)
                                                                    != null))
                    .toList();
        }

        /** Sums the stat over the given hosts, or returns {@code null} if none have it. */
        private static Long sumStat(InMemoryStats inMemoryStats, List<String> hosts, String stat) {
            return hosts.stream()
                    .map(host -> inMemoryStats.getStat(host, stat))
                    .filter(Objects::nonNull)
                    .reduce(Long::sum)
                    .orElse(null);
        }

        private static String getHost(String url) throws URIException {
            return SessionStructure.getHostName(new URI(url, true));
        }

        private static void addSiteStats(
                AuthReportData ard, InMemoryStats inMemoryStats, String site) {
            inMemoryStats
                    .getSiteStats(site, "")
                    .forEach((k, v) -> ard.addStatsItem(k, "site", site, v));
        }

        /**
         * Gets the session status of the given context, if its diagnostics are being recorded with
         * the {@code session_status} type.
         *
         * @return the session status, or {@code null} if not recorded with that type.
         */
        private static SessionStatus.Counts getSessionStatus(
                AuthReportData ard, Context authContext) {
            Instant start = AuthenticationDiagnostics.getSessionStatusStart(authContext.getName());
            if (start == null) {
                return null;
            }
            return SessionStatus.evaluate(
                    authContext,
                    ard.getDiagnostics(),
                    Constant.messages.getString("authhelper.automation.diagnostics.authmethod"),
                    start);
        }

        /**
         * Adds the auth summary item, its failure details and the counts, from the session status
         * instead of the logins.
         */
        static void addSessionStatus(
                AuthReportData ard,
                SessionStatus.Counts sessionStatus,
                boolean sessionPassed,
                boolean verificationUrlIdentified,
                boolean hasAfErrors) {
            boolean overallStatus =
                    sessionPassed
                            && verificationUrlIdentified
                            && !hasAfErrors
                            && sessionStatus.passed();
            addSummaryItem(ard, "auth", overallStatus);
            if (!overallStatus) {
                if (!sessionPassed) {
                    ard.addFailureDetail(FailureDetail.SESSION_MGMT);
                }
                if (!verificationUrlIdentified) {
                    ard.addFailureDetail(FailureDetail.VERIF_IDENT);
                }
                if (hasAfErrors) {
                    ard.addFailureDetail(FailureDetail.AF_PLAN_ERRORS);
                }
                if (sessionStatus.loggedOut() > 0) {
                    ard.addFailureDetail(FailureDetail.REQUESTS_LOGGED_OUT);
                }
                if (!sessionStatus.hasAuthenticated()) {
                    ard.addFailureDetail(FailureDetail.NO_AUTHENTICATED_REQUESTS);
                }
            }
            addValueSummaryItem(ard, "requests_loggedin", sessionStatus.loggedIn());
            addValueSummaryItem(ard, "requests_loggedout", sessionStatus.loggedOut());
            addValueSummaryItem(ard, "requests_unknown", sessionStatus.unknown());
        }

        private static void addValueSummaryItem(AuthReportData ard, String key, long value) {
            ard.addSummaryItem(
                    "auth.summary." + key,
                    value,
                    Constant.messages.getString("authhelper.authreport.summary." + key));
        }

        private static boolean isLoggedIn(AuthReportData ard) {
            return hasStat(ard, AuthenticationMethod.AUTH_STATE_LOGGED_IN_STATS);
        }

        private static boolean hasStat(AuthReportData ard, String stat) {
            return ard.getStatisticsImpl().stream().anyMatch(e -> stat.equals(e.key()));
        }

        private static boolean isLoggedUnknown(AuthReportData ard) {
            return hasStat(ard, AuthenticationMethod.AUTH_STATE_UNKNOWN_STATS);
        }
    }
}
