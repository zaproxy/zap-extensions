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
package org.zaproxy.addon.authhelper.automation;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import lombok.Getter;
import lombok.Setter;
import org.parosproxy.paros.CommandLine;
import org.parosproxy.paros.Constant;
import org.zaproxy.addon.authhelper.AuthDiagnosticsPolicy;
import org.zaproxy.addon.authhelper.AuthDiagnosticsPolicy.Mode;
import org.zaproxy.addon.authhelper.AuthenticationDiagnostics;
import org.zaproxy.addon.automation.AutomationData;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationPlan;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.jobs.JobData;
import org.zaproxy.addon.automation.jobs.JobUtils;
import org.zaproxy.zap.model.Context;

public class DiagnosticsJob extends AutomationJob {

    public static final String JOB_NAME = "diagnostics";

    private static final String RESOURCES_DIR = "/org/zaproxy/addon/authhelper/resources/";

    private static final Map<AutomationPlan, Recording> recordings = new ConcurrentHashMap<>();

    private final Parameters parameters = new Parameters();
    private final Data data;

    public DiagnosticsJob() {
        this.data = new Data(this, parameters);
    }

    @Override
    public void verifyParameters(AutomationProgress progress) {
        Map<?, ?> jobData = getJobData();
        if (jobData == null) {
            return;
        }
        JobUtils.applyParamsToObject(
                (LinkedHashMap<?, ?>) jobData.get("parameters"),
                parameters,
                getName(),
                null,
                progress);
    }

    @Override
    public void applyParameters(AutomationProgress progress) {
        // Nothing to do.
    }

    @Override
    public Map<String, String> getCustomConfigParameters() {
        Map<String, String> map = super.getCustomConfigParameters();
        map.put("enabled", "false");
        return map;
    }

    @Override
    public void runJob(AutomationEnvironment env, AutomationProgress progress) {
        AutomationPlan plan = env.getPlan();
        String contextName = env.getDefaultContext().getName();
        if (parameters.isEnabled()) {
            Mode type = parameters.getType();
            if (type != null && type.isRetention()) {
                AuthDiagnosticsPolicy policy = AuthDiagnosticsPolicy.getInstance();
                if (policy.isActive(contextName)) {
                    progress.warn(
                            Constant.messages.getString(
                                    "authhelper.automation.diagnostics.warn.alreadyenabled",
                                    getName()));
                    return;
                }
                if (!policy.configure(contextName, type, parameters.getCount())) {
                    progress.warn(
                            Constant.messages.getString(
                                    "authhelper.automation.diagnostics.warn.unsupported",
                                    getName()));
                    return;
                }
                progress.info(
                        Constant.messages.getString(
                                "authhelper.automation.diagnostics.info.enabled", getName()));
                return;
            }
            if (recordings.containsKey(plan)) {
                progress.warn(
                        Constant.messages.getString(
                                "authhelper.automation.diagnostics.warn.alreadyenabled",
                                getName()));
                return;
            }
            startRecording(plan, contextName, type == Mode.SESSION_STATUS);
            progress.info(
                    Constant.messages.getString(
                            "authhelper.automation.diagnostics.info.enabled", getName()));
        } else if (stopRecording(plan) || stopPolicy(contextName)) {
            progress.info(
                    Constant.messages.getString(
                            "authhelper.automation.diagnostics.info.disabled", getName()));
        } else {
            progress.warn(
                    Constant.messages.getString(
                            "authhelper.automation.diagnostics.warn.notenabled", getName()));
        }
    }

    @Override
    public void planFinished() {
        stopRecording(getPlan());
        // Always the default context, matching runJob() configuring the policy for it; if a
        // context parameter is ever added, this needs to track the context the job configured.
        Context defaultContext = getPlan().getEnv().getDefaultContext();
        if (defaultContext != null) {
            stopPolicy(defaultContext.getName());
        }
    }

    private static boolean stopPolicy(String contextName) {
        AuthDiagnosticsPolicy policy = AuthDiagnosticsPolicy.getInstance();
        if (!policy.isActive(contextName)) {
            return false;
        }
        policy.clear(contextName);
        return true;
    }

    /**
     * Persists any traffic already recorded for the given plan and immediately starts a new
     * recording, so a report generated mid-plan can see it without waiting for an explicit {@code
     * enabled: false} job or plan finish. No-op if the plan has no active recording.
     */
    public static void flush(AutomationPlan plan) {
        Recording recording = plan == null ? null : recordings.get(plan);
        if (recording == null) {
            return;
        }
        stopRecording(plan);
        startRecording(plan, recording.context(), recording.sessionStatus(), recording.start());
    }

    /**
     * Gets when a plan started recording the diagnostics of the given context with the {@code
     * session_status} type, kept when the recording is flushed, so that the report only uses the
     * diagnostics recorded since then (and not those of previous recordings or runs).
     *
     * @param contextName the name of the context.
     * @return when the recording started, the earliest if more than one plan is recording it, or
     *     {@code null} if the context is not being recorded with the {@code session_status} type.
     */
    public static Instant getSessionStatusStart(String contextName) {
        if (contextName == null) {
            return null;
        }
        return recordings.values().stream()
                .filter(r -> r.sessionStatus() && contextName.equals(r.context()))
                .map(Recording::start)
                .min(Comparator.naturalOrder())
                .orElse(null);
    }

    private static void startRecording(
            AutomationPlan plan, String contextName, boolean sessionStatus) {
        startRecording(plan, contextName, sessionStatus, Instant.now());
    }

    private static void startRecording(
            AutomationPlan plan, String contextName, boolean sessionStatus, Instant start) {
        recordings.put(
                plan,
                new Recording(
                        new AuthenticationDiagnostics(
                                true,
                                Constant.messages.getString(
                                        "authhelper.automation.diagnostics.authmethod"),
                                contextName,
                                "",
                                true),
                        contextName,
                        sessionStatus,
                        start));
    }

    private static boolean stopRecording(AutomationPlan plan) {
        if (plan == null) {
            return false;
        }
        Recording recording = recordings.remove(plan);
        if (recording == null) {
            return false;
        }
        AuthenticationDiagnostics diagnostics = recording.diagnostics();
        diagnostics.recordStep(
                Constant.messages.getString("authhelper.automation.diagnostics.step"));
        diagnostics.close();
        return true;
    }

    private record Recording(
            AuthenticationDiagnostics diagnostics,
            String context,
            boolean sessionStatus,
            Instant start) {}

    @Override
    public void showDialog() {
        new DiagnosticsJobDialog(this).setVisible(true);
    }

    @Override
    public String getTemplateDataMin() {
        return getResourceAsString(JOB_NAME + "-min.yaml");
    }

    @Override
    public String getTemplateDataMax() {
        return getResourceAsString(JOB_NAME + "-max.yaml");
    }

    private static String getResourceAsString(String name) {
        try (InputStream in = DiagnosticsJob.class.getResourceAsStream(RESOURCES_DIR + name)) {
            return new BufferedReader(new InputStreamReader(in))
                            .lines()
                            .collect(Collectors.joining("\n"))
                    + "\n";
        } catch (Exception e) {
            CommandLine.error(
                    Constant.messages.getString(
                            "authhelper.automation.diagnostics.error.nofile",
                            RESOURCES_DIR + name));
        }
        return "";
    }

    @Override
    public Order getOrder() {
        return Order.CONFIGS;
    }

    @Override
    public String getType() {
        return JOB_NAME;
    }

    @Override
    public Object getParamMethodObject() {
        return null;
    }

    @Override
    public String getParamMethodName() {
        return null;
    }

    @Override
    public Parameters getParameters() {
        return parameters;
    }

    @Override
    public String getSummary() {
        return Constant.messages.getString(
                "authhelper.automation.diagnostics.summary", parameters.isEnabled());
    }

    @Override
    public Data getData() {
        return data;
    }

    @Getter
    @Setter
    public static class Data extends JobData {
        private Parameters parameters;

        public Data(AutomationJob job, Parameters parameters) {
            super(job);
            this.parameters = parameters;
        }
    }

    @Getter
    @Setter
    public static class Parameters extends AutomationData {
        private boolean enabled;
        private Mode type;
        private int count = 5;
    }
}
