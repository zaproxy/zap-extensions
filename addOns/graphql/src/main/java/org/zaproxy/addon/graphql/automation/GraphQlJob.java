/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2021 The ZAP Development Team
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
package org.zaproxy.addon.graphql.automation;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import lombok.Getter;
import lombok.Setter;
import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.StringUtils;
import org.parosproxy.paros.CommandLine;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.automation.AutomationData;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.jobs.JobData;
import org.zaproxy.addon.automation.jobs.JobUtils;
import org.zaproxy.addon.graphql.ExtensionGraphQl;
import org.zaproxy.addon.graphql.GraphQlParam;
import org.zaproxy.addon.graphql.GraphQlParser;
import org.zaproxy.addon.graphql.HistoryPersister;
import org.zaproxy.zap.users.User;

public class GraphQlJob extends AutomationJob {

    private static final String JOB_NAME = "graphql";
    private static final String OPTIONS_METHOD_NAME = "getParam";

    private static final String PARAM_ENDPOINT = "endpoint";
    private static final String PARAM_SCHEMA_URL = "schemaUrl";
    private static final String PARAM_SCHEMA_FILE = "schemaFile";
    private static final String PARAM_MAX_MESSAGES = "maxMessages";
    private static final String PARAM_USER = "user";

    private static final String RESOURCES_DIR = "/org/zaproxy/addon/graphql/resources/";

    private Data data;
    private Parameters parameters = new Parameters();

    public GraphQlJob() {
        this.data = new Data(this, parameters);
    }

    @Override
    public void verifyParameters(AutomationProgress progress) {
        Map<?, ?> jobData = this.getJobData();
        if (jobData == null) {
            return;
        }
        JobUtils.applyParamsToObject(
                (LinkedHashMap<?, ?>) jobData.get("parameters"),
                this.parameters,
                this.getName(),
                null,
                progress);

        verifyUser(parameters.getUser(), progress);

        if (getParameters().getMaxMessages() < 0) {
            progress.warn(
                    Constant.messages.getString(
                            "graphql.automation.warn.maxMessages",
                            getName(),
                            getParameters().getMaxMessages()));
        }
    }

    @Override
    public void applyParameters(AutomationProgress progress) {
        JobUtils.applyObjectToObject(
                this.parameters,
                JobUtils.getJobOptions(this, progress),
                this.getName(),
                new String[] {
                    PARAM_ENDPOINT, PARAM_SCHEMA_URL, PARAM_SCHEMA_FILE, PARAM_MAX_MESSAGES
                },
                progress,
                this.getPlan().getEnv());
    }

    @Override
    public Map<String, String> getCustomConfigParameters() {
        Map<String, String> map = super.getCustomConfigParameters();
        map.put(PARAM_ENDPOINT, "");
        map.put(PARAM_SCHEMA_URL, "");
        map.put(PARAM_SCHEMA_FILE, "");
        map.put(PARAM_MAX_MESSAGES, "0");
        map.put(PARAM_USER, "");
        return map;
    }

    @Override
    public void runJob(AutomationEnvironment env, AutomationProgress progress) {
        User user = getUser(getParameters().getUser(), progress);
        if (StringUtils.isNotBlank(getParameters().getUser()) && user == null) {
            return;
        }

        String endpoint = this.getParameters().getEndpoint();
        if (endpoint == null || endpoint.isEmpty()) {
            progress.info(Constant.messages.getString("graphql.info.emptyendurl"));
            return;
        }

        try {
            String endpointUrl = env.replaceVars(endpoint);
            GraphQlParser parser =
                    new GraphQlParser(endpointUrl, HttpSender.MANUAL_REQUEST_INITIATOR, true);
            parser.addRequesterListener(new HistoryPersister());
            parser.setMaxMessages(getParameters().getMaxMessages());
            parser.setUser(user);

            String schemaFile = this.getParameters().getSchemaFile();
            String schemaUrl = this.getParameters().getSchemaUrl();

            if (schemaFile != null && !schemaFile.isEmpty()) {
                String file = JobUtils.getFile(schemaFile, getPlan()).getAbsolutePath();
                progress.info(
                        Constant.messages.getString(
                                "graphql.automation.info.import.file", file, endpointUrl));
                parser.importFile(JobUtils.getFile(schemaFile, getPlan()).getAbsolutePath());
            } else if (schemaUrl != null && !schemaUrl.isEmpty()) {
                String url = env.replaceVars(schemaUrl);
                progress.info(
                        Constant.messages.getString(
                                "graphql.automation.info.import.url", url, endpointUrl));
                parser.importUrl(url);
            } else {
                progress.info(
                        Constant.messages.getString(
                                "graphql.automation.info.import.introspect", endpointUrl));
                parser.introspect();
            }
        } catch (IOException e) {
            progress.error(Constant.messages.getString("graphql.automation.error", e.getMessage()));
        }
    }

    @Override
    public String getTemplateDataMin() {
        return getResourceAsString(getName() + "-min.yaml");
    }

    @Override
    public String getTemplateDataMax() {
        return getResourceAsString(getName() + "-max.yaml");
    }

    private static String getResourceAsString(String name) {
        try {
            return IOUtils.toString(
                    GraphQlJob.class.getResourceAsStream(RESOURCES_DIR + name),
                    StandardCharsets.UTF_8);
        } catch (IOException e) {
            CommandLine.error(
                    Constant.messages.getString(
                            "openapi.automation.error.nofile", RESOURCES_DIR + name));
        }
        return "";
    }

    @Override
    public Order getOrder() {
        return Order.EXPLORE;
    }

    @Override
    public String getType() {
        return JOB_NAME;
    }

    @Override
    public Object getParamMethodObject() {
        return Control.getSingleton().getExtensionLoader().getExtension(ExtensionGraphQl.class);
    }

    @Override
    public String getParamMethodName() {
        return OPTIONS_METHOD_NAME;
    }

    @Override
    public void showDialog() {
        new GraphQlJobDialog(this).setVisible(true);
    }

    @Override
    public String getSummary() {
        return Constant.messages.getString(
                "graphql.automation.dialog.summary",
                JobUtils.unBox(this.getParameters().getSchemaUrl(), "''"),
                JobUtils.unBox(this.getParameters().getSchemaFile(), "''"));
    }

    @Override
    public Data getData() {
        return data;
    }

    @Override
    public Parameters getParameters() {
        return parameters;
    }

    @Getter
    public static class Data extends JobData {
        private final Parameters parameters;

        public Data(AutomationJob job, Parameters parameters) {
            super(job);
            this.parameters = parameters;
        }
    }

    @Getter
    @Setter
    public static class Parameters extends AutomationData {
        private String endpoint;
        private String schemaUrl;
        private String schemaFile;
        private int maxMessages;
        private String user = "";
        private Boolean queryGenEnabled = GraphQlParam.DEFAULT_QUERY_GEN_ENABLED;
        private Integer maxQueryDepth = GraphQlParam.DEFAULT_MAX_QUERY_DEPTH;
        private Boolean lenientMaxQueryDepthEnabled = GraphQlParam.DEFAULT_LENIENT_MAX_QUERY_DEPTH;
        private Integer maxAdditionalQueryDepth = GraphQlParam.DEFAULT_MAX_ADDITIONAL_QUERY_DEPTH;
        private Integer maxArgsDepth = GraphQlParam.DEFAULT_MAX_ARGS_DEPTH;
        private Boolean optionalArgsEnabled = GraphQlParam.DEFAULT_OPTIONAL_ARGS;
        private String argsType = GraphQlParam.DEFAULT_ARGS_TYPE.name().toLowerCase(Locale.ROOT);
        private String querySplitType =
                GraphQlParam.DEFAULT_QUERY_SPLIT_TYPE.name().toLowerCase(Locale.ROOT);
        private String requestMethod =
                GraphQlParam.DEFAULT_REQUEST_METHOD.name().toLowerCase(Locale.ROOT);
        private String cycleDetectionMode =
                GraphQlParam.DEFAULT_CYCLE_DETECTION_MODE.name().toLowerCase(Locale.ROOT);
        private Integer maxCycleDetectionAlerts = GraphQlParam.DEFAULT_MAX_CYCLE_DETECTION_ALERTS;
    }
}
