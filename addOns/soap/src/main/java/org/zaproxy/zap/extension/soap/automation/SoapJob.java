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
package org.zaproxy.zap.extension.soap.automation;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import lombok.Getter;
import lombok.Setter;
import org.apache.commons.httpclient.URI;
import org.apache.commons.lang3.StringUtils;
import org.parosproxy.paros.CommandLine;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.zaproxy.addon.automation.AutomationData;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.jobs.JobData;
import org.zaproxy.addon.automation.jobs.JobUtils;
import org.zaproxy.zap.extension.soap.ExtensionImportWSDL;
import org.zaproxy.zap.users.User;

public class SoapJob extends AutomationJob {

    private static final String JOB_NAME = "soap";
    private static final String RESOURCES_DIR = "/org/zaproxy/zap/extension/soap/resources/";

    private static final String PARAM_WSDL_FILE = "wsdlFile";
    private static final String PARAM_WSDL_URL = "wsdlUrl";
    private static final String PARAM_MAX_MESSAGES = "maxMessages";
    private static final String PARAM_USER = "user";

    private ExtensionImportWSDL extSoap;

    private Parameters parameters = new Parameters();
    private Data data;

    public SoapJob() {
        data = new Data(this, this.parameters);
    }

    private ExtensionImportWSDL getExtSoap() {
        if (extSoap == null) {
            extSoap =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(ExtensionImportWSDL.class);
        }
        return extSoap;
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
                            "soap.automation.warn.maxMessages",
                            getName(),
                            getParameters().getMaxMessages()));
        }
    }

    @Override
    public void applyParameters(AutomationProgress progress) {
        // Nothing to do
    }

    @Override
    public Map<String, String> getCustomConfigParameters() {
        Map<String, String> map = super.getCustomConfigParameters();
        map.put(PARAM_WSDL_FILE, "");
        map.put(PARAM_WSDL_URL, "");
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

        int maxMessages = getParameters().getMaxMessages();

        String wsdlFile = this.getParameters().getWsdlFile();
        if (!StringUtils.isEmpty(wsdlFile)) {
            File file = JobUtils.getFile(wsdlFile, getPlan());
            if (!file.exists() || !file.canRead()) {
                progress.error(Constant.messages.getString("soap.automation.error.file", wsdlFile));
            } else {
                getExtSoap().syncImportWsdlFile(file, maxMessages, user);
            }
        }

        String wsdlStr = this.getParameters().getWsdlUrl();
        if (!StringUtils.isEmpty(wsdlStr)) {
            String wsdlUrl = env.replaceVars(wsdlStr);
            try {
                new URI(wsdlUrl, true);
                getExtSoap().syncImportWsdlUrl(wsdlUrl, maxMessages, user);
            } catch (Exception e) {
                progress.error(Constant.messages.getString("soap.automation.error.url", wsdlUrl));
            }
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

    private String getResourceAsString(String name) {
        try (InputStream in = ExtensionImportWSDL.class.getResourceAsStream(RESOURCES_DIR + name)) {
            return new BufferedReader(new InputStreamReader(in))
                            .lines()
                            .collect(Collectors.joining("\n"))
                    + "\n";
        } catch (Exception e) {
            CommandLine.error(
                    Constant.messages.getString("automation.error.nofile", RESOURCES_DIR + name));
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
    public void showDialog() {
        new SoapJobDialog(this).setVisible(true);
    }

    @Override
    public String getSummary() {
        return Constant.messages.getString(
                "soap.automation.dialog.summary",
                JobUtils.unBox(this.getParameters().getWsdlUrl(), "''"),
                JobUtils.unBox(this.getParameters().getWsdlFile(), "''"));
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
        private String wsdlFile = "";
        private String wsdlUrl = "";
        private int maxMessages;
        private String user = "";
    }
}
