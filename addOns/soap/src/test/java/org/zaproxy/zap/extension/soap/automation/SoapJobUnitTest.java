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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.withSettings;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.model.Model;
import org.yaml.snakeyaml.Yaml;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationPlan;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.ExtensionAutomation;
import org.zaproxy.zap.extension.soap.ExtensionImportWSDL;
import org.zaproxy.zap.testutils.TestUtils;

class SoapJobUnitTest extends TestUtils {

    private ExtensionImportWSDL extSoap;

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionImportWSDL(), new ExtensionAutomation());

        Model model = mock(Model.class, withSettings().defaultAnswer(CALLS_REAL_METHODS));
        Model.setSingletonForTesting(model);
        ExtensionLoader extensionLoader =
                mock(ExtensionLoader.class, withSettings().strictness(Strictness.LENIENT));
        extSoap = mock(ExtensionImportWSDL.class, withSettings().strictness(Strictness.LENIENT));
        given(extensionLoader.getExtension(ExtensionImportWSDL.class)).willReturn(extSoap);

        Control.initSingletonForTesting(Model.getSingleton(), extensionLoader);
    }

    @Test
    void shouldReturnDefaultFields() {
        // Given / When
        SoapJob job = new SoapJob();

        // Then
        assertThat(job.getType(), is(equalTo("soap")));
        assertThat(job.getName(), is(equalTo("soap")));
        assertThat(job.getOrder(), is(equalTo(AutomationJob.Order.EXPLORE)));
        assertThat(job.getParamMethodObject(), is(nullValue()));
        assertThat(job.getParamMethodName(), is(nullValue()));
    }

    @Test
    void shouldReturnCustomConfigParams() {
        // Given
        SoapJob job = new SoapJob();

        // When
        Map<String, String> params = job.getCustomConfigParameters();

        // Then
        assertThat(params.size(), is(equalTo(4)));
        assertThat(params.get("wsdlFile"), is(equalTo("")));
        assertThat(params.get("wsdlUrl"), is(equalTo("")));
        assertThat(params.get("maxMessages"), is(equalTo("0")));
        assertThat(params.get("user"), is(equalTo("")));
    }

    @Test
    void shouldApplyCustomConfigParams() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        String wsdlFile = "C:\\Users\\ZAPBot\\Documents\\test file.wsdl";
        String wsdlUrl = "https://example.com/test%20file.wsdl";
        int maxMessages = 1;
        String user = "My User";
        String yamlStr =
                "parameters:\n"
                        + "  wsdlUrl: "
                        + wsdlUrl
                        + "\n"
                        + "  wsdlFile: "
                        + wsdlFile
                        + "\n"
                        + "  maxMessages: "
                        + maxMessages
                        + "\n"
                        + "  user: "
                        + user;
        Yaml yaml = new Yaml();
        Object data = yaml.load(yamlStr);

        AutomationEnvironment env = mock(AutomationEnvironment.class);
        given(env.getAllUserNames()).willReturn(List.of(user));

        SoapJob job = new SoapJob();
        job.setEnv(env);
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);
        job.applyParameters(progress);

        // Then
        assertThat(job.getParameters().getWsdlFile(), is(equalTo(wsdlFile)));
        assertThat(job.getParameters().getWsdlUrl(), is(equalTo(wsdlUrl)));
        assertThat(job.getParameters().getMaxMessages(), is(equalTo(maxMessages)));
        assertThat(job.getParameters().getUser(), is(equalTo(user)));
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
    }

    @Test
    void shouldWarnIfNegativeMaxMessages() {
        // Given
        mockMessages(new ExtensionImportWSDL());
        AutomationProgress progress = new AutomationProgress();
        String yamlStr = "parameters:\n" + "  maxMessages: -1";
        Yaml yaml = new Yaml();
        Object data = yaml.load(yamlStr);

        SoapJob job = new SoapJob();
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(true)));
        assertThat(
                progress.getWarnings().get(0),
                is(equalTo("Job soap maxMessages must be zero or greater, was: -1")));
    }

    @Test
    void shouldFailIfInvalidUrl() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = mock(AutomationEnvironment.class);
        String yamlStr = "parameters:\n" + "  wsdlUrl: 'https://example.com/test file.wsdl'";
        Yaml yaml = new Yaml();
        Object data = yaml.load(yamlStr);

        SoapJob job = new SoapJob();
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);
        job.runJob(env, progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.getErrors(), contains("Job soap invalid URL: null"));
    }

    @Test
    void shouldFailIfInvalidFile() {
        // Given
        AutomationPlan plan = new AutomationPlan();
        AutomationProgress progress = plan.getProgress();
        AutomationEnvironment env = plan.getEnv();
        String yamlStr = "parameters:\n" + "  wsdlFile: 'Invalid file path'";
        Yaml yaml = new Yaml();
        Object data = yaml.load(yamlStr);

        SoapJob job = new SoapJob();
        job.setJobData(((LinkedHashMap<?, ?>) data));
        job.setPlan(plan);

        // When
        job.verifyParameters(progress);
        job.runJob(env, progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.getErrors(), contains("Job soap cannot read file: Invalid file path"));
    }

    @Test
    void shouldErrorIfUnknownUser() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        Object data = new Yaml().load("parameters:\n  user: Unknown User");

        AutomationEnvironment env = mock(AutomationEnvironment.class);
        given(env.getAllUserNames()).willReturn(List.of("My User"));

        SoapJob job = new SoapJob();
        job.setEnv(env);
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.getErrors(), contains("Job soap unrecognised user: Unknown User"));
    }

    @Test
    void shouldNotRunIfUnknownUser() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        AutomationEnvironment env = mock(AutomationEnvironment.class);
        Object data =
                new Yaml()
                        .load(
                                "parameters:\n  user: Unknown User\n  wsdlUrl: https://www.example.com/service.wsdl");

        SoapJob job = new SoapJob();
        job.setEnv(env);
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.runJob(env, progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
        verifyNoInteractions(extSoap);
    }
}
