/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2022 The ZAP Development Team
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
package org.zaproxy.addon.exim.automation;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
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
import org.zaproxy.addon.exim.ExtensionExim;
import org.zaproxy.addon.exim.har.HarImporterType;
import org.zaproxy.zap.testutils.TestUtils;

class ImportJobUnitTest extends TestUtils {
    private ExtensionExim extExim;

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionExim(), new ExtensionAutomation());

        Model model = mock(Model.class, withSettings().defaultAnswer(CALLS_REAL_METHODS));
        Model.setSingletonForTesting(model);
        ExtensionLoader extensionLoader =
                mock(ExtensionLoader.class, withSettings().strictness(Strictness.LENIENT));
        extExim = new ExtensionExim();
        extExim.init();
        given(extensionLoader.getExtension(ExtensionExim.class)).willReturn(extExim);

        Control.initSingletonForTesting(Model.getSingleton(), extensionLoader);
    }

    @Test
    void shouldReturnDefaultFields() {
        // Given / When
        ImportJob job = new ImportJob(extExim);

        // Then
        assertThat(job.getType(), is(equalTo("import")));
        assertThat(job.getName(), is(equalTo("import")));
        assertThat(job.getOrder(), is(equalTo(AutomationJob.Order.EXPLORE)));
        assertValidTemplate(job.getTemplateDataMin());
        assertValidTemplate(job.getTemplateDataMax());
        assertThat(job.getParamMethodObject(), is(nullValue()));
        assertThat(job.getParamMethodName(), is(nullValue()));
    }

    @Test
    void shouldReturnCustomConfigParams() {
        // Given
        ImportJob job = new ImportJob(extExim);

        // When
        Map<String, String> params = job.getCustomConfigParameters();

        // Then
        assertThat(params.size(), is(equalTo(5)));
        assertThat(params.get("type"), is(equalTo("")));
        assertThat(params.get("fileName"), is(equalTo("")));
        assertThat(params.get("sendRequests"), is(equalTo("false")));
        assertThat(params.get("maxMessages"), is(equalTo("0")));
        assertThat(params.get("user"), is(equalTo("")));
    }

    @Test
    void shouldApplyCustomConfigParams() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        String type = HarImporterType.ID;
        String fileName = "C:\\Users\\ZAPBot\\Documents\\test file.har";
        int maxMessages = 1;
        String user = "My User";
        String yamlStr =
                "parameters:\n"
                        + "  type: "
                        + type
                        + "\n"
                        + "  fileName: "
                        + fileName
                        + "\n"
                        + "  sendRequests: true\n"
                        + "  maxMessages: "
                        + maxMessages
                        + "\n"
                        + "  user: "
                        + user;
        Yaml yaml = new Yaml();
        Object data = yaml.load(yamlStr);

        AutomationEnvironment env = mock(AutomationEnvironment.class);
        given(env.getAllUserNames()).willReturn(List.of(user));

        ImportJob job = new ImportJob(extExim);
        job.setEnv(env);
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);
        job.applyParameters(progress);

        // Then
        assertThat(job.getParameters().getType(), is(equalTo(type)));
        assertThat(job.getParameters().getFileName(), is(equalTo(fileName)));
        assertThat(job.getParameters().getSendRequests(), is(equalTo(true)));
        assertThat(job.getParameters().getMaxMessages(), is(equalTo(maxMessages)));
        assertThat(job.getParameters().getUser(), is(equalTo(user)));
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
    }

    @Test
    void shouldWarnIfMaxMessagesNegative() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        String yamlStr = "parameters:\n" + "  maxMessages: -1";
        Yaml yaml = new Yaml();
        Object data = yaml.load(yamlStr);

        ImportJob job = new ImportJob(extExim);
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(true)));
        assertThat(
                progress.getWarnings().get(0),
                is(equalTo("Job import maxMessages must be zero or greater, was: -1")));
        assertThat(progress.hasErrors(), is(equalTo(false)));
    }

    @Test
    void shouldFailIfInvalidFile() {
        // Given
        AutomationPlan plan = new AutomationPlan();
        AutomationProgress progress = plan.getProgress();
        AutomationEnvironment env = plan.getEnv();
        String yamlStr = "parameters:\n" + "  fileName: 'Invalid file path'";
        Yaml yaml = new Yaml();
        Object data = yaml.load(yamlStr);

        ImportJob job = new ImportJob(extExim);
        job.setJobData(((LinkedHashMap<?, ?>) data));
        job.setPlan(plan);

        // When
        job.verifyParameters(progress);
        job.runJob(env, progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.hasErrors(), is(equalTo(true)));
        assertThat(
                progress.getErrors().get(0),
                is(equalTo("Job import cannot read file: Invalid file path")));
    }

    @Test
    void shouldErrorIfUnknownUser() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        Object data = new Yaml().load("parameters:\n  type: url\n  user: Unknown User");

        AutomationEnvironment env = mock(AutomationEnvironment.class);
        given(env.getAllUserNames()).willReturn(List.of("My User"));

        ImportJob job = new ImportJob(extExim);
        job.setEnv(env);
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.getErrors(), contains("Job import unrecognised user: Unknown User"));
    }

    @Test
    void shouldNotRunIfUnknownUser() {
        // Given
        AutomationPlan plan = new AutomationPlan();
        AutomationProgress progress = plan.getProgress();
        AutomationEnvironment env = plan.getEnv();
        Object data = new Yaml().load("parameters:\n  fileName: missing.har\n  user: Unknown User");

        ImportJob job = new ImportJob(extExim);
        job.setJobData(((LinkedHashMap<?, ?>) data));
        job.setPlan(plan);
        job.setEnv(env);

        // When
        job.runJob(env, progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
    }

    @ParameterizedTest
    @CsvSource({
        "har, false",
        "HAR, false",
        "modsec2, false",
        "modsec2, true",
        "zap_messages, true"
    })
    void shouldWarnIfUserNotUsed(String type, boolean sendRequests) {
        // Given
        AutomationProgress progress = new AutomationProgress();
        ImportJob job = createJobWithUser(type, sendRequests);

        // When
        job.verifyParameters(progress);

        // Then
        assertThat(
                progress.getWarnings(),
                contains(
                        "Job import user My User is not used, the requests are sent only with the type url, or har with sendRequests true."));
        assertThat(progress.hasErrors(), is(equalTo(false)));
    }

    @ParameterizedTest
    @CsvSource({"url, false", "URL, true", "har, true", "HAR, true"})
    void shouldNotWarnIfUserUsed(String type, boolean sendRequests) {
        // Given
        AutomationProgress progress = new AutomationProgress();
        ImportJob job = createJobWithUser(type, sendRequests);

        // When
        job.verifyParameters(progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
    }

    @Test
    void shouldNotWarnIfNoUser() {
        // Given
        AutomationProgress progress = new AutomationProgress();
        Object data = new Yaml().load("parameters:\n  type: modsec2\n  fileName: file.log");
        ImportJob job = new ImportJob(extExim);
        job.setEnv(mock(AutomationEnvironment.class));
        job.setJobData(((LinkedHashMap<?, ?>) data));

        // When
        job.verifyParameters(progress);

        // Then
        assertThat(progress.hasWarnings(), is(equalTo(false)));
        assertThat(progress.hasErrors(), is(equalTo(false)));
    }

    private ImportJob createJobWithUser(String type, boolean sendRequests) {
        Object data =
                new Yaml()
                        .load(
                                "parameters:\n  type: "
                                        + type
                                        + "\n  fileName: file\n  sendRequests: "
                                        + sendRequests
                                        + "\n  user: My User");
        AutomationEnvironment env = mock(AutomationEnvironment.class);
        given(env.getAllUserNames()).willReturn(List.of("My User"));
        ImportJob job = new ImportJob(extExim);
        job.setEnv(env);
        job.setJobData(((LinkedHashMap<?, ?>) data));
        return job;
    }

    private static void assertValidTemplate(String value) {
        assertThat(value, is(not(equalTo(""))));
        assertDoesNotThrow(() -> new Yaml().load(value));
    }
}
