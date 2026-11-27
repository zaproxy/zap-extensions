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
package org.zaproxy.addon.commonlib.gspm.internal;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

import java.io.File;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.zaproxy.addon.commonlib.gspm.GspmPolicy;
import org.zaproxy.addon.commonlib.gspm.internal.GspmParam.RuleSettings;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link GspmParam}. */
class GspmParamUnitTest {

    private ZapXmlConfiguration config;
    private GspmParam param;

    @BeforeEach
    void setUp() {
        config = new ZapXmlConfiguration();
        param = new GspmParam();
        param.load(config);
    }

    @Test
    void shouldHaveNoStateByDefault() {
        assertThat(param.getState(), is(nullValue()));
    }

    @Test
    void shouldPersistEditedState() {
        // Given
        GspmParam.State state = new GspmParam.State("Policy", true, "[{\"name\":\"a, b\"}]", null);
        // When
        param.setState(state);
        // Then
        GspmParam other = new GspmParam();
        other.load(config);
        assertThat(other.getState(), is(equalTo(state)));
    }

    @Test
    void shouldNotPersistRuleSetsIfNotEdited() {
        // Given
        param.setState(new GspmParam.State("Policy", true, "[]", null));
        // When
        param.setState(new GspmParam.State("Other", false, null, null));
        // Then
        assertThat(config.getString("commonlib.gspm.ascanDialog.ruleSets"), is(nullValue()));
        GspmParam other = new GspmParam();
        other.load(config);
        assertThat(other.getState(), is(equalTo(new GspmParam.State("Other", false, null, null))));
    }

    @Test
    void shouldPersistDefaultPolicyOfState() {
        // Given
        GspmParam.State state = new GspmParam.State("Policy", false, null, "Dev Full");
        // When
        param.setState(state);
        // Then
        GspmParam other = new GspmParam();
        other.load(config);
        assertThat(other.getState(), is(equalTo(state)));
    }

    @Test
    void shouldRestoreYamlRuleSetsSavedToFile(@TempDir Path dir) throws Exception {
        // Given
        File file = dir.resolve("config.xml").toFile();
        config.setFile(file);
        GspmPolicy policy = new GspmPolicy("Policy");
        policy.setRuleThreshold(1, "Rule, A", AlertThreshold.HIGH);
        policy.findOrCreateCategoryRuleSet("phase.active").setThresholdEnum(AlertThreshold.LOW);
        String ruleSets = GspmPolicy.YAML_MAPPER.writeValueAsString(policy.getRuleSets());
        // When
        param.setState(new GspmParam.State("Policy", true, ruleSets, null));
        // Then
        GspmParam other = new GspmParam();
        other.load(new ZapXmlConfiguration(file));
        // Compared parsed, the configuration trims the trailing new line.
        assertThat(
                GspmPolicy.YAML_MAPPER.readTree(other.getState().ruleSets()),
                is(equalTo(GspmPolicy.YAML_MAPPER.readTree(ruleSets))));
    }

    @Test
    void shouldHaveNoPassiveOriginalSettingsByDefault() {
        assertThat(param.getPassiveOriginalSettings(), is(equalTo(Map.of())));
    }

    @Test
    void shouldPersistPassiveOriginalSettings() {
        // Given
        Map<Integer, RuleSettings> settings =
                Map.of(
                        1,
                        new RuleSettings(true, AlertThreshold.LOW),
                        2,
                        new RuleSettings(false, null));
        // When
        param.addPassiveOriginalSettings(settings);
        // Then
        GspmParam other = new GspmParam();
        other.load(config);
        assertThat(other.getPassiveOriginalSettings(), is(equalTo(settings)));
    }

    @Test
    void shouldNotReplacePassiveOriginalSettings() {
        // Given
        param.addPassiveOriginalSettings(Map.of(1, new RuleSettings(true, AlertThreshold.LOW)));
        // When
        param.addPassiveOriginalSettings(
                Map.of(
                        1,
                        new RuleSettings(false, AlertThreshold.OFF),
                        2,
                        new RuleSettings(true, AlertThreshold.HIGH)));
        // Then
        GspmParam other = new GspmParam();
        other.load(config);
        assertThat(
                other.getPassiveOriginalSettings(),
                is(
                        equalTo(
                                Map.of(
                                        1,
                                        new RuleSettings(true, AlertThreshold.LOW),
                                        2,
                                        new RuleSettings(true, AlertThreshold.HIGH)))));
    }

    @Test
    void shouldNotHaveImportedPassiveRulesByDefault() {
        assertThat(param.isPassiveImported(), is(equalTo(false)));
    }

    @Test
    void shouldPersistPassiveImported() {
        // When
        param.setPassiveImported();
        // Then
        assertThat(param.isPassiveImported(), is(equalTo(true)));
        GspmParam other = new GspmParam();
        other.load(config);
        assertThat(other.isPassiveImported(), is(equalTo(true)));
    }

    @Test
    void shouldPersistPassiveImportedCleared() {
        // Given
        param.setPassiveImported();
        // When
        param.clearPassiveImported();
        // Then
        assertThat(param.isPassiveImported(), is(equalTo(false)));
        GspmParam other = new GspmParam();
        other.load(config);
        assertThat(other.isPassiveImported(), is(equalTo(false)));
    }
}
