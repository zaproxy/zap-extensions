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
package org.zaproxy.addon.client.pscan;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.anEmptyMap;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.withSettings;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.zaproxy.addon.commonlib.ExtensionCommonlib;
import org.zaproxy.addon.commonlib.gspm.GspmPhase;
import org.zaproxy.addon.commonlib.gspm.GspmRegistry;
import org.zaproxy.addon.commonlib.gspm.GspmRule;
import org.zaproxy.addon.commonlib.gspm.GspmScanRuleRegistrar;
import org.zaproxy.addon.pscan.PassiveScanRuleProvider;
import org.zaproxy.addon.pscan.PassiveScanRuleProvider.PassiveScanRule;
import org.zaproxy.zap.control.AddOn;
import org.zaproxy.zap.testutils.TestUtils;
import org.zaproxy.zap.utils.I18N;

/** Unit test for {@link GspmClientPassiveScanRegistrar}. */
class GspmClientPassiveScanRegistrarUnitTest extends TestUtils {

    private I18N i18n;
    private ClientPassiveScanController controller;
    private PassiveScanRuleProvider provider;
    private Map<Integer, Map<String, String>> alertTags;
    private List<PassiveScanRule> scanRules;
    private AddOn addOn;
    private GspmClientPassiveScanRegistrar registrar;
    private GspmScanRuleRegistrar scanRuleRegistrar;
    private GspmRegistry registry;

    @BeforeEach
    void setUp() {
        i18n = mock(I18N.class, withSettings().strictness(Strictness.LENIENT));
        given(i18n.getString(anyString())).willReturn("");
        given(i18n.getString(anyString(), any())).willReturn("");
        Constant.messages = i18n;

        scanRules = new ArrayList<>();
        alertTags = new HashMap<>();
        controller =
                mock(
                        ClientPassiveScanController.class,
                        withSettings().strictness(Strictness.LENIENT));
        given(controller.getAllScanRules())
                .willAnswer(
                        inv ->
                                scanRules.stream()
                                        .map(r -> clientScanRule(r, alertTags.get(r.id())))
                                        .toList());
        provider =
                mock(PassiveScanRuleProvider.class, withSettings().strictness(Strictness.LENIENT));
        given(provider.getRules()).willAnswer(inv -> List.copyOf(scanRules));
        given(provider.getRule(any(Integer.class)))
                .willAnswer(
                        inv ->
                                scanRules.stream()
                                        .filter(r -> r.id() == (int) inv.getArgument(0))
                                        .findFirst()
                                        .orElse(null));
        addOn = mock(AddOn.class, withSettings().strictness(Strictness.LENIENT));
        given(addOn.getName()).willReturn("Client Side Integration");
        given(addOn.getStatus()).willReturn(AddOn.Status.beta);

        registrar = new GspmClientPassiveScanRegistrar(controller, provider, addOn);
        scanRuleRegistrar = registrar.getScanRuleRegistrar();
        registry = new GspmRegistry();
    }

    @AfterAll
    static void cleanUp() {
        Constant.messages = null;
    }

    @Test
    void shouldRegisterWithCommonlib() {
        // Given
        ExtensionCommonlib commonlib = mock(ExtensionCommonlib.class);

        // When
        registrar.register(commonlib);

        // Then
        verify(commonlib).registerGspmRuleSource(scanRuleRegistrar);
    }

    @Test
    void shouldUnregisterFromCommonlib() {
        // Given
        ExtensionCommonlib commonlib = mock(ExtensionCommonlib.class);
        registrar.register(commonlib);

        // When
        registrar.unregister();

        // Then
        verify(commonlib).unregisterGspmRuleSource(scanRuleRegistrar);
    }

    @Test
    void shouldUnregisterFromCommonlibOnlyOnce() {
        // Given
        ExtensionCommonlib commonlib = mock(ExtensionCommonlib.class);
        registrar.register(commonlib);

        // When
        registrar.unregister();
        registrar.unregister();

        // Then
        verify(commonlib).unregisterGspmRuleSource(scanRuleRegistrar);
    }

    @Test
    void shouldNotFailToUnregisterIfNotRegistered() {
        // Given / When
        registrar.unregister();

        // Then
        verifyNoInteractions(provider);
    }

    @Test
    void shouldRegisterAllRules() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        scanRules.add(scanRule(120001, "Rule B", false));

        // When
        scanRuleRegistrar.registerRulesWithGspm(registry);

        // Then
        List<GspmRule> rules = registry.getRulesByTool(GspmClientPassiveScanRegistrar.TOOL);
        assertThat(rules, hasSize(2));
        assertThat(rules.stream().map(GspmRule::getId).toList(), contains(120000, 120001));
    }

    @Test
    void shouldUnregisterAllRules() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        scanRuleRegistrar.registerRulesWithGspm(registry);

        // When
        scanRuleRegistrar.unregisterRulesFromGspm(registry);

        // Then
        assertThat(registry.getRulesByTool(GspmClientPassiveScanRegistrar.TOOL), hasSize(0));
    }

    @Test
    void shouldMapRuleDetails() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));

        // When
        GspmRule rule = registerSingleRule();

        // Then
        assertThat(rule.getId(), is(120000));
        assertThat(rule.getName(), is("Rule A"));
        assertThat(rule.getTool(), is(GspmClientPassiveScanRegistrar.TOOL));
        assertThat(rule.getPhase(), is(GspmPhase.PASSIVE));
        assertThat(rule.getCategories(), hasSize(1));
        assertThat(rule.getCategories().get(0).id(), is("client"));
        assertThat(rule.getAlertTags(), is(anEmptyMap()));
        assertThat(rule.getAttackStrength(), is(nullValue()));
        assertThat(rule.getStatus(), is(AddOn.Status.beta));
        assertThat(rule.getAddOnName(), is("Client Side Integration"));
    }

    @Test
    void shouldExposeRuleAlertTags() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        alertTags.put(120000, Map.of("OWASP_2021_A01", "https://example.com"));

        // When
        GspmRule rule = registerSingleRule();

        // Then
        assertThat(rule.getAlertTags(), is(Map.of("OWASP_2021_A01", "https://example.com")));
    }

    @Test
    void shouldExposeEmptyAlertTagsIfRuleHasNone() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));

        // When
        GspmRule rule = registerSingleRule();

        // Then
        assertThat(rule.getAlertTags(), is(anEmptyMap()));
    }

    @Test
    void shouldResolveCategoryNameLazily() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        GspmRule rule = registerSingleRule();
        given(i18n.getString("client.gspm.category")).willReturn("Client");

        // When
        String name = rule.getCategories().get(0).displayName();

        // Then
        assertThat(name, is("Client"));
    }

    @Test
    void shouldReportEnabledRuleAsEnabledWithMediumThreshold() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));

        // When
        GspmRule rule = registerSingleRule();

        // Then
        assertThat(rule.isEnabled(), is(true));
        assertThat(rule.getAlertThreshold(), is(AlertThreshold.MEDIUM));
    }

    @Test
    void shouldReportDisabledRuleAsDisabledWithOffThreshold() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", false));

        // When
        GspmRule rule = registerSingleRule();

        // Then
        assertThat(rule.isEnabled(), is(false));
        assertThat(rule.getAlertThreshold(), is(AlertThreshold.OFF));
    }

    @Test
    void shouldReflectCurrentProviderState() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        GspmRule rule = registerSingleRule();
        scanRules.set(0, scanRule(120000, "Rule A", false));

        // When
        boolean enabled = rule.isEnabled();

        // Then
        assertThat(enabled, is(false));
    }

    @Test
    void shouldEnableRuleThroughProvider() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", false));
        GspmRule rule = registerSingleRule();

        // When
        rule.setEnabled(true);

        // Then
        verify(provider).enableRule(120000);
    }

    @Test
    void shouldDisableRuleThroughProvider() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        GspmRule rule = registerSingleRule();

        // When
        rule.setEnabled(false);

        // Then
        verify(provider).disableRule(120000);
    }

    @Test
    void shouldSetOffThresholdThroughProviderWhenThresholdSetToNull() {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        GspmRule rule = registerSingleRule();

        // When
        rule.setAlertThreshold(null);

        // Then
        verify(provider).setThreshold(120000, AlertThreshold.OFF);
    }

    @ParameterizedTest
    @EnumSource(AlertThreshold.class)
    void shouldSetThresholdThroughProvider(AlertThreshold threshold) {
        // Given
        scanRules.add(scanRule(120000, "Rule A", true));
        GspmRule rule = registerSingleRule();

        // When
        rule.setAlertThreshold(threshold);

        // Then
        verify(provider).setThreshold(120000, threshold);
    }

    private GspmRule registerSingleRule() {
        scanRuleRegistrar.registerRulesWithGspm(registry);
        return registry.getRulesByTool(GspmClientPassiveScanRegistrar.TOOL).get(0);
    }

    private static ClientPassiveScanRule clientScanRule(
            PassiveScanRule rule, Map<String, String> tags) {
        ClientPassiveScanRule clientRule =
                mock(ClientPassiveScanRule.class, withSettings().strictness(Strictness.LENIENT));
        given(clientRule.getId()).willReturn(rule.id());
        given(clientRule.getName()).willReturn(rule.i18nName());
        given(clientRule.getAlertTags()).willReturn(tags);
        return clientRule;
    }

    private static PassiveScanRule scanRule(int id, String name, boolean enabled) {
        return new PassiveScanRule(id, name, enabled ? AlertThreshold.MEDIUM : AlertThreshold.OFF);
    }
}
