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

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.commons.configuration.HierarchicalConfiguration;
import org.apache.commons.lang3.EnumUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.common.AbstractParam;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;

/**
 * The internal state of the Global Scan Policy Manager kept between ZAP sessions: the state of the
 * Policy tab of the active scan dialog, whether the passive scan rules' settings were imported, the
 * settings the passive scan rules had when first seen, and the default policy when the core does
 * not use the GSPM policies.
 *
 * <p>Not shown in the options nor exposed through the API.
 */
public class GspmParam extends AbstractParam {

    private static final Logger LOGGER = LogManager.getLogger(GspmParam.class);

    private static final String BASE_KEY = "commonlib.gspm.ascanDialog";
    private static final String POLICY_KEY = BASE_KEY + ".policy";
    private static final String EDITED_KEY = BASE_KEY + ".edited";
    private static final String RULE_SETS_KEY = BASE_KEY + ".ruleSets";
    private static final String DEFAULT_POLICY_KEY = BASE_KEY + ".defaultPolicy";

    private static final String PASSIVE_IMPORTED_KEY = "commonlib.gspm.passiveImported";
    private static final String DEFAULT_POLICY_NAME_KEY = "commonlib.gspm.defaultPolicy";

    private static final String PASSIVE_ORIGINAL_BASE_KEY = "commonlib.gspm.passiveOriginal";
    private static final String PASSIVE_ORIGINAL_RULE_KEY = PASSIVE_ORIGINAL_BASE_KEY + ".rule";
    private static final String RULE_ID_KEY = "id";
    private static final String RULE_ENABLED_KEY = "enabled";
    private static final String RULE_THRESHOLD_KEY = "threshold";

    /**
     * The state of the Policy tab.
     *
     * @param policyName the name of the policy shown, or the one the edits started from.
     * @param edited {@code true} if the policy was edited.
     * @param ruleSets the rule sets of the edited policy, as YAML, {@code null} if not edited.
     * @param defaultPolicyName the name of the default policy when the state was saved, the state
     *     is not restored if the default policy changed since then, {@code null} if unknown.
     */
    public record State(
            String policyName, boolean edited, String ruleSets, String defaultPolicyName) {}

    /**
     * The settings of a rule.
     *
     * @param enabled {@code true} if enabled.
     * @param threshold the threshold, might be {@code null}.
     */
    record RuleSettings(boolean enabled, AlertThreshold threshold) {}

    private State state;

    private boolean passiveImported;

    private String defaultPolicyName;

    private final Map<Integer, RuleSettings> passiveOriginalSettings = new HashMap<>();

    @Override
    protected void parse() {
        parsePassiveOriginalSettings();
        passiveImported = getBoolean(PASSIVE_IMPORTED_KEY, false);
        defaultPolicyName = getString(DEFAULT_POLICY_NAME_KEY, null);
        String policyName = getString(POLICY_KEY, null);
        if (policyName == null || policyName.isBlank()) {
            state = null;
            return;
        }
        boolean edited = getBoolean(EDITED_KEY, false);
        state =
                new State(
                        policyName,
                        edited,
                        edited ? getString(RULE_SETS_KEY, null) : null,
                        getString(DEFAULT_POLICY_KEY, null));
    }

    /** Gets the saved state, {@code null} if none. */
    State getState() {
        return state;
    }

    /**
     * Sets and saves the state, if changed.
     *
     * @param state the state, must not be {@code null}.
     */
    void setState(State state) {
        if (state.equals(this.state)) {
            return;
        }
        this.state = state;
        getConfig().setProperty(POLICY_KEY, state.policyName());
        getConfig().setProperty(EDITED_KEY, state.edited());
        if (state.edited()) {
            getConfig().setProperty(RULE_SETS_KEY, state.ruleSets());
        } else {
            getConfig().clearProperty(RULE_SETS_KEY);
        }
        if (state.defaultPolicyName() != null) {
            getConfig().setProperty(DEFAULT_POLICY_KEY, state.defaultPolicyName());
        } else {
            getConfig().clearProperty(DEFAULT_POLICY_KEY);
        }
        save("the state of the active scan dialog's Policy tab");
    }

    /**
     * Tells whether or not the settings of the passive scan rules were already imported into the
     * default policy, done once, when the policies are first used for passive scanning.
     */
    boolean isPassiveImported() {
        return passiveImported;
    }

    /** Sets and saves that the settings of the passive scan rules were imported. */
    void setPassiveImported() {
        if (passiveImported) {
            return;
        }
        passiveImported = true;
        getConfig().setProperty(PASSIVE_IMPORTED_KEY, true);
        save("that the passive scan rules were imported");
    }

    /**
     * Clears and saves that the settings of the passive scan rules were imported, for them to be
     * imported again in the next ZAP session.
     */
    void clearPassiveImported() {
        if (!passiveImported) {
            return;
        }
        passiveImported = false;
        getConfig().setProperty(PASSIVE_IMPORTED_KEY, false);
        save("that the passive scan rules were not imported");
    }

    /**
     * Gets the name of the default policy, used when the core does not use the GSPM policies, as
     * otherwise it is kept in the active scan options.
     *
     * @return the name, {@code null} if none.
     */
    String getDefaultPolicyName() {
        return defaultPolicyName;
    }

    /**
     * Sets and saves the name of the default policy, if changed.
     *
     * @param name the name of the policy.
     * @see #getDefaultPolicyName()
     */
    void setDefaultPolicyName(String name) {
        if (name.equals(defaultPolicyName)) {
            return;
        }
        defaultPolicyName = name;
        getConfig().setProperty(DEFAULT_POLICY_NAME_KEY, name);
        save("the default policy");
    }

    private synchronized void parsePassiveOriginalSettings() {
        passiveOriginalSettings.clear();
        List<HierarchicalConfiguration> rules =
                ((HierarchicalConfiguration) getConfig())
                        .configurationsAt(PASSIVE_ORIGINAL_RULE_KEY);
        for (HierarchicalConfiguration rule : rules) {
            int id = rule.getInt(RULE_ID_KEY, -1);
            if (id < 0) {
                continue;
            }
            passiveOriginalSettings.put(
                    id,
                    new RuleSettings(
                            rule.getBoolean(RULE_ENABLED_KEY, true),
                            EnumUtils.getEnum(
                                    AlertThreshold.class, rule.getString(RULE_THRESHOLD_KEY))));
        }
    }

    /**
     * Gets the settings the passive scan rules had when first seen, kept as some rules' owners
     * persist the settings applied by the GSPM.
     *
     * @return the settings, by rule ID.
     */
    synchronized Map<Integer, RuleSettings> getPassiveOriginalSettings() {
        return new HashMap<>(passiveOriginalSettings);
    }

    /**
     * Adds and saves the settings the given passive scan rules had when first seen, the rules
     * already with settings are not changed.
     *
     * @param settings the settings, by rule ID.
     */
    synchronized void addPassiveOriginalSettings(Map<Integer, RuleSettings> settings) {
        boolean changed = false;
        for (Map.Entry<Integer, RuleSettings> entry : settings.entrySet()) {
            changed |=
                    passiveOriginalSettings.putIfAbsent(entry.getKey(), entry.getValue()) == null;
        }
        if (!changed) {
            return;
        }
        ((HierarchicalConfiguration) getConfig()).clearTree(PASSIVE_ORIGINAL_BASE_KEY);
        int i = 0;
        for (Map.Entry<Integer, RuleSettings> entry : passiveOriginalSettings.entrySet()) {
            String key = PASSIVE_ORIGINAL_RULE_KEY + "(" + i++ + ").";
            getConfig().setProperty(key + RULE_ID_KEY, entry.getKey());
            getConfig().setProperty(key + RULE_ENABLED_KEY, entry.getValue().enabled());
            AlertThreshold threshold = entry.getValue().threshold();
            if (threshold != null) {
                getConfig().setProperty(key + RULE_THRESHOLD_KEY, threshold.name());
            }
        }
        save("the original settings of the passive scan rules");
    }

    private void save(String what) {
        try {
            getConfig().save();
        } catch (ConfigurationException e) {
            LOGGER.warn("Failed to save {}:", what, e);
        }
    }
}
